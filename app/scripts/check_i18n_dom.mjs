#!/usr/bin/env node
/* DOM-level verification for fortress/ui/i18n.js.
 *
 * No browser or jsdom is available in this environment, so this harness
 * builds element stubs from the REAL annotated HTML pages (every element
 * carrying data-i18n / data-i18n-attr with plain-text content), loads the
 * shipped i18n.js into a vm with a minimal document/localStorage stub,
 * and then:
 *   1. applies each language and asserts the rendered text of every
 *      stub equals the dictionary value for that language;
 *   2. asserts no Japanese remains in en/zh/ko renderings for keys whose
 *      translation differs from the Japanese source;
 *   3. asserts {param} interpolation and the missing-key -> Japanese
 *      fallback behaviour of t();
 *   4. asserts persistence: setLang writes the fortyx_lang cookie and
 *      the localStorage mirror, and a fresh page (new localStorage,
 *      same cookie — the explorer's origin situation) starts in the
 *      persisted language.
 *
 * Run: node scripts/check_i18n_dom.mjs   (exit 1 on failure)
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const UI = join(dirname(fileURLToPath(import.meta.url)), '..', 'fortress', 'ui');
/* "Japanese remains" must be judged on kana: the CJK ideograph range is
 * shared with Chinese, so hanzi in a zh rendering are correct Chinese,
 * not leftover Japanese. Kana (hiragana/katakana) never appears in
 * legitimate zh/ko/en UI text. */
const JA_RE = /[\u3040-\u30ff]/;
let failures = 0;
function check(name, cond, detail = '') {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? '  -- ' + detail : ''}`);
  if (!cond) failures++;
}

/* Build element stubs from an HTML file: elements whose content is a
 * single plain-text chunk (exactly the shape data-i18n annotates). */
function stubsFromHtml(file) {
  const html = readFileSync(join(UI, file), 'utf8');
  const stubs = [];
  const re = /<([a-zA-Z][a-zA-Z0-9]*)\b([^>]*)>([^<]*)<\/\1>/g;
  let m;
  while ((m = re.exec(html)) !== null) {
    const attrs = m[2];
    const keyM = attrs.match(/data-i18n="([^"]+)"/);
    const attrM = attrs.match(/data-i18n-attr="([^"]+)"/);
    if (!keyM && !attrM) continue;
    const attrMap = {};
    for (const am of attrs.matchAll(/([\w-]+)="([^"]*)"/g)) attrMap[am[1]] = am[2];
    stubs.push({
      _key: keyM ? keyM[1] : null,
      _attrSpec: attrM ? attrM[1] : null,
      _attrs: attrMap,
      textContent: m[3],
      getAttribute(name) { return name in this._attrs ? this._attrs[name] : null; },
      setAttribute(name, value) { this._attrs[name] = value; },
    });
  }
  return stubs;
}

function makePage(htmlFile, { cookie = '', store = {} } = {}) {
  const stubs = stubsFromHtml(htmlFile);
  const documentStub = {
    readyState: 'complete',
    documentElement: { lang: '' },
    _cookie: cookie,
    get cookie() { return this._cookie; },
    set cookie(v) {
      const pair = v.split(';')[0];
      const [k, val] = pair.split('=');
      const items = this._cookie ? this._cookie.split('; ').filter(s => !s.startsWith(k + '=')) : [];
      items.push(`${k}=${val}`);
      this._cookie = items.join('; ');
    },
    addEventListener() {},
    querySelectorAll(sel) {
      if (sel === '[data-i18n]') return stubs.filter(s => s._key);
      if (sel === '[data-i18n-attr]') return stubs.filter(s => s._attrSpec);
      return [];
    },
    getElementById() { return null; },
  };
  const localStorageStub = {
    getItem: k => (k in store ? store[k] : null),
    setItem: (k, v) => { store[k] = String(v); },
  };
  const sandbox = { console, document: documentStub, localStorage: localStorageStub };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(readFileSync(join(UI, 'i18n.js'), 'utf8'), sandbox, { filename: 'i18n.js' });
  return { api: sandbox.FORTYX_I18N, stubs, documentStub, store };
}

for (const page of ['index.html', 'explorer/index.html']) {
  const { api, stubs } = makePage(page);
  check(`${page}: i18n module loads`, !!api && typeof api.t === 'function');
  check(`${page}: stub elements found`, stubs.length > (page.startsWith('explorer') ? 10 : 50), `${stubs.length} stubs`);
  check(`${page}: default language is ja`, api.lang() === 'ja');
  const dict = api.dict;
  for (const lang of ['en', 'zh', 'ko']) {
    api.setLang(lang);
    let bad = 0;
    let jaLeft = 0;
    for (const s of stubs) {
      if (s._key) {
        const expected = (dict[lang][s._key] !== undefined ? dict[lang][s._key] : dict.ja[s._key]);
        if (s.textContent !== expected) bad++;
        if (dict[lang][s._key] !== dict.ja[s._key] && JA_RE.test(s.textContent)) jaLeft++;
      }
      if (s._attrSpec) {
        for (const pair of s._attrSpec.split(';')) {
          const [attr, key] = pair.split(':');
          const expected = dict[lang][key] !== undefined ? dict[lang][key] : dict.ja[key];
          if (s._attrs[attr] !== expected) bad++;
        }
      }
    }
    check(`${page}: ${lang} rendering matches dictionary for every stub`, bad === 0, `${bad} mismatches`);
    check(`${page}: no Japanese left in ${lang} rendering of translated keys`, jaLeft === 0, `${jaLeft} leftovers`);
  }
  api.setLang('ja');
  let jaBad = 0;
  for (const s of stubs) {
    if (s._key && dict.ja[s._key] !== undefined) {
      if (s.textContent !== dict.ja[s._key]) jaBad++;
    }
  }
  check(`${page}: switching back to ja restores the source text`, jaBad === 0, `${jaBad} mismatches`);
}

/* t() semantics + persistence, on the dashboard page object */
const page = makePage('index.html');
const { api, documentStub, store } = page;
check('interpolation works', api.t('dash.page', { page: 2, total: 5 }) === api.dict.ja['dash.page'].replace('{page}', '2').replace('{total}', '5'));
api.setLang('en');
const saved = api.dict.en['dash.copy'];
delete api.dict.en['dash.copy'];
check('missing en key falls back to Japanese', api.t('dash.copy') === api.dict.ja['dash.copy']);
api.dict.en['dash.copy'] = saved;
api.setLang('ko');
check('setLang writes the fortyx_lang cookie', documentStub.cookie.includes('fortyx_lang=ko'), documentStub.cookie);
check('setLang writes the localStorage mirror', store.fortyx_lang === 'ko');
const other = makePage('explorer/index.html', { cookie: documentStub.cookie, store: {} });
check('explorer origin (fresh localStorage, shared cookie) starts in ko', other.api.lang() === 'ko');
const jaFresh = makePage('index.html');
check('no cookie/store starts in ja', jaFresh.api.lang() === 'ja');
check('locale tags', api.locale() === 'ko-KR' && jaFresh.api.locale() === 'ja-JP');

console.log(failures ? `\n${failures} FAILURES` : '\nALL I18N DOM CHECKS PASSED');
process.exit(failures ? 1 : 0);
