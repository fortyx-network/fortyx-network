/* FORTYX AI chat view: asks the local FORTYX AI through the dashboard
 * backend relay (/api/ai/chat). The backend performs method-A lexical
 * retrieval over the unified FORTYX document index and prepends the
 * evidence to the prompt; when no evidence is found it abstains
 * deterministically and this view shows the fixed abstention message.
 * No keys, no signing, no persistence — the conversation lives only in
 * this page's DOM. */
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const I18N = window.FORTYX_I18N;
  const t = (key, params) => I18N ? I18N.t(key, params) : key;
  const escapeHTML = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const form = $('ai-form');
  if (!form) return;
  const input = $('ai-input');
  const send = $('ai-send');
  const log = $('ai-log');
  const status = $('ai-status');
  let busy = false;

  function addMessage(cls, label, text) {
    const wrap = document.createElement('div');
    wrap.className = 'ai-msg ' + cls;
    const head = document.createElement('div');
    head.className = 'ai-msg-label';
    head.textContent = label;
    const body = document.createElement('div');
    body.className = 'ai-msg-body';
    body.textContent = text;
    wrap.appendChild(head);
    wrap.appendChild(body);
    log.appendChild(wrap);
    log.scrollTop = log.scrollHeight;
    return body;
  }

  function addSources(sources) {
    if (!sources || !sources.length) return;
    const box = document.createElement('div');
    box.className = 'ai-sources';
    const title = document.createElement('span');
    title.className = 'ai-sources-title';
    title.textContent = t('idx.ai.008');
    box.appendChild(title);
    for (const s of sources) {
      const item = document.createElement('span');
      item.className = 'ai-source';
      item.textContent = s.heading ? `${s.source} / ${s.heading}` : s.source;
      box.appendChild(item);
    }
    log.appendChild(box);
    log.scrollTop = log.scrollHeight;
  }

  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (busy) return;
    const question = input.value.trim();
    if (!question) return;
    busy = true;
    send.disabled = true;
    addMessage('ai-msg-user', t('idx.ai.014'), question);
    input.value = '';
    status.textContent = t('idx.ai.007');
    const pending = addMessage('ai-msg-ai', t('idx.ai.015'), '…');
    try {
      const response = await fetch('/api/ai/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question }),
        cache: 'no-store',
      });
      const value = await response.json().catch(() => ({}));
      if (response.status === 429) {
        pending.textContent = t('idx.ai.011');
        status.textContent = t('idx.ai.011');
        return;
      }
      if (!response.ok) throw new Error(value.error || `HTTP ${response.status}`);
      if (value.abstained) {
        // The backend returns the design-fixed abstention text; the
        // view renders the UI-language equivalent of the same fixed
        // sentence (ja/en strings are the design's own wording).
        pending.textContent = t('idx.ai.009');
        status.textContent = t('idx.ai.016');
      } else {
        pending.textContent = value.answer || '';
        addSources(value.sources);
        status.textContent = t('idx.ai.017');
      }
    } catch (err) {
      pending.textContent = t('fx.common.fetchFailed', { message: err.message });
      status.textContent = t('fx.common.fetchFailed', { message: err.message });
    } finally {
      busy = false;
      send.disabled = false;
      input.focus();
    }
  });

  input.addEventListener('keydown', e => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      form.requestSubmit();
    }
  });
})();
