"""Minimal offline FORTE Language Server Protocol (LSP 3.x) diagnostics.

No network access, code execution or AI service. Run: python -m forte_lang.lsp
"""
from __future__ import annotations

import json
import re
import sys
from .developer import diagnose
from .type_inference import declaration_type

MAX_MESSAGE = 2 * 1024 * 1024


def read_message(stream):
    headers = {}
    while True:
        line = stream.readline()
        if not line:
            return None
        if line in (b'\r\n', b'\n'):
            break
        if len(line) > 8192 or b':' not in line:
            raise ValueError('invalid LSP header')
        key, value = line.split(b':', 1)
        headers[key.strip().lower()] = value.strip()
    raw_size = headers.get(b'content-length')
    if raw_size is None or not raw_size.isdigit():
        raise ValueError('missing Content-Length')
    size = int(raw_size)
    if size < 1 or size > MAX_MESSAGE:
        raise ValueError('LSP message too large')
    data = stream.read(size)
    if len(data) != size:
        raise ValueError('truncated LSP message')
    message = json.loads(data.decode('utf-8'))
    if not isinstance(message, dict):
        raise ValueError('LSP message must be an object')
    return message


def write_message(stream, message):
    payload = json.dumps(message, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    stream.write(f'Content-Length: {len(payload)}\r\n\r\n'.encode('ascii') + payload)
    stream.flush()


def diagnostics(source):
    result = diagnose(source, 'en')
    if result['ok']:
        return []
    # Compiler exceptions currently do not expose structured source spans.
    # Mark the first line rather than pretending to know the precise location.
    line = source.splitlines()[0] if source.splitlines() else ''
    return [{'range': {'start': {'line': 0, 'character': 0},
                       'end': {'line': 0, 'character': len(line.encode('utf-16-le')) // 2}},
             'severity': 1, 'source': 'fortec', 'message': result.get('error', result['message'])}]


def apply_change(source, change):
    text = change['text']
    if 'range' not in change:
        return text
    # LSP columns are UTF-16 code units, not Python Unicode indices.
    def offset(position):
        lines = source.splitlines(keepends=True)
        line = position['line']
        if line < 0 or line >= len(lines):
            raise ValueError('invalid change line')
        current = lines[line]
        target = position['character']
        if target < 0:
            raise ValueError('invalid change character')
        count = 0
        for i, char in enumerate(current):
            if count == target:
                return sum(map(len, lines[:line])) + i
            count += 2 if ord(char) > 0xFFFF else 1
            if count > target:
                raise ValueError('UTF-16 position splits surrogate pair')
        if count == target:
            return sum(map(len, lines[:line])) + len(current)
        raise ValueError('change position out of range')
    start = offset(change['range']['start'])
    end = offset(change['range']['end'])
    if end < start:
        raise ValueError('reversed change range')
    return source[:start] + text + source[end:]


KEYWORDS = ("contract", "function", "return", "if", "else", "while", "let", "require", "true", "false", "owner", "public", "private")
TYPES = ("U8", "U16", "U32", "U64", "U128", "Bool", "Address", "String")


def word_at(source, position):
    lines = source.splitlines()
    line = position.get('line', -1)
    if line < 0 or line >= len(lines):
        return None
    value = lines[line]
    column = position.get('character', 0)
    index = 0
    units = 0
    for char in value:
        if units >= column:
            break
        units += 2 if ord(char) > 0xffff else 1
        index += 1
    if units != column:
        return None
    for match in re.finditer(r'[A-Za-z_][A-Za-z_0-9]*', value):
        if match.start() <= index <= match.end():
            return match.group(), match.start(), match.end()
    return None


def completion(source, position):
    words = set(KEYWORDS + TYPES)
    words.update(re.findall(r'\b(?:function|contract|let)\s+([A-Za-z_][A-Za-z_0-9]*)', source))
    words.update(re.findall(r'\b([A-Za-z_][A-Za-z_0-9]*)\s*:', source))
    return [{'label': name, 'kind': 14 if name in KEYWORDS else (7 if name in TYPES else 6),
             'insertText': name} for name in sorted(words)]


def definition(source, position):
    word = word_at(source, position)
    if not word:
        return None
    name = re.escape(word[0])
    pattern = r'\b(?:function|contract|let)\s+(' + name + r')\b|\b(' + name + r')\s*:'
    for match in re.finditer(pattern, source):
        start = match.start(1) if match.group(1) else match.start(2)
        prefix = source[:start]
        line = prefix.count('\n')
        column = len(prefix.rsplit('\n', 1)[-1].encode('utf-16-le')) // 2
        width = len(word[0].encode('utf-16-le')) // 2
        return {'range': {'start': {'line': line, 'character': column},
                          'end': {'line': line, 'character': column + width}}}
    return None


def _mask_noncode(source):
    """Preserve source offsets while ignoring comments and quoted strings."""
    out = list(source)
    i = 0
    while i < len(source):
        if source.startswith('//', i) or source.startswith('/*', i):
            block = source.startswith('/*', i)
            end = source.find('*/', i + 2) + 2 if block and source.find('*/', i + 2) >= 0 else (len(source) if block else source.find('\n', i))
            if end < 0: end = len(source)
            for j in range(i, end):
                if source[j] != '\n': out[j] = ' '
            i = end
        elif source[i] in ('"', "'"):
            quote = source[i]
            j = i + 1
            while j < len(source):
                if source[j] == '\\': j += 2; continue
                if source[j] == quote: j += 1; break
                j += 1
            for k in range(i, min(j, len(source))):
                if source[k] != '\n': out[k] = ' '
            i = j
        else:
            i += 1
    return ''.join(out)


def _declarations(source):
    """Collect basic declarations with lexical brace scopes (not a full parser)."""
    code = _mask_noncode(source)
    depths = []
    depth = 0
    for char in code:
        depths.append(depth)
        if char == '{': depth += 1
        elif char == '}': depth = max(0, depth - 1)
    pattern = re.compile(r'\b(contract|fn|function|let|state)\s+([A-Za-z_][A-Za-z_0-9]*)')
    result = []
    for m in pattern.finditer(code):
        at = m.start(2)
        level = depths[at]
        # Local bindings are visible until the containing brace closes.
        end = len(code)
        if m.group(1) == 'let':
            for j in range(m.end(), len(code)):
                if depths[j] < level:
                    end = j
                    break
        result.append((m.group(2), m.group(1), at, level, end))
    return result


def _location(source, at):
    prefix = source[:at]
    line = prefix.count('\n')
    column = len(prefix.rsplit('\n', 1)[-1].encode('utf-16-le')) // 2
    return {'range': {'start': {'line': line, 'character': column},
                      'end': {'line': line, 'character': column + len(re.match(r'[A-Za-z_][A-Za-z_0-9]*', source[at:]).group().encode('utf-16-le')) // 2}}}


def workspace_definition(documents, uri, position):
    """Resolve local declarations by lexical scope, then other open files."""
    source = documents.get(uri)
    if source is None: return None
    word = word_at(source, position)
    if word is None: return None
    lines = source.splitlines(keepends=True)
    line = position.get('line', 0)
    if line < 0 or line >= len(lines): return None
    column = position.get('character', 0)
    prefix = lines[line].encode('utf-16-le')[:column * 2].decode('utf-16-le', errors='ignore')
    at = sum(map(len, lines[:line])) + len(prefix)
    code = _mask_noncode(source)
    depth = code[:at].count('{') - code[:at].count('}')
    candidates = [(name, kind, pos, level, end) for name, kind, pos, level, end in _declarations(source)
                  if name == word[0] and pos <= at and level <= depth and at < end]
    if candidates:
        # Prefer nearest scope, then latest declaration.
        best = max(candidates, key=lambda x: (x[3], x[2]))
        return {'uri': uri, **_location(source, best[2])}
    for other in sorted(u for u in documents if u != uri):
        for name, kind, pos, level, end in _declarations(documents[other]):
            if name == word[0] and kind != 'let' and level <= 1:
                return {'uri': other, **_location(documents[other], pos)}
    return None

def declaration_by_name(source, name):
    escaped = re.escape(name)
    pattern = r'\b(?:function|contract|let)\s+(' + escaped + r')\b|\b(' + escaped + r')\s*:'
    for match in re.finditer(pattern, source):
        start = match.start(1) if match.group(1) else match.start(2)
        prefix = source[:start]
        line = prefix.count('\n')
        column = len(prefix.rsplit('\n', 1)[-1].encode('utf-16-le')) // 2
        width = len(name.encode('utf-16-le')) // 2
        return {'range': {'start': {'line': line, 'character': column},
                          'end': {'line': line, 'character': column + width}}}
    return None


def _position_offset(source, position):
    """Translate an LSP UTF-16 position without accepting split surrogate pairs."""
    lines = source.splitlines(keepends=True)
    row, column = position.get('line', -1), position.get('character', -1)
    if not isinstance(row, int) or not isinstance(column, int) or row < 0 or row >= len(lines) or column < 0:
        return None
    units = 0
    for i, char in enumerate(lines[row]):
        if units == column:
            return sum(map(len, lines[:row])) + i
        units += 2 if ord(char) > 0xffff else 1
        if units > column:
            return None
    if units == column:
        return sum(map(len, lines[:row])) + len(lines[row])
    return None


def _declared_type(source, name, at):
    """Return only explicitly declared types; never pretend to infer expressions."""
    code = _mask_noncode(source)
    escaped = re.escape(name)
    for match in re.finditer(r'\b(?:let|state)\s+' + escaped + r'\s*:\s*([A-Za-z_][A-Za-z_0-9]*)', code):
        if match.start() <= at:
            return match.group(1)
    return None


def workspace_completion(documents, uri, position):
    source = documents.get(uri)
    if source is None:
        return []
    at = _position_offset(source, position)
    if at is None:
        return []
    code = _mask_noncode(source)
    depth = code[:at].count('{') - code[:at].count('}')
    names = {name: {'label': name, 'kind': 14 if name in KEYWORDS else 7}
             for name in KEYWORDS + TYPES}
    # Include only locals already declared in the current lexical scope.
    for name, kind, pos, level, end in _declarations(source):
        if kind == 'let' and not (pos <= at < end and level <= depth):
            continue
        if kind != 'let' and level > 1:
            continue
        entry = {'label': name, 'kind': 6 if kind in ('let', 'state') else 3}
        declared = declaration_type(source, name, pos, code) if kind == "let" else _declared_type(source, name, pos)
        if declared:
            entry['detail'] = declared
        names[name] = entry
    for other_uri, other in sorted(documents.items()):
        if other_uri == uri:
            continue
        for name, kind, pos, level, _end in _declarations(other):
            if kind in ('fn', 'function', 'contract') and level <= 1:
                names.setdefault(name, {'label': name, 'kind': 3})
    return [names[name] for name in sorted(names)]


def workspace_hover(documents, uri, position):
    source = documents.get(uri)
    word = word_at(source, position) if source is not None else None
    if not word:
        return None
    name = word[0]
    if name in KEYWORDS:
        detail = 'FORTE keyword'
    elif name in TYPES:
        detail = 'FORTE built-in type'
    else:
        location = workspace_definition(documents, uri, position)
        if not location:
            return None
        target_source = documents[location['uri']]
        at = _position_offset(target_source, location['range']['start'])
        declared = (declaration_type(target_source, name, at, _mask_noncode(target_source))
                    or _declared_type(target_source, name, at)) if at is not None else None
        detail = ('Declared type: `' + declared + '`; ' if declared else '') + 'declared in ' + location['uri'].rsplit('/', 1)[-1]
    return {'contents': {'kind': 'markdown', 'value': '**' + name + '** — ' + detail}}


def workspace_symbols(documents, query=''):
    """Search open documents without reporting declarations inside comments."""
    results = []
    for uri, source in sorted(documents.items()):
        for symbol in document_symbols(source, uri):
            if query.lower() in symbol['name'].lower():
                results.append(symbol)
                if len(results) >= 500:
                    return results
    return results


def workspace_references(documents, uri, position, include_declaration=True):
    """Conservative references for a resolved declaration in open documents.

    Lexical filtering is intentionally conservative: unresolved/ambiguous
    symbols are not returned as references to a different declaration.
    """
    target = workspace_definition(documents, uri, position)
    source = documents.get(uri)
    token = word_at(source, position) if source is not None else None
    if target is None or token is None:
        return []
    name = token[0]
    results = []
    for doc_uri, body in sorted(documents.items()):
        code = _mask_noncode(body)
        for match in re.finditer(r'\b' + re.escape(name) + r'\b', code):
            location = {'uri': doc_uri, **_location(body, match.start())}
            if not include_declaration and location == target:
                continue
            # Resolve every occurrence to avoid conflating shadowed locals.
            if workspace_definition(documents, doc_uri, location['range']['start']) == target:
                results.append(location)
                if len(results) >= 500:
                    return results
    return results


def document_symbols(source, uri):
    """List declarations from code, excluding comments and strings."""
    kinds = {'contract': 5, 'fn': 12, 'function': 12, 'let': 13, 'state': 8}
    return [{'name': name, 'kind': kinds[kind], 'location': {'uri': uri, **_location(source, pos)}}
            for name, kind, pos, _level, _end in _declarations(source)][:500]



def workspace_rename(documents, uri, position, new_name):
    """Rename a resolved symbol in open documents, respecting shadowed locals.

    Conservative: only returns edits whose occurrences resolve to the same
    declaration; refuses ambiguous names and language keywords.
    """
    if not isinstance(new_name, str) or not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', new_name):
        raise ValueError('invalid identifier')
    if new_name in KEYWORDS or new_name in TYPES:
        raise ValueError('reserved identifier')
    source = documents.get(uri)
    token = word_at(source, position) if source is not None else None
    if token is None or token[0] in KEYWORDS or token[0] in TYPES:
        raise ValueError('no renamable symbol')
    target = workspace_definition(documents, uri, position)
    if target is None:
        raise ValueError('unresolved symbol')
    if new_name == token[0]:
        return {'changes': {}}
    references = workspace_references(documents, uri, position, True)
    if not references or target not in references:
        raise ValueError('ambiguous declaration')
    edits = {}
    for location in references:
        edits.setdefault(location['uri'], []).append({'range': location['range'], 'newText': new_name})
    return {'changes': edits}

def run(instream=None, outstream=None):
    instream = instream or sys.stdin.buffer
    outstream = outstream or sys.stdout.buffer
    documents = {}
    while True:
        message = read_message(instream)
        if message is None:
            break
        method = message.get('method')
        params = message.get('params') or {}
        request_id = message.get('id')
        if method == 'initialize':
            write_message(outstream, {'jsonrpc': '2.0', 'id': request_id, 'result': {
                'capabilities': {'textDocumentSync': {'openClose': True, 'change': 2}, 'completionProvider': {'triggerCharacters': ['.']}, 'definitionProvider': True, 'hoverProvider': True, 'workspaceSymbolProvider': True, 'referencesProvider': True, 'documentSymbolProvider': True, 'renameProvider': True},
                'serverInfo': {'name': 'FORTE LSP', 'version': '0.5.4'}}})
        elif method == 'workspace/symbol':
            write_message(outstream, {'jsonrpc': '2.0', 'id': request_id, 'result': workspace_symbols(documents, params.get('query', ''))})
        elif method == 'textDocument/rename':
            doc = params.get('textDocument', {})
            try:
                result = workspace_rename(documents, doc.get('uri'), params.get('position', {}), params.get('newName'))
                write_message(outstream, {'jsonrpc': '2.0', 'id': request_id, 'result': result})
            except ValueError as exc:
                write_message(outstream, {'jsonrpc': '2.0', 'id': request_id,
                                          'error': {'code': -32602, 'message': str(exc)}})
        elif method == 'textDocument/references':
            doc = params.get('textDocument', {})
            found = workspace_references(documents, doc.get('uri'), params.get('position', {}),
                                         params.get('context', {}).get('includeDeclaration', True))
            write_message(outstream, {'jsonrpc': '2.0', 'id': request_id, 'result': found})
        elif method == 'textDocument/documentSymbol':
            uri = params.get('textDocument', {}).get('uri')
            write_message(outstream, {'jsonrpc': '2.0', 'id': request_id,
                                      'result': document_symbols(documents.get(uri, ''), uri) if uri in documents else []})
        elif method == 'shutdown':
            write_message(outstream, {'jsonrpc': '2.0', 'id': request_id, 'result': None})
        elif method == 'exit':
            break
        elif method == 'textDocument/completion':
            doc = params.get('textDocument', {})
            source = documents.get(doc.get('uri'))
            write_message(outstream, {'jsonrpc': '2.0', 'id': request_id,
                                      'result': workspace_completion(documents, doc.get('uri'), params.get('position', {}))})
        elif method == 'textDocument/definition':
            doc = params.get('textDocument', {})
            uri = doc.get('uri')
            source = documents.get(uri)
            found = workspace_definition(documents, uri, params.get('position', {}))
            write_message(outstream, {'jsonrpc': '2.0', 'id': request_id,
                                      'result': found})
        elif method == 'textDocument/hover':
            doc = params.get('textDocument', {})
            write_message(outstream, {'jsonrpc': '2.0', 'id': request_id,
                                      'result': workspace_hover(documents, doc.get('uri'), params.get('position', {}))})
        elif method == 'textDocument/didOpen':
            doc = params['textDocument']
            documents[doc['uri']] = doc['text']
            publish(outstream, doc['uri'], doc['text'], doc.get('version'))
        elif method == 'textDocument/didChange':
            doc = params['textDocument']
            uri = doc['uri']
            if uri not in documents:
                continue
            source = documents[uri]
            try:
                for change in params['contentChanges']:
                    source = apply_change(source, change)
            except (ValueError, KeyError, TypeError):
                continue
            documents[uri] = source
            publish(outstream, uri, source, doc.get('version'))
        elif method == 'textDocument/didClose':
            uri = params['textDocument']['uri']
            documents.pop(uri, None)
            write_message(outstream, {'jsonrpc': '2.0', 'method': 'textDocument/publishDiagnostics',
                                      'params': {'uri': uri, 'diagnostics': []}})
        elif request_id is not None:
            write_message(outstream, {'jsonrpc': '2.0', 'id': request_id,
                                      'error': {'code': -32601, 'message': 'Method not found'}})


def publish(outstream, uri, source, version=None):
    params = {'uri': uri, 'diagnostics': diagnostics(source)}
    if version is not None:
        params['version'] = version
    write_message(outstream, {'jsonrpc': '2.0', 'method': 'textDocument/publishDiagnostics', 'params': params})


if __name__ == '__main__':
    run()
