// FORTE LSP client without npm dependencies. Requires Python 3.11+ and installed forte-language-sdk.
const vscode = require('vscode');
const cp = require('child_process');
let client, buffer = Buffer.alloc(0), pending = new Map(), nextId = 1, disposables = [];
function send(message) {
  if (!client || !client.stdin.writable) return;
  const payload = Buffer.from(JSON.stringify({jsonrpc:'2.0', ...message}), 'utf8');
  client.stdin.write(Buffer.concat([Buffer.from(`Content-Length: ${payload.length}\r\n\r\n`), payload]));
}
function request(method, params) { const id=nextId++; send({id,method,params}); return id; }
function notify(method, params) { send({method,params}); }
function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection('forte');
  context.subscriptions.push(diagnostics);
  const config = vscode.workspace.getConfiguration('forte');
  const python = config.get('pythonPath') || 'python';
  client = cp.spawn(python, ['-m','forte_lang.lsp'], {stdio:['pipe','pipe','pipe']});
  client.on('error', err => vscode.window.showErrorMessage('FORTE LSP: '+err.message));
  client.stderr.on('data', chunk => console.error('FORTE LSP:',chunk.toString()));
  client.stdout.on('data', chunk => {
    buffer=Buffer.concat([buffer,chunk]);
    while(true) {
      const headerEnd=buffer.indexOf('\r\n\r\n'); if(headerEnd<0) break;
      const match=/Content-Length:\s*(\d+)/i.exec(buffer.subarray(0,headerEnd).toString());
      if(!match) { buffer=Buffer.alloc(0); break; }
      const length=Number(match[1]); if(length>2097152) { buffer=Buffer.alloc(0); break; }
      if(buffer.length<headerEnd+4+length) break;
      const payload=buffer.subarray(headerEnd+4,headerEnd+4+length);
      buffer=buffer.subarray(headerEnd+4+length);
      let msg; try {msg=JSON.parse(payload.toString());} catch {continue;}
      if(msg.method==='textDocument/publishDiagnostics') {
        const uri=vscode.Uri.parse(msg.params.uri);
        diagnostics.set(uri,(msg.params.diagnostics||[]).map(d => {
          const r=d.range; const diag=new vscode.Diagnostic(new vscode.Range(r.start.line,r.start.character,r.end.line,r.end.character),d.message,vscode.DiagnosticSeverity.Error);
          diag.source=d.source||'fortec'; return diag;
        }));
      } else if(msg.id!==undefined && pending.has(msg.id)) {pending.get(msg.id)(msg.result);pending.delete(msg.id);}
    }
  });
  const call=(method,params)=>new Promise(resolve=>{const id=request(method,params);pending.set(id,resolve);});
  const docParams=d=>({textDocument:{uri:d.uri.toString(),languageId:'forte',version:d.version,text:d.getText()}});
  call('initialize',{processId:process.pid,rootUri:null,capabilities:{}}).then(()=>{
    notify('initialized',{});
    vscode.workspace.textDocuments.filter(d=>d.languageId==='forte').forEach(d=>notify('textDocument/didOpen',docParams(d)));
  });
  context.subscriptions.push(vscode.workspace.onDidOpenTextDocument(d=>{if(d.languageId==='forte')notify('textDocument/didOpen',docParams(d));}));
  context.subscriptions.push(vscode.workspace.onDidChangeTextDocument(e=>{if(e.document.languageId==='forte')notify('textDocument/didChange',{textDocument:{uri:e.document.uri.toString(),version:e.document.version},contentChanges:[{text:e.document.getText()}]});}));
  context.subscriptions.push(vscode.workspace.onDidCloseTextDocument(d=>{if(d.languageId==='forte'){notify('textDocument/didClose',{textDocument:{uri:d.uri.toString()}});diagnostics.delete(d.uri);}}));
  context.subscriptions.push(vscode.languages.registerCompletionItemProvider('forte',{
    async provideCompletionItems(d,p){const result=await call('textDocument/completion',{textDocument:{uri:d.uri.toString()},position:{line:p.line,character:p.character}});return (result||[]).map(item=>new vscode.CompletionItem(item.label,item.kind===7?vscode.CompletionItemKind.Class:item.kind===14?vscode.CompletionItemKind.Keyword:vscode.CompletionItemKind.Variable));}
  },'.'));
  context.subscriptions.push(vscode.languages.registerDefinitionProvider('forte',{
    async provideDefinition(d,p){const result=await call('textDocument/definition',{textDocument:{uri:d.uri.toString()},position:{line:p.line,character:p.character}});if(!result)return null;const r=result.range;return new vscode.Location(vscode.Uri.parse(result.uri),new vscode.Range(r.start.line,r.start.character,r.end.line,r.end.character));}
  }));
}
function deactivate(){if(client){notify('exit',{});client.kill();client=null;}}
module.exports={activate,deactivate};
