# FORTE VS Code extension (experimental)

Install Python 3.11+ and `pip install -e .` from SDK root. Open `editors/vscode-forte` in VS Code and press F5 to launch an Extension Development Host (or package with `vsce`). Open a `.forte` file to get diagnostics, keyword/symbol completion, and go-to-definition for local declarations. Configure `forte.pythonPath` if Python is not on PATH. No cloud service is required.

Limitations: completion is lexical rather than type-aware; definition lookup is same-file and regex-based; compiler diagnostics currently report on the first line.
