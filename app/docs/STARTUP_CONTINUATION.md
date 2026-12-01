> ※ 本書は FORTRESS L1 v2.3.0 継続版時点の起動手順です。現行リリースは **FORTYX NETWORK v1.4**（2026-11-17、README.md 参照）。

# FORTRESS L1 v2.3.0 継続開発版の起動手順

**MAINNET NO-GO。以下はローカル開発用。** Python 3.11以上。Rustとrevmの再現には検証に使用したRust 1.100.0を使用。ML-DSA-65を使う場合はOpenSSL 3.5以上をPATHに通す。WindowsでRustをビルドする場合はVisual Studio Build ToolsのC++ツールチェーンを用意する。

## Linux

展開したZIPの `FORTRESS_L1_v2.3.0` ディレクトリで実行する。

```bash
python3 scripts/verify_source_manifest.py
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
rustup toolchain install 1.100.0 --profile minimal
cargo +1.100.0 build --locked --release --manifest-path rust/fortress-engine/Cargo.toml --bin forte_runner
export FORTRESS_VM_BACKEND=rust-verify
python -m fortress.launcher --home .fortress-continuation-lab --no-browser
```

## Windows PowerShell

展開したZIPの `FORTRESS_L1_v2.3.0` ディレクトリで実行する。仮想環境を有効化せず、環境内のPythonを直接呼ぶ手順。

```powershell
py -3 scripts/verify_source_manifest.py
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
rustup toolchain install 1.100.0 --profile minimal
cargo +1.100.0 build --locked --release --manifest-path rust/fortress-engine/Cargo.toml --bin forte_runner
$env:FORTRESS_VM_BACKEND = 'rust-verify'
.\.venv\Scripts\python.exe -m fortress.launcher --home .fortress-continuation-lab --no-browser
```

Explorerは `http://127.0.0.1:8765`。ランチャーが4つのバリデータプロセスを起動する。既存の開発台帳と混ざらないよう、例では独立した作業ディレクトリを指定した。Python既定モードでの起動は `FORTRESS_VM_BACKEND` を設定せず実行できる。通常の起動を確認したOSはLinux。Windows実機は未実行。

## 検証の再現

以下は仮想環境のPythonで実行する。Windowsは `python` を `.\.venv\Scripts\python.exe` に置き換える。差分スクリプトを単独で実行する際は `FORTRESS_VM_BACKEND` を環境から外す。4ループバックIPを使うクラスタテストはLinux専用。

```text
python -m pytest -q tests
cargo +1.100.0 test --locked --manifest-path rust/fortress-engine/Cargo.toml --all-targets
python scripts/test_rust_python_differential.py
python scripts/test_rust_consensus_bridge_v230.py
python scripts/test_cluster_isolation_v230.py --rust
python scripts/test_evm_lab_http.py
cargo +1.100.0 test --locked --manifest-path rust/fortress-evm-revm/Cargo.toml
cargo +1.100.0 run --locked --manifest-path rust/fortress-evm-revm/Cargo.toml
python -m fortress.production_check
```

`production_check` は終了コード2で `NO-GO` を返す設計。`docs/CONTINUATION_RESULTS.md` に測定条件と未達事項を記載した。ZIP自体のSHA-256はLinuxの `sha256sum ZIP名` またはWindowsの `Get-FileHash ZIP名 -Algorithm SHA256` で取得できる。
