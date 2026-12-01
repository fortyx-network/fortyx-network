# FORTE Language SDK v0.3.1 — 独立開発版

FORTYX NETWORKから独立した、FORTEプログラミング言語のコンパイラ・バイトコード検証器・オフライン実行器です。**FORTYXのノードやウォレットは不要**。Python 3.11以上で動作し、実行時の追加ライブラリはありません。

## すぐ試す

ZIPを解凍してフォルダ内のターミナルで実行。

### Windows

```bat
scripts\fortec.bat --version
scripts\fortec.bat check examples\forte_auto_v150.forte
scripts\fortec.bat run examples\forte_auto_v150.forte --function lock --args "{\"amount\":7}"
scripts\fortec.bat test examples\forte_auto_v150.forte --cases examples\quantum_vault.cases.json
```

### Linux/macOS

```sh
./scripts/fortec.sh --version
./scripts/fortec.sh check examples/forte_auto_v150.forte
./scripts/fortec.sh build examples/forte_auto_v150.forte --target fortyx --out output/vault.json
./scripts/fortec.sh run examples/forte_auto_v150.forte --function lock --args '{"amount":7}'
./scripts/fortec.sh test examples/forte_auto_v150.forte --cases examples/quantum_vault.cases.json
```

Pythonパッケージとして入れる場合は、同梱の `.whl` ファイルを `python -m pip install dist/forte_language_sdk-0.3.1-py3-none-any.whl` でインストールします。インストール後は `fortec` コマンドを直接呼び出せます。

## 現在できること

- FORTE契約の解析・静的検査・バイトコード生成
- `take` / `put` と `borrow` / `borrow_mut` の既存ルールの検査
- 署名・並列ポリシー宣言を保持したネイティブ向けJSON出力
- メモリ上の契約実行、ガス、イベント、戻り値、失敗時のロールバック
- JSONテストケースの連続実行と有限範囲のチェック
- 既存FORTYX FORTEの5サンプルとバイトコードハッシュ一致

## FORTE Studioの起動

WindowsではZIPを解凍し、フォルダ内で `scripts\fortec.bat studio` を実行します。Linux/macOSでは `./scripts/fortec.sh studio` を実行します。ブラウザで [127.0.0.1:8765](http://127.0.0.1:8765) を開きます。

## 共通IR・Ethereum・Solanaのビルド

```sh
fortec build examples/portable_counter.forte --target ir --out build/counter.ir.json
fortec verify-ir build/counter.ir.json
fortec build build/counter.ir.json --ir-input --target ethereum --solc solc --out build/counter.evm.json
fortec build build/counter.ir.json --ir-input --target hyperevm --solc solc --out build/counter.hyperevm.json
fortec build build/counter.ir.json --ir-input --target arc --solc solc --out build/counter.arc.json
fortec build build/counter.ir.json --ir-input --target solana --sbf-toolchain /path/to/platform-tools --source-dir build/solana --out build/counter.solana.json
fortec studio
```

- 共通IR v1は型付きスタックIRです。既存のFORTYXバイトコードとコードハッシュを保持します。
- EthereumはSolidityを出力します。 `--solc` に solc 0.8.28 を指定すると、ABIとデプロイ用EVMバイトコードも出力します。
- HyperEVMはEthereumと同じParis向けバイトコードとABIを生成し、メインネット（999）・テストネット（998）の設定をJSONに含めます。SDK内の検証はローカルEVMで実施しました。
- Arcは `--target arc` で指定できます。ABI、Paris EVMバイトコード、USDCをガス通貨とするメインネット（5042）とテストネット（5042002）の設定を出力します。StudioはArc向けソース成果物を保存できます。
- SolanaはRustを出力します。 `--source-dir` で依存ロック付きのcrateを保存できます。 `--sbf-toolchain` にAnza platform-tools v1.52の展開先を指定すると、sBPF ELFを出力します。
- FORTE Studioは [127.0.0.1:8765](http://127.0.0.1:8765) で開きます。編集、ソースの保存、検証、ローカルVM実行、トレース、成果物のダウンロードに対応します。チェーン用バイナリを生成する場合はCLIを使います。

外部チェーン向けの対象は `u64`・`bool` の契約です。状態、権限、分岐、短絡評価、演算、戻り値、イベント、不変条件に対応します。FORTE固有の署名・並列設定やリソース、アドレス、コントラクト間呼び出しを使う契約は外部向けのビルド時に拒否します。

EthereumはローカルGanache、SolanaはローカルLiteSVMで検証した研究用Alpha版です。両チェーンのコンパイル済みサンプルは `examples/artifacts/` にあります。仕様と結果は `docs/IR_V1.md`、`docs/CHAIN_ABI.md`、`docs/TEST_RESULTS.md` にあります。

## NEAR・Bitcoin

NEARのRustプロジェクトは次のコマンドで生成できます。Studioの出力先にもNEARを追加しました。

```sh
fortec build examples/secure_counter_v05.forte --target near --source-dir build/near --out build/near.json
cd build/near
sh build-near.sh
```

同梱の `examples/artifacts/secure_counter.near.wasm` はRust 1.88でビルドし、模擬NEARホストと公開NEARテストネットで検証したサンプルです。

NEAR向けは `u64`・`bool` の状態と引数、条件分岐、権限制御に対応します。初期化はコントラクトアカウント自身から呼び出します。ビュー、戻り値、イベント、不変条件、FORTYX固有ポリシーを使う契約はビルド時にエラーを返します。

Bitcoinは署名条件と任意のCLTV・CSVタイムロックを持つ専用プロファイルを使います。

```sh
fortec bitcoin-forte examples/bitcoin_vault.forte --out build/tapscript.json
fortec bitcoin-policy examples/bitcoin_taproot_policy.json --out build/policy.json
fortec bitcoin-address examples/bitcoin_vault.forte --network regtest --internal-key PUBLIC_KEY_HEX --out build/p2tr.json
```

`PUBLIC_KEY_HEX` は32バイトのx-only公開鍵です。Bitcoinの出力はオフラインで生成したスクリプト、アドレス、コントロールブロックです。同梱のBitcoin Core regtest検証では、テスト鍵で署名したCLTV・CSV支出を確認しています。SDK本体はオフラインで成果物を生成します。

## Arc USDC・HyperCore注文

```sh
fortec build examples/portable_counter.forte --target arc --chain-actions --solc solc --out counter.arc.json
fortec build examples/portable_counter.forte --target hyperevm --chain-actions --solc solc --out counter.hyperevm.json
```

ArcではネイティブUSDC送金、ERC-20の `transfer`・`transferFrom`・`balanceOf` を使用できます。HyperCoreでは指値注文とクライアント注文IDによる取消を送信できます。変更系の関数はデプロイしたオーナーのみ呼び出せます。呼び出し方法と単位は `docs/CHAIN_ACTIONS.md` を参照してください。

## v0.4.2 オフラインデバッガー更新

`forte_lang.debug_inspector` にトレースのページ送り・命令フィルタ・状態差分を追加しました。トレース上限の検証と、実際に記録を超過したときだけの切り詰め通知にも対応しています。VMのライブ停止・再開機能ではありません。
