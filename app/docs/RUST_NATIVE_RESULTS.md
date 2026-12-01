> ※ 本書は FORTRESS L1 v2.3.0 継続版時点の記録です。現行リリースは **FORTYX NETWORK v1.4**（2026-11-17、README.md 参照）。

# FORTEのRust単独実行モード

**MAINNET NO-GO。** FORTRESS L1 v2.3.0 継続版。チェーンID・genesis形式・署名・状態ルート形式は従来どおり。テストには使い捨てのローカル台帳を使用した。

## 実行経路

`FORTRESS_VM_BACKEND=rust-native` を指定したノードでは、ブロック内のFORTE契約呼び出しや履歴の再実行をRust VMが処理する。Python側は署名・nonce・AIエージェント権限の検査、既存FORTEバイトコード検証、Rustへの契約スナップショットの受け渡し、結果の型・ガス・資産保存・イベント形式の検査を担当する。Pythonの契約インタープリターによる先行実行やエラー時の代替実行は行わない。既定の実行モードは従来のPythonで、比較運用には既存の `rust-verify` を使える。

Rustは子契約のストレージ更新を処理し、失敗した呼出全体の書き込みを破棄する。スナップショットには静的に参照され得る契約を含め、4フレームまで探索する。分岐のどちらに進むかはRust VMが決める。この設計では、実行時に通らない分岐の契約も転送サイズに含まれる。入出力の200,000バイト上限とサブプロセスのタイムアウトは研究用の実装制限であり、大きな呼出グラフに対する全面互換性は未確認。CLIの照会や開発者ツールにはPython実行経路が残る。

## 再現手順

`docs/STARTUP_CONTINUATION.md` の手順で release 版 `forte_runner` をビルドする。Linuxは以下のようにローカルデブネットを起動する。

```bash
FORTRESS_VM_BACKEND=rust-native python -m fortress.launcher --home .fortress-rust-native --no-browser
```

Windows PowerShellでは前述の起動手順で環境変数の値を `rust-native` に変更する。実機検証はLinux x86-64で実施した。

```bash
python scripts/test_rust_consensus_bridge_v230.py
python scripts/test_cluster_isolation_v230.py --mixed
python scripts/test_rust_python_differential.py
```

## 検証したこと

- Python既定モードと `rust-native` モードで、それぞれ全407テストと4サブテストが成功した。Rustテスト12件と差分224ケースも成功した。
- 最初の全件実行では、Rustの `require` に対するエラー表示が従来の表示と一致せず1件が失敗した。実行エラーと不変条件エラーの表示を合わせ、全件再実行した。

- 同じ6ブロックをPythonとRustでそれぞれ構築して再実行し、ブロック、証明書、状態を含む台帳全体が一致した。Rust側はPython契約インタープリターを呼び出した時点でテストに失敗するよう計装した。
- 同一ホスト上のmTLS環境でRust 2ノード・Python 2ノードが `INVOKE` を確定し、4/4で状態ルートが一致した。同じクラスタで停止、リーダー交代、再起動同期、2ノード停止中の確定拒否も確認した。
- ランナー不在時のフォールバック拒否、対象外アドレスへの書き込み、ガス値の型違反、資産保存違反、不明イベントを拒否する回帰テストを追加した。

revmのBFT統合、MetaMask実機、分散シャード合意、中央調整役の撤廃、実WAN・Windowsの検証は未完。性能データは前回検証分で、この変更による確定TPSの再計測は含まない。
