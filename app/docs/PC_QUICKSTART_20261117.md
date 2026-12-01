# PC で FORTYX を起動する（Windows ノートPC向け）

対象: 手元の Windows ノートPCで研究 devnet を触るための最短手順。
想定スペック: 4コア / 16GB メモリ / SSD（Ryzen 5 3500U 級で十分）。
**研究用 devnet です。実資産・本番の秘密鍵は絶対に使わないでください。**

## 0. 前提

- Windows 10 / 11
- **Python 3.11 以上**（python.org から。インストーラで「Add python.exe to PATH」にチェック）
- 空き容量 数GB
- Rust は最初は不要（Python だけで全部触れる。ベンチを取り直す時だけ §6）

## 1. 起動（ダッシュボード）

1. zip を任意のフォルダに展開する（例: `C:\fortyx\`）
2. **`START_FORTYX_NETWORK.bat` をダブルクリック**
   - 初回だけ依存パッケージが自動で入る（`pip install -e .` 相当、数分かかることがある）
   - 黒いコンソールが開いたままになるのが正常（閉じると停止する）
3. ブラウザで **http://127.0.0.1:8765** を開く
   - 画面右上の言語セレクトで EN / 中文 / 한국어 に切替可能（既定は日本語）

データは展開フォルダ内の `.fortyx-fyx-devnet` に保存される。
**最初からやり直したい時は、停止してからこのフォルダを削除**すれば初期化できる。

## 2. ウォレットを作って送金してみる

1. ダッシュボードのウォレット画面で新規作成
   - パスワードは **12文字以上**。24単語のニーモニックは必ず控える（これが唯一の復旧手段）
   - 既定の署名は ML-DSA-65（耐量子）。アドレスは `fort1…` で始まる
2. フォーセットでテスト用 FYX を受け取る（§3 のサービス版が必要）
3. 別ウォレットを作って少量送金 → エクスプローラ/ダッシュボードで着金確認

## 3. フォーセット付きで起動（サービス一式）

**`START_FORTYX_SERVICES_LOCAL.bat`** をダブルクリック。
フォーセット等の devnet サービスが有効になる。

- こちらは保存先が `.fortyx-fyx-v13-devnet` と**別**なので、§1 とは残高もウォレットも別世界になる（混ざらない、仕様）
- **絶対に LAN やインターネットに公開しないこと**（フォーセットは誰でも汲める前提の研究用）

## 4. エクスプローラ（任意）

別ターミナル（展開フォルダで）:

```bat
python -m fortress.explorer_service
```

ブラウザで **http://127.0.0.1:8770** 。ブロック・取引・STARK プールの公開集計が見られる。

## 5. CLI で触る（任意）

展開フォルダでターミナルを開いて:

```bat
python -m fortress.network --home .fortyx-fyx-devnet wallet alice
python -m fortress.network --home .fortyx-fyx-devnet faucet --to <fort1アドレス> --amount 100
python -m fortress.network --home .fortyx-fyx-devnet send --from-wallet alice --to <fort1アドレス> --amount 10
```

## 6. 実機ベンチの取り直し（任意・Rust が必要）

開発環境（共有 1.5 コア）では測り切れなかった2件は、この PC なら静かな状態で測れる:

```bat
:: Dandelion++ の観測者テスト（発信元が観測者に当たる割合）
cargo test --manifest-path rust\fortress-p2p\Cargo.toml --release --test dandelion -- --nocapture

:: Rust ノード一式のテスト
cargo test --manifest-path rust\fortress-node\Cargo.toml --release
```

- 初回ビルドは P2P まわりが重く、数十分かかることがある（AC 電源推奨）
- 数値が開発環境の記録（TPS・観測者割合）と大きく違ったら、それが実機の正しい数字

## 7. 止め方

起動したコンソールで **Ctrl+C**、またはウィンドウを閉じる。常駐サービスにはならない。

## 8. トラブル

| 症状 | 対処 |
|---|---|
| 「Python 3.11+ is required」 | Python を入れ直し、「Add to PATH」を有効化。新しいターミナルで `python --version` が出ることを確認 |
| 8765 が開けない / 使用中 | 他の起動中コンソールを閉じる。それでも駄目なら再起動 |
| `production_check` が NO-GO（終了コード2） | **正常**。研究 devnet の正しい結果 |
| 鍵が平文だと起動を拒否される | 仕様。loopback 以外に晒す構成では Vault 暗号化が必須（このガイドの範囲では起きない） |
| 初回に Windows Defender / ファイアウォールの確認が出る | ローカル接続のみ許可でよい。**公開ネットワーク側は許可しない** |
| ウォレットのパスワードを忘れた | ニーモニックから復旧。それも無ければ復旧不可（研究用 FYX のみで使うこと） |

## 9. やってはいけない

- 実資産・本番秘密鍵の投入
- ポートの外部公開（8765 / 8770 とも loopback 前提）
- このパッケージを「監査済み製品」として扱うこと（外部監査は未実施、MAINNET NO-GO）
