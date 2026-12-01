# ブラウザウォレット ML-DSA-65 化（2026-11-17）

## 概要

FYXブラウザウォレット（`fortress/ui/fyx_wallet_v13.js` + `index.html`）は従来
Ed25519 WebCrypto のみで、耐量子ではありませんでした（サーバ側は ML-DSA-65 対応済み）。
今回、ブラウザ側でも **ML-DSA-65（FIPS 204）を既定**とし、Python 実装と
バイト互換になるよう実装しました。Ed25519 は「開発用レガシー・耐量子ではない」と
明示ラベルした選択肢として残しています。

## 採用ライブラリ

- **@noble/post-quantum 0.7.1**（`ml_dsa65` のみ使用）＋ **@noble/hashes 2.4.0**（`sha3_256` のみ使用）
  - npm レジストリから取得し、esbuild で単一 IIFE にバンドル（minify）して
    `fyx_wallet_v13.js` の先頭に同梱。**CDN不使用・オフライン動作**。
  - バンドル単体は **22.7 KB**。ウォレットファイル全体は 10,223 → **44,758 バイト**。
  - MIT ライセンス表記をバンドル冒頭に保持。
- 同梱先を新規ファイルではなく `fyx_wallet_v13.js` 本体にした理由：
  `fortress/dashboard.py` の静的配信は固定許可リスト（`RESOURCES`）方式で、
  新規ファイルは配信されません（dashboard.py は本タスクの編集範囲外）。
  既存の配信経路のまま動く形にしています。

## Python 側形式との一致（出典付き）

| 項目 | Python 実装 | ブラウザ実装 |
|---|---|---|
| 公開鍵 | `fortress/crypto.py` `new_wallet()`：OpenSSL SPKI PEM の hex | noble の raw 公開鍵（1952B）に SPKI DER 前置（RFC 9903、OID 2.16.840.1.101.3.4.3.18）を付け PEM 化 |
| 秘密鍵 | 同上：PKCS#8 PEM（シード形式）の hex | 32バイトシードから PKCS#8（シード形式）DER を構築し PEM 化 |
| アドレス | `fortress/crypto.py` `address()`（77–88行目）：`"fort1" + sha3_256("ML-DSA-65:" + 公開鍵PEMバイト列).hexdigest()[:40]` | 同一式をローカル計算（従来の `/api/wallet/derive` は Ed25519 専用のため PQ では不使用） |
| 署名対象 | `fortress/core.py` 14行目 `DOMAIN_TX = b"FORTRESS/DEVNET/TX/V1\0"` ＋ `crypto.canonical(tx)`（sort_keys・区切り `,`/`:` の JSON） | 従来ウォレットの `stable()` が同一 canonical 形式を生成（変更なし）。署名前にドメイン文字列を連結 |
| 署名 | `openssl pkeyutl -sign -rawin`（純 ML-DSA、事前ハッシュなし・空コンテキスト）／`pq_native.py` の EVP 経路 | noble `ml_dsa65.sign`（同一仕様） |

DER/PEM 構築の正しさは、Node 同梱 **OpenSSL 3.5.9** の export との
バイト単位一致で担保しています（下記 A2a/A2b）。

## ウォレットの挙動

- 新規作成：方式セレクタで **ML-DSA-65 が既定**。32バイトシードを
  `crypto.getRandomValues` で生成し、Python 形式のレコード
  `{v:2, algorithm:'ML-DSA-65', address, publicHex(=公開鍵PEM hex), seedHex}` を
  IndexedDB（従来と同じ DB・ストア・genesis ハッシュキー）に保存。
  作成時にシードを一度だけ画面表示します。
- インポート：32バイトシード hex、または **Python 形式ウォレットの
  `private_key`（PKCS#8 PEM の hex）** を受け付け、シードを取り出して復元します。
  つまり Python CLI で作ったウォレットをブラウザへ、ブラウザで作ったウォレットを
  Python へ、そのまま持ち運べます。
- 署名送信：`auth = {algorithm:'ML-DSA-65', public_key: 公開鍵PEM hex, signature}` を
  従来と同じ送信フロー（transfer / delegate 系すべて）に載せます。
- **既存の Ed25519 ウォレットへの影響：なし。** 既存レコード（`algorithm` 欄なし・
  CryptoKey 保存）はそのまま読み込まれ、Ed25519 として動作します（loadWallet で判別）。
  1 genesis につき 1 ウォレットの制約も従来通りで、PQ ウォレットを新規作成するには
  既存レコードのないネットが必要です（上書きはしません）。

## セキュリティ上の正直な変更点

- Ed25519 鍵は WebCrypto の**非抽出型**でしたが、ML-DSA-65 は現行ブラウザの
  WebCrypto で扱えないため、シードは IndexedDB に**抽出可能な文字列**として
  保存されます（同一オリジンのスクリプトからは読み取り可能）。UI 文言で
  開発専用・実資産禁止を明示しています。本番品質の鍵保管ではありません。

## 相互検証（scripts/test_browser_wallet_pq_crosscheck.mjs）

配布される `fyx_wallet_v13.js` そのものを Node vm に読み込み（ブラウザ stub・
境界は hex 文字列のみ）、Python 実コード経路と相互検証しました。
**全20アサーション合格**（再実行可能：`node scripts/test_browser_wallet_pq_crosscheck.mjs`）。

- A1: 鍵生成 — noble(seed) の公開鍵 == dilithium-py(seed) の公開鍵
- A2a/A2b: JS 構築の SPKI / PKCS#8 PEM が OpenSSL 3.5 の export と**バイト完全一致**
- A3: アドレス — `fortress.crypto.address()` == JS 導出
  （seed=07×32 の例：`fort1aa204832c3e0a2c79a2b2bc986cdb22eb52e076c`）
- A4a: 送金メッセージ — `fortress.core.payload_tx + canonical + DOMAIN_TX` == JS 構築
- A4b: JS 署名 → `fortress.crypto.verify()` で **True**（`FORTRESS_PQ_BACKEND=openssl-native`、
  pq_native 経由 OpenSSL 3.5.8 で実コード経路を検証）
- A4c/A4d: JS 署名 → pqcrypto / dilithium-py（独立 FIPS 204 実装）でも検証成功
- A4e: 金額改ざん → `fortress.crypto.verify()` が **False**（拒否）
- A5a/A5b: Python 署名（`fortress.crypto.sign`、JS 製 PKCS#8 ウォレット使用）→ JS(noble) で検証成功
- A5c: Python 署名は別メッセージでは JS 側で拒否
- A6a–A6d: OpenSSL 生成ウォレット（`genpkey` 形式）を JS にインポート →
  シード抽出・アドレス一致・JS 署名の `fortress.crypto.verify()` 成功
- 冒頭4件：ファイル読込無事（Ed25519 フロー不破壊）、TX ドメイン文字列の保持など

補足：サンドボックスのシステム OpenSSL は 3.0.13（ML-DSA 不可）のため、
Python 検証では pq_native の `find_library` を OpenSSL 3.5.8 の libcrypto
（サイドカー配置分）へ向けました。OpenSSL ≥3.5 が標準の環境ではこの細工は不要で、
CLI 経路・EVP 経路ともそのまま動きます。これは既知の環境制約であり、
コード側の欠陥ではありません。

既存テストへの影響：`tests/test_fyx_gateway_v130.py`（ウォレットJS配信を含む）
**5 passed** を確認。

## 残課題・範囲外の指摘

1. **サーバ側の自己申告が古い**：`fortress/dashboard.py` の `/api/services` は
   `browser_wallet_algorithm: 'ed25519-demo only'` を返し続けます（dashboard.py は
   本タスクの編集範囲外のため未変更）。実態と食い違うので、担当側での更新が望ましいです。
2. **サーバ側での受付はサーバの OpenSSL に依存**：ブラウザが作る ML-DSA-65 署名付き
   tx の検証は、提出先ノードの OpenSSL ≥3.5（または pq_native 有効化）が前提です。
   これは従来の Python クライアントと同じ前提です。
3. **鍵保管の本番品質化は未達**：上記の通りシードは抽出可能な形で IndexedDB に
   保存されます。パスフレーズ暗号化や WebAuthn 連携は今後の課題です。
4. **FN-DSA / SLH-DSA のブラウザ対応はなし**（サーバ側でも SLH は実験扱い、
   FN-DSA は未実装のため対象外）。
5. 実ブラウザ（Safari/Chrome）での手動 E2E は未実施。検証は Node vm 上の
   ロード＋暗号相互検証までで、IndexedDB を含む実機フローは所有者環境での
   確認が残ります。
6. 並行作業中の別エージェントによる `fortress/crypto.py` の編集（同時刻帯に更新あり）は、
   本検証の実行時点の内容で全て合格しており、API 互換性に問題は出ていません。
   ただし crypto 側の変更が今後も続く場合は、本 cross-check の再実行が推奨です。
