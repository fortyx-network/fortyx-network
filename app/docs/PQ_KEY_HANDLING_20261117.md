# PQ署名の鍵取り扱い是正レポート（2026-11-17）

対象: ML-DSA-65（FIPS 204）/ SLH-DSA-SHA2-128s（FIPS 205）の署名・検証における秘密鍵の一時ファイル書き出しを全廃し、メモリ内エンジンを正式経路化した。

## 1. 変更前の実態（コードで確認）

| 箇所 | 実態 |
|---|---|
| `fortress/crypto.py` 旧 `_pq_op()`（旧111–128行） | **既定経路**。`tempfile.TemporaryDirectory(prefix="fortress-pq-")` 内に `key.pem` として**秘密鍵PEMを書き出し**（chmod 600）、メッセージ・署名もファイル化して `openssl pkeyutl` を実行していた。署名のたびに秘密鍵がディスクに触れていた |
| `fortress/crypto.py` 旧 `sign()` / `verify()` | `FORTRESS_PQ_BACKEND=openssl-native` の時だけ `pq_native`（EVP）を使用。それ以外は上記CLI経路 |
| `fortress/pq_native.py` | OpenSSL ≥3.5 libcrypto を ctypes EVP で叩くメモリ内実装。ただし opt-in のみ、ML-DSA-65専用、未フォールバック（libcryptoがML-DSAを持たない環境では失敗） |
| `fortress/crypto.py` `_new_pq_wallet()` | `genpkey`/`pkey` をパイプ（stdin/stdout）で実行。**ディスク書き出しなし**（この方式自体は安全） |
| `fortress/crypto_router.py` | 署名方式のポリシー選択のみ。鍵の生成・変換は行わない（今回の変更対象外） |

## 2. 採用した設計

新規モジュール **`fortress/pq_lib.py`**（メモリ内エンジン＋PEM/DERコーデック）を追加し、全経路をメモリ内に統一した。

- **エンジン（優先順）**
  1. OpenSSL EVP（ctypes、`pq_native`）— libcrypto ≥3.5 がある環境では最速。libcrypto が ML-DSA を持たない（例: OpenSSL 3.0）場合は、同一プロセス内のライブラリエンジンへ自動フォールバックするよう `pq_native` を改修（従来は失敗していた）。
  2. ライブラリエンジン — `pqcrypto` 1.0（RustCrypto の ml-dsa / slh-dsa バインディング）と `dilithium-py`（純Python FIPS 204 参照実装）。シード→拡張秘密鍵の展開は dilithium-py が担う。
  3. **どちらも無ければ RuntimeError で失敗（fail closed）**。一時ファイル方式への黙示フォールバックは存在しない。
- **鍵形式は不変**：公開鍵 = PEM SPKI、秘密鍵 = PEM PKCS#8。アドレス導出・署名バイト列も不変（次節で実証）。
  - ML-DSA 秘密鍵は全 CHOICE 形式（[0] シード形式／拡張形式／both 形式）をパース。新規生成は OpenSSL 3.5 の `genpkey` 出力と構造・サイズまで一致する both 形式（SEQUENCE { seed OCTET STRING, 拡張 OCTET STRING }、PEM 5,604 バイト）。
  - SLH-DSA 秘密鍵は OpenSSL 3.5 と同じ「OCTET STRING に64バイトの FIPS 205 秘密鍵を直接格納」形式（PEM 168 バイト）。旧来のシードのみ形式も互換のためパース可能。
- **`fortress/crypto.py` の変更**
  - `_pq_op()` の一時ファイル＋subprocess 実装を**削除**し、同名・同契約（verify 成功時に `b"Verified Successfully"` を返し、不正署名で RuntimeError）のメモリ内シムに置換。アルゴリズムと鍵型の束縛（格下げ防止）は PEM の OID 照合で維持。
  - `sign()` / `verify()` は新ヘルパー `_pq_sign()` / `_pq_verify()` 経由に統一。`FORTRESS_PQ_BACKEND` は `openssl-native`（EVP強制）/ `library`（pq_lib強制）/ 既定 auto の意味に再定義。
  - `_new_pq_wallet()` は pq_lib のメモリ内生成を優先。CLI はパイプ方式の鍵生成フォールバックとしてのみ残置（秘密鍵をファイルに書くことは一切ない）。
  - モジュールから `tempfile` / `pathlib` 依存を除去。
- `fortress/storage.py` の `mkstemp` は台帳ファイルの原子的書き換え用であり、署名時の鍵素材ではないため対象外（従来通り）。

## 3. 互換性の実証（OpenSSL 3.5.4 をソースビルドして実物照合）

検証環境の OpenSSL 3.0.13 は ML-DSA 自体を持たないため、OpenSSL 3.5.4 を別途ビルドし、実物の鍵・署名と相互照合した。

| 検証 | 結果 |
|---|---|
| OpenSSL 生成 ML-DSA-65 鍵 → pq_lib で署名 → OpenSSL CLI で検証 | 成功（`Signature Verified Successfully`） |
| OpenSSL CLI で署名（3,309 バイト）→ pq_lib で検証 | 成功 |
| pq_lib 生成鍵（[0] シード形式）→ OpenSSL がインポート・署名・検証 | 成功（現行生成は both 形式で OpenSSL 出力と同サイズ 5,604 バイト） |
| OpenSSL 生成 SLH-DSA 鍵 → pq_lib で署名（7,856 バイト）→ OpenSSL で検証 | 成功 |
| pq_lib 生成 SLH 鍵 → OpenSSL がパース | 成功（PEM 168 バイトで同サイズ） |
| pqcrypto ⇔ dilithium-py の相互署名検証（独立2実装の一致） | 成功（鍵長 1952/4032、署名 3309 が FIPS 204 仕様通り） |

## 4. テスト証跡

新規テスト `tests/test_pq_key_handling_20261117.py`（7件）:

- 署名＋検証ラウンドトリップと改竄拒否（ML-DSA-65 / SLH-DSA、既定経路・環境変数なし）
- **ディスク書き出し監視**: TMPDIR 分離＋ `tempfile` 全 API へのブービートラップ＋ write モード `open()` の内容検査＋ subprocess 起動禁止を同時に仕掛けた状態で署名・検証し、秘密鍵素材が一切ファイル化されないことを確認（両アルゴリズム）
- **fail closed**: 全エンジンを無効化すると `sign()` が RuntimeError を送出し、CLI/一時ファイルへの黙示フォールバックが無いことを確認
- `_pq_op` シムの契約互換（署名長 3309、成功マーカー、改竄時 RuntimeError）
- `crypto.py` 本体に `tempfile` 参照が残っていないことの静的確認

全スイート結果（OpenSSL 3.0.13 / libcrypto に ML-DSA が無い本環境）:

| | 変更前（ベースライン） | 変更後 |
|---|---|---|
| pytest 全体 | 432 passed / **9 failed** / 6 skipped | **453 passed / 0 failed / 1 skipped**（454件 = 従来447 + 新規7） |

- 従来の9失敗は全て「OpenSSL 3.0 が ML-DSA 未対応」の環境起因だったが、メモリ内エンジンにより**実署名が動作するようになったため全て合格に転じた**。内訳: `test_pq_native_continuation`（CLI/EVP 相互運用）、`test_forte_auto_v150` の PQ 署名系 4件、`test_forte_compact_v160` 1件、`test_forte_verified_v170` 2件、`test_agent_capability_v190` の量子署名コントラクト 1件。SLH-DSA の `test_v020` も従来 skip だったものが実動作で合格。
- 残る 1 skipped は Z3 ソルバ未導入によるもの（`test_v110_security.py:173`、本変更と無関係の環境要因）。
- 備考: 初回実行時に `test_v020::test_multi_process_consensus_and_offline_sync[ed25519-demo]` が1度だけ失敗したが、OpenSSL ビルドの並行負荷下でのタイミング要因であり、単体再実行で合格（Ed25519 経路は本変更の対象外）。

VM 回帰（Rust 連携への影響なしを確認）:

- `scripts/test_rust_python_differential.py`: 224 ケース完全一致
- `scripts/test_rust_python_differential_v2.py`: 197 ケース、0 mismatches
- `scripts/test_rust_consensus_bridge_v230.py`: PASS（6ブロック）

## 5. 残る制約・注意事項

1. **依存パッケージの追加が必要**: `pqcrypto>=1.0` と `dilithium-py` を `pyproject.toml` の `dependencies` に追加すること（本レポート作成時点では未反映 — バージョン表記担当の作業と競合を避けるため別途対応）。未導入環境では ML-DSA は EVP（OpenSSL ≥3.5）があれば動作するが、両方無い環境では fail closed する（= PQ 署名は失敗し、古典署名への格下げは起きない）。
2. **プラットフォーム**: pqcrypto はホイール提供プラットフォーム（Linux x86_64 等）で導入可能。OpenSSL ≥3.5 がある環境では EVP が主経路となり pqcrypto なしでも ML-DSA は動作する。SLH-DSA は現状 pqcrypto が必須（EVP 経路は ML-DSA 専用）。
3. **性能**: dilithium-py フォールバック（シード展開・純Python署名）は参照実装のため低速。pqcrypto 導入環境ではそちらが使われる。EVP 環境が最速。
4. **メモリ内鍵の限界**: 秘密鍵はプロセスメモリ内に平文で存在する（従来通り）。スワップ／コアダンプ対策や HSM/KMS は別課題であり、本変更の範囲外。研究用デブネット前提・本番資産での使用禁止という位置付けは変わらない。
5. 鍵生成の CLI フォールバック（パイプ方式）は、pq_lib エンジンが一切無い環境でのみ使われ、`genpkey` の出力を stdout で受け取るため秘密鍵がファイルに触れることはない。不要と判断されれば削除可能だが、その場合 OpenSSL ≥3.5 も pqcrypto も無い環境では鍵生成も fail closed になる。
