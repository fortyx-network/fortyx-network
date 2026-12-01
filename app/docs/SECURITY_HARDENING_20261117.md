# セキュリティ強化レポート — 2026-11-17（Task F）

オーナー承認済みの堅牢化バッチ（全6項目）の実装記録。対象は作業コピー
`fortyx-v1.4-dev`。設計方針は「防御は新規モジュールに実装し、共有ファイルへは
薄い統合編集のみ」。

**正直な前提**: これは開発元自身による自己テスト・自己点検であり、外部監査や
第三者侵入テストの代替ではない。`production_check` の NO-GO 判定
（`mainnet_ready: false`）は本バッチ後も変わらない。

## 新規ファイル

| ファイル | 役割 |
|---|---|
| `fortress/admission.py` | 項目1: 安価チェック先行の受付（admission） |
| `fortress/net_guard.py` | 項目2: レート/接続/ペイロードガード |
| `fortress/security_log.py` | 項目6: 構造化セキュリティイベントログ＋カウンタ |
| `fortress/key_policy.py` | 項目5: 起動時鍵ポリシー強制 |
| `scripts/fuzz_parsers_20261117.py` | 項目3: パーサファザー |
| `scripts/self_pentest_20261117.py` | 項目4: 自己侵入テスト実行ランナー |
| `tests/test_security_hardening_20261117.py` | 項目1/2/5/6＋パーサの単体テスト 25件 |
| `tests/test_self_pentest_20261117.py` | 項目4の侵入テスト 11件 |

統合編集（薄く・加算のみ）: `fortress/network.py`（serve に鍵ポリシー＋ガード＋
admission フック＋署名失敗記録）、`fortress/fyx_gateway.py`（submit に
precheck 1行）、`fortress/production_check.py`（security_events 集計）、
`fortress/storage.py`（項目3の修正1件）。

## 項目1: 受付順序（署名検証 DoS 対策）

**問題**: `core.apply_tx` は nonce/残高チェックより前に ML-DSA-65 署名検証を
行っており、不正トランザクションで検証 CPU を浪費させることができた。

**設計** (`fortress/admission.py`): 署名検証を一切含まない安価チェックを
全て先に実行する `precheck_tx` を新設し、入口経路に統合した。

チェック順: ①直列化サイズ上限 → ②厳密スキーマ → ③チェーンID/種別 →
④auth 構造（型のみ）→ ⑤送信者導出（公開鍵ハッシュ）と所有バインディング →
⑥宛先アドレス形式 → ⑦整数範囲と手数料一致 → ⑧nonce ウィンドウ（次nonce
ちょうど。一括提案ではバッチ内進行を追跡）→ ⑨残高プリチェック（純粋に
事前状態で決まる種別のみ。委任ステーキング系は実行依存のため対象外と明記）
→ ⑩送信者レート制限（トークンバケット）。

統合点: `network.serve` の POST ハンドラ（/vote・/bft/propose・/bft/prevote・
/bft/precommit へ `admission.guard_proposal` を dispatch 前に挿入）と
`fyx_gateway.DevnetGateway.submit`（`apply_tx` 直前に `precheck_tx`）。

**テスト**: `fortress.core.verify` にスパイを仕掛け、nonce 不正・残高不足＋
偽署名・過大サイズ・チェーン違い・スキーマ欠落の各ケースで「検証関数が
1回も呼ばれずに拒否される」ことを assert。正署名だが署名だけ不正なケースは
precheck を通過し `apply_tx` で検証が実行されることも assert。バッチ内
nonce 進行（1,2 は可・逆順は不可）も検証。全て合格。

## 項目2: 接続・レート制限

**設計** (`fortress/net_guard.py` の `RequestGuard`): 送信元IPごとの
(a) 論理リクエストのトークンバケット、(b) 同時接続数上限（accept 時確保・
ハンドラ終了時解放）、(c) ペイロード上限（バイト数＋JSON ネスティング深さを
パース前の安価スキャンで判定。深さ超過は早期打ち切り）、(d) アイドル
タイムアウト（従来ハードコード 8 秒を env 化）。

TPS 最適化（keep-alive 接続プール）との両立: レート制限は TCP 接続ではなく
**論理リクエスト**を数えるため、プール済み接続は制限で切断されない。接続数
上限もプールの常駐本数（ピア数程度）を十分上回る既定値にした。

既定値（env で変更可）: `FORTYX_NET_GUARD=1`（0で無効）、
`FORTYX_NET_RATE_PER_SEC=300`、`FORTYX_NET_RATE_BURST=600`、
`FORTYX_NET_MAX_CONN_PER_IP=32`、`FORTYX_NET_MAX_MESSAGE_BYTES=16000000`、
`FORTYX_NET_MAX_DEPTH=64`、`FORTYX_NET_IDLE_TIMEOUT_SEC=8`。
既定値は同一ホスト lab（全バリデータが 127.0.0.1 を共有、ベンチ実測
約120 req/s/ノード）を妨げない水準で、フラッドだけを止める。

**テスト**: 単体（バケット消費/補充、接続上限、ペイロード境界、無効化時の
透過性、ログ記録）＋ HTTP 実測（項目4のレート制限テスト: フラッド元は
429・別送信元 127.0.0.2 は 200・補充後に回復）。

**性能影響**: 持続ベンチ（10秒・40tx/ブロック）で guard ON 56〜60 TPS /
OFF 44 TPS（ばらつきの範囲内で劣化なし）。絶対値が TPS レポートの
約378（Ed25519時）より低いのは、既定署名が ML-DSA-65 に変わったことと
共有 CPU 競合によるもので、ガード起因ではない。

## 項目3: パーサファジング

**設計** (`scripts/fuzz_parsers_20261117.py`): シード固定（20261117）の
決定的ファザー。対象は `network._loads_strict`（BFT/RPC 受信）と
`storage.load`（永続 JSON）。生成器は切断、バイト反転、重複キー、
NaN/Infinity、巨大整数（2万桁）、深いネスティング（深さ5000等）、
型混同、巨大配列/文字列、エンコーディング攻撃、括弧フラッド、構造的変異。

**結果**: 3,000 ケース × 2 パーサ = **6,000 ラン、findings 0**
（受理 2,277 / クリーンな拒否 3,723、未処理例外・時間超過なし）。

**発見と修正**: `storage.load` は極端なネスティング（深さ約2万以上）で
`RecursionError` が素通りしたため、ValueError へ変換する修正を
`fortress/storage.py` に入れた（`_loads_strict` は既に対策済みだった）。
ファザーは修正後 0 findings。

## 項目4: 自己侵入テスト

`tests/test_self_pentest_20261117.py`（実バリデータをサブプロセス起動し
HTTP/mTLS で攻撃）＋ `scripts/self_pentest_20261117.py`（JSON チェック
リスト出力ランナー）。**11/11 全合格**:

| # | チェック | 結果 |
|---|---|---|
| 1 | /status 正常応答 | PASS |
| 2 | 偽造した提案者認証（攻撃者鍵で署名）→ 409 | PASS |
| 3 | 改竄した提案（金額書き換え）→ 409 | PASS |
| 4 | コミット済み tx のリプレイ → 拒否 | PASS |
| 5 | 未知/管理系パス → 404、範囲外ページ → 400（500 にはならない） | PASS |
| 6 | 不正 JSON / 深いネスティング / 過大ボディ → クリーンな 409、サーバ継続稼働 | PASS |
| 7 | mTLS ポートへの平文 HTTP → 拒否 | PASS |
| 8 | クライアント証明書なし HTTPS → 拒否 | PASS |
| 9 | 正規 mTLS クライアント → 応答 | PASS |
| 10 | フラッド元は 429・別送信元は 200・補充後に回復 | PASS |
| 11 | 攻撃が各ノードの security-events.jsonl に記録される | PASS |

## 項目5: 鍵の強制

**設計** (`fortress/key_policy.py`、`network.serve` 起動時に
`Node` 構築より前に強制):

- **パーミッション**: POSIX では鍵ファイルの group/other アクセスを
  常時禁止（違反は起動拒否。`storage.save(secret=True)` の 0600 と整合）。
  Windows ではスキップ（ACL のため、文書化済み）。
- **暗号化**: 段階的強制（下記「設計判断」参照）。ネットワーク露出
  （loopback 以外への bind）では平文鍵を**起動拒否**。例外は開発専用
  オーバーライド `FORTYX_ALLOW_PLAINTEXT_KEYS=1` のみ（stderr に警告表示＋
  イベント記録）。loopback のみの lab 起動では平文でも起動するが、必ず
  stderr 警告と `key_policy_override` イベントを残す（無言の格下げなし）。

**設計判断（経緯を正直に記録）**: 当初は露出形態を問わず平文を全面拒否に
したが、リポジトリ内のマルチプロセス系テスト 8 件（全て平文 lab 鍵＋
loopback 起動）が起動拒否で落ちた。危険な構成は「ネットワークに面した
ノード上の署名鍵」であり、`serve()` 自身が既に bind 先で要求水準を
分けている（非 loopback は mTLS＋BFT-lab 必須）ため、鍵ポリシーも同じ
露出ベースの段階制に揃えた。パーミッション強制は無条件。最終的に
全スイート緑（後述）。

**テスト**: 露出時平文→拒否、loopback 平文→警告付きで起動、オーバーライド
明示、暗号化鍵→合格、0644→拒否、ファイル欠落→拒否。

## 項目6: 異常ログ

**設計** (`fortress/security_log.py`): ノードごとの
`security-events.jsonl`（JSON Lines、追記専用、イベント毎 flush）に
`admission_reject`（理由コード付き）、`rate_limit_trip`、`conn_limit_trip`、
`payload_reject`、`sig_verify_failure`、`sig_failure_spike`、
`key_policy_override/refused` を記録。署名失敗はスライディングウィンドウ
（既定 60 秒/50 件、`FORTYX_SIG_SPIKE_THRESHOLD` 等で変更可）でスパイクを
検出し、ウィンドウ毎に 1 回だけ `sig_failure_spike` を発する。
`serve` の POST 例外処理に署名失敗の記録フック（"signature" を含む拒否）を
入れた。カウンタは `production_check` の `local_checks.security_events`
に集計表示される（情報表示のみで ok 判定には影響しない）。

**テスト**: JSONL 書式と集計、理由別カウンタ、スパイク検出（閾値到達で
1回・同一ウィンドウ内では再発しない）、production_check への集計反映。

## 全体テスト結果

- 新規テスト: **36 件**（単体 25＋侵入 11）全合格。
- パーサファザー: **6,000 ラン、findings 0**。
- 全スイート（最終実行）: **518 passed / 1 skipped / 0 failed**
  （4 subtests passed）。提示ベースライン（432 passed / 9 env-failed /
  6 skipped）比で悪化なし。件数増は並行作業（他エージェントの変更・
  テスト追加）と本バッチ分を含む。なお開発中、共有 CPU の高負荷時に
  マルチプロセス系テストでクォーラム・タイムアウトの揺らぎを観測したが、
  単体実行および最終全スイート実行では全て合格しており、堅牢化変更に
  起因する失敗ではない。

## 直せなかった / 他担当ファイルの所見（フック文書化）

1. **`core.apply_tx` 自体の内部順序**（合意担当ファイル）: `apply_tx` を
   ライブラリとして直接呼ぶ経路では、依然として署名検証が nonce/残高
   チェックより先に走る。本バッチで実際の入口（HTTP ハンドラ・FYX
   ゲートウェイ）は precheck 経由に直したが、直接呼び出し側は
   `admission.precheck_tx(state, tx)` を先に呼ぶか
   `admission.admit_tx(...)` を使うこと（1行フック）。
2. **`fortress/evm_consensus_rpc.py` の Handler**（EVM 担当ファイル、
   357 行目付近）: net_guard 未統合。フックは、サーバ生成時に
   `guard = net_guard.from_env()` を作り、`do_POST` 先頭で
   `guard.check_request(self.client_address[0], self.path)`（Reject 時
   429）、本文パース前に `guard.check_payload(raw)` を呼ぶ 3 行。
3. **`fortress/dashboard.py` の explorer Handler**（UI 側サーフェス、
   520 行目付近）: 同上。loopback 前提の研究用 UI のため優先度は低いが、
   公開経路に置く場合は同じガードが必須。
4. **外部監査・第三者侵入テストは未実施**（オーナー判断で対象外）。
   本バッチの自己テストはその代替ではない。
