# P2P: QUIC 発信ソケットの loopback バインド — 2026-11-18（v1.7.7）

## 問題（v1.7.6）
常駐ネット（VPS）の node0 で、QUIC の**発信用** UDP ソケットが `0.0.0.0:<ephemeral>` に
バインドされていた（2 個を観測）。待ち受けリスナーではないが、バインド済み UDP
ソケットは受信もできるため、「P2P の待ち受け・バインドは loopback のみ」という原則を
厳密には満たさない。

原因: libp2p-quic 0.14.0 の `GenTransport::bound_socket()` は、リスナーのソケットを再利用
しない発信（`PortUse::New`。AutoNAT のダイヤルバックなど）や、該当するリスナーがない場合に
`0.0.0.0:0` / `[::]:0` へ固定でバインドしていた。`FORTYX_P2P_LISTEN` は
リスナーにしか効かない。v1.7.6 ではノードを再起動したときに再現した。他ノードの
AutoNAT プローブで、旧 node3 に `0.0.0.0:35453` と `0.0.0.0:41612` が立ったのを確認した。

## 変更（トランスポートのバインド先だけ）
1. `rust/vendor/libp2p-quic-0.14.0/` — upstream 0.14.0 のコピー。`Config` に
   `dial_bind_ipv4` / `dial_bind_ipv6`（`Option`、既定 `None` = upstream と同じ挙動）を追加し、
   `bound_socket()` が指定 IP にポート 0（OS 任せ）でバインドするようにした。それ以外の
   コード（TLS、ハンドシェイク、ホールパンチ、リスナー）は変えていない。
2. `rust/fortress-p2p/Cargo.toml`、`rust/fortress-node/Cargo.toml` — `[patch.crates-io]`
   で上記の vendored 版を使う。Cargo.lock は libp2p-quic の `source` / `checksum` 行が
   消えるだけで、他の依存バージョンは変わらない。
3. `rust/fortress-p2p/src/config.rs` — `quic_dial_bind(listen)`：listen 設定から発信用の
   バインド IP を決める。
   - あるファミリにワイルドカードの listen（`0.0.0.0` / `::`）がある場合は `None`
     （オペレータが全インタフェースを明示的に選んでいるので、upstream のまま）。
   - それ以外はそのファミリの最初の具体的な listen IP（QUIC の listen を優先）。
   - listen がないファミリは、全 listen が loopback なら loopback（127.0.0.1 / ::1）、
     そうでなければ `None`。
4. `rust/fortress-p2p/src/node.rs` — HighSpeed の swarm 構築で `.with_quic()` を
   `.with_quic_config(..)` に変え、上の値を設定する。
5. Privacy（relay-only）モードは元々 QUIC トランスポートを持たない（TCP + relay client を
   relay-only ポリシーで包む構成）。そのため QUIC の発信ソケット自体が作られず、扱いは
   HighSpeed と同じく「ワイルドカードの QUIC バインドなし」。fail-closed の検証、DCUtR 無効、
   relay 以外への発信拒否は変えていない（privacy_light の 6 件と config の単体テストが
   通っている）。
6. ワイヤ形式、コンセンサス、ジェネシス、署名方式、ブランドには触れていない。TCP+UDP の
   両対応はそのまま。

## テスト
- 新規: `config::tests::quic_dial_bind_loopback_only_never_wildcard`、
  `config::tests::quic_dial_bind_wildcard_listen_keeps_upstream`、
  `tests/quic_dial_bind.rs`（実 QUIC 接続を `PortUse::New` で張り、自プロセスの UDP
  ソケットを /proc で調べる）。
  - 修正後: 発信ソケットは `127.0.0.1:<ephemeral>` で、接続は成立。サーバ側から見た
    送信元も 127.0.0.1。ワイルドカードは 0 個。
  - 対照（`None` = 旧挙動）: `0.0.0.0:<ephemeral>` が立つ（バグの再現）。
- 既存 51 件（unit 32 + dandelion 6 + overlay 7 + privacy_light 6）+ 新規 3 件 = 54 件:
  フルスイート 1 回目は 54/54 で全部通った。2 回目は dandelion の
  `observer_first_seen_fractions` が 1 件落ちた。この test は既知のタイミング依存の
  フレーク（P2P_INTEGRATION_20261117.md §8 に記録あり）で、同じ環境で
  **未修正の v1.7.6 でも 3 回中 2 回落ちる**。修正版の単独実行も 3 回中 2 回落ちたので、
  失敗率は同程度で、修正による退行ではない。
- fortress-node 19 passed / 1 ignored（既存）、fortress-core 12 + Python ベクトル差分 4、
  fortress-exec 8。いずれも 0 失敗で、件数は v1.7.6 の記録と同じ。
- 常駐ネットの実機回帰（全 Rust、v1.7.7 バイナリ）: gateway 経由の faucet → 登録 →
  参照 → stake、AMM swap、STARK v2 の deposit → transfer → withdraw。全 4 ノードの
  height と hash が一致。

## 常駐ネット（VPS）への反映
- `bin/fortress-node` を v1.7.7 に入れ替えた（旧版は `bin/fortress-node.v1.7.6.bak`）。
  1 台ずつ `pm2 restart` し、各回でブロックを 1 つ確定させて 4 台の一致を確認した。
- 入れ替え後: fortress-node の UDP ソケットはすべて 127.0.0.1（リスナー 1940x と、
  発信用の 127.0.0.1:<ephemeral>）。ワイルドカードのバインドは 0 個。
- ロールバック: `cp bin/fortress-node.v1.7.6.bak bin/fortress-node` の後、1 台ずつ
  `pm2 restart fortyx-nodeN`（データ変換は不要）。
