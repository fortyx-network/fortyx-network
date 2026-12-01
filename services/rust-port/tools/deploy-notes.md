# Deployment runbook (VPS)

Binaries: `target/release/fortress-dashboard`, `target/release/fortress-explorer`
Target dir on VPS: `~/fortyx/rust-ui/` (new; does not collide with anything)

## Parity phase (alt ports, production untouched)

```sh
ssh -F ~/.ssh/config zeronyth-vps-ts 'mkdir -p ~/fortyx/rust-ui'
scp -F ~/.ssh/config target/release/fortress-dashboard target/release/fortress-explorer zeronyth-vps-ts:~/fortyx/rust-ui/
scp -F ~/.ssh/config tools/parity.py zeronyth-vps-ts:/tmp/parity.py
ssh -F ~/.ssh/config zeronyth-vps-ts '
  cd ~/fortyx/rust-ui
  nohup ./fortress-explorer --home ~/fortyx/home --port 8771 --host 127.0.0.1 \
      --index /tmp/rust-explorer-index.sqlite3 --ui-dir ~/fortyx/app/fortress/ui \
      > /tmp/rust-explorer.log 2>&1 &
  nohup ./fortress-dashboard --home ~/fortyx/home --port 8766 --base-port 18711 \
      --ui-dir ~/fortyx/app/fortress/ui --enable-devnet-services --enable-faucet \
      > /tmp/rust-dashboard.log 2>&1 &
  sleep 3; curl -s http://127.0.0.1:8771/api/health; echo; curl -s http://127.0.0.1:8766/api/health'
python3 /tmp/parity.py explorer  http://100.125.204.125:8770 http://127.0.0.1:8771   (on VPS)
python3 /tmp/parity.py dashboard http://127.0.0.1:8765     http://127.0.0.1:8766   (on VPS)
```

Note: explorer reference binds the tailnet IP (100.125.204.125:8770); the Rust
candidate binds 127.0.0.1:8771 for the parity phase only.

## Switch phase

1. Backup: `cp ~/fortyx/ecosystem.config.js ~/fortyx/ecosystem.config.js.bak-pre-rust-ui-<ts>`
2. Edit the two entries (script/args only; keep name/cwd/env/autorestart):
   - fortyx-dashboard: script `~/fortyx/rust-ui/fortress-dashboard`,
     args `--home ${HOME} --port 8765 --base-port 18711 --ui-dir ${APP}/fortress/ui --enable-devnet-services --enable-faucet`
     (HOME/APP are the config's own template vars — check how the file defines them;
     keep env FORTYX_STARK_RUNNER as-is, harmless for Rust.)
   - fortyx-explorer: script `~/fortyx/rust-ui/fortress-explorer`,
     args `--home ${HOME} --port 8770 --host 100.125.204.125 --ui-dir ${APP}/fortress/ui`
3. `pm2 restart fortyx-dashboard fortyx-explorer` (or delete + start from config), `pm2 save`.
4. Kill the alt-port parity processes.

## Rollback

Restore the ecosystem backup (or re-set script to PY with the original args —
recorded verbatim in the report), `pm2 restart fortyx-dashboard fortyx-explorer`, `pm2 save`.
