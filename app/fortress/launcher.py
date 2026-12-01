"""One-command local 4-validator + dashboard launcher.

Safe defaults: localhost only, development genesis, no wallet access via web UI.
The spawned private keys are development-only and must never hold real funds.
"""
from __future__ import annotations
import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import time
import webbrowser
from pathlib import Path
from urllib.request import urlopen

from .network import DEFAULT_BASE_PORT
from .storage import load


def wait_http(url: str, timeout: float, proc: subprocess.Popen | None = None) -> bool:
    stop = time.monotonic() + timeout
    while time.monotonic() < stop:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with urlopen(url, timeout=0.5) as reply:
                if reply.status == 200:
                    return True
        except (OSError, ValueError, TimeoutError):
            pass
        time.sleep(0.18)
    return False


def check_port(port: int):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        return sock.connect_ex(("127.0.0.1", port)) == 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="FORTYX read-only control center & four-validator local research network")
    parser.add_argument("--home", default=".fortress-dashboard-v19")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument('--enable-devnet-services',action='store_true',
                        help='opt in to localhost signed FYX browser operations')
    parser.add_argument('--enable-faucet',action='store_true',
                        help='opt in to localhost claimable test FYX faucet')
    parser.add_argument("--no-init", action="store_true", help="only start from an initialized network")
    parser.add_argument("--fyx-profile", action="store_true", help="create/read a separate FYX 500m research genesis (new empty --home only)")
    args = parser.parse_args(argv)
    if args.enable_faucet and not args.enable_devnet_services:
        parser.error('--enable-faucet requires --enable-devnet-services')
    if not (1024 <= args.port <= 65535 and 1024 <= args.base_port <= 65532):
        parser.error("ports out of range")
    if args.port in range(args.base_port, args.base_port + 4):
        parser.error("dashboard port collides with node ports")
    # SIGTERM (terminal close, container stop) should clean up child validators.
    # Default SIGTERM behavior would orphan child nodes and leave ports occupied.
    def terminate_signal(_signum, _frame):
        raise KeyboardInterrupt
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, terminate_signal)
    home = Path(args.home).resolve()
    config_path = home / "network.json"
    cmd = [sys.executable, "-m", "fortress.network", "--home", str(home)]
    try:
        if not config_path.exists():
            if args.no_init:
                raise RuntimeError(f"network has not been initialized: {home}")
            if home.exists() and any(home.iterdir()):
                raise RuntimeError("network directory is not empty but no config exists; refusing to overwrite it")
            print("[SETUP] Initializing isolated four-node research network with mTLS...", flush=True)
            fyx_genesis = ["--genesis-supply", "500000000", "--native-symbol", "FYX"] if args.fyx_profile else []
            # No --algorithm: network init resolves the v1.4 default
            # (ML-DSA-65 when a PQ engine is available, fail closed otherwise).
            # The launcher previously hard-coded the ed25519-demo opt-in.
            subprocess.run(cmd + ["init", "--nodes", "4", "--base-port", str(args.base_port),
                                  "--consensus", "bft-lab", "--secure-transport"] + fyx_genesis, check=True)
        config = load(config_path)
        if args.fyx_profile and config.get('native_symbol') != 'FYX':
            raise RuntimeError('existing network has no FYX genesis; use a NEW empty --home')
        if config.get("validator_count") != 4 or config.get("consensus") != "bft-lab" or config.get("transport") != "mtls":
            raise RuntimeError("unsupported network config: expected four-node BFT-lab/mTLS; use original network commands")
        if config.get("encrypted_keys"):
            raise RuntimeError("encrypted keys require an interactive operator; do not put passphrases into launcher arguments")
        if args.base_port != config.get("base_port"):
            raise RuntimeError("requested node ports do not match initialized network config")
        if any(check_port(p) for p in [args.port] + list(range(args.base_port, args.base_port + 4))):
            raise RuntimeError("one or more dashboard/validator ports are occupied; stop an earlier instance first")
        log_dir = home / "dashboard_logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        procs = []
        handles = []
        try:
            for node in range(4):
                fp = open(log_dir / f"validator-{node}.log", "a", encoding="utf-8")
                handles.append(fp)
                proc = subprocess.Popen(cmd + ["serve", "--node", str(node)], stdout=fp, stderr=subprocess.STDOUT,
                                        stdin=subprocess.DEVNULL)
                procs.append(proc)
            log = open(log_dir / "explorer.log", "a", encoding="utf-8")
            handles.append(log)
            service_flags=(['--enable-devnet-services'] if args.enable_devnet_services else []) + \
                          (['--enable-faucet'] if args.enable_faucet else [])
            viewer = subprocess.Popen(cmd + ["explorer", "--port", str(args.port), "--base-port", str(args.base_port)] + service_flags, stdout=log,
                                      stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
            procs.append(viewer)
            address = f"http://127.0.0.1:{args.port}"
            if not wait_http(address + "/api/health", 18, viewer):
                raise RuntimeError(f"Explorer did not start; see logs: {log_dir}")
            print("\n" + "="*60, flush=True)
            print(" FORTYX NETWORK · LOCAL RESEARCH DEVNET", flush=True)
            print(" URL: " + address, flush=True)
            print(" Local validators: " + ', '.join(str(args.base_port + i) for i in range(4)), flush=True)
            print(" Logs: " + str(log_dir), flush=True)
            print(" Research / testnet only. Never use real funds.", flush=True)
            print(" Press Ctrl+C to stop all processes.", flush=True)
            print("="*60 + "\n", flush=True)
            if not args.no_browser:
                # Browser-opening is best effort. CLI URL is always printed.
                try:
                    webbrowser.open(address)
                except (OSError, RuntimeError):
                    pass
            # Surface a boot failure instead of pretending network is healthy.
            for i in range(4):
                if not wait_http(f"{address}/api/nodes", 2, viewer):
                    break
            while True:
                for i, p in enumerate(procs):
                    if p.poll() is not None:
                        raise RuntimeError(f"{'Explorer' if i == 4 else f'Validator {i}'} exited ({p.returncode}); inspect logs: {log_dir}")
                time.sleep(1)
        finally:
            for proc in reversed(procs):
                if proc.poll() is None:
                    proc.terminate()
            for proc in procs:
                try: proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
            for fp in handles:
                fp.close()
    except KeyboardInterrupt:
        print("\n[STOPPED] All FORTRESS local processes terminated.", flush=True)
        return 0
    except (OSError, RuntimeError, subprocess.CalledProcessError, ValueError) as exc:
        print("\n[ERROR] FORTRESS dashboard could not start: " + str(exc), file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
