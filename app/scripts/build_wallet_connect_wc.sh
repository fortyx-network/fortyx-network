#!/bin/sh
# Build fortress/ui/wallet_connect_wc.js (locally bundled WalletConnect
# adapter for wallet_connect.js). No CDN is used at runtime.
#
# One-time setup (needs ~450 MB of node_modules; keep it OUTSIDE /tmp,
# which is a small tmpfs in some sandboxes):
#   mkdir -p /path/to/wcbuild && cd /path/to/wcbuild
#   npm init -y
#   npm install --no-audit --no-fund --ignore-scripts \
#       @walletconnect/ethereum-provider@2.23.7 esbuild@0.28.2
#
# Then, from this repository root:
#   WCBUILD=/path/to/wcbuild sh scripts/build_wallet_connect_wc.sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
WCBUILD=${WCBUILD:?set WCBUILD to the npm install directory}
ESBUILD=${ESBUILD:-"$WCBUILD/node_modules/.bin/esbuild"}
[ -x "$ESBUILD" ] || ESBUILD="$WCBUILD/node_modules/esbuild/bin/esbuild"
cp "$ROOT/scripts/wallet_connect_wc_entry.js" "$WCBUILD/entry.js"
cd "$WCBUILD"
"$ESBUILD" entry.js --bundle --format=iife --platform=browser \
  --minify --outfile="$ROOT/fortress/ui/wallet_connect_wc.js"
echo "built $ROOT/fortress/ui/wallet_connect_wc.js"
