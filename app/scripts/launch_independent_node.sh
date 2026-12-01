#!/usr/bin/env bash
# Research BFT node launcher for an INDEPENDENT host (NOT production BFT).
# Network init must happen ONCE on one machine; every host then uses the same
# network.json/keys bundle (otherwise each host would generate different keys).
#
#   1) Coordinator (once):
#        INIT_ONLY=1 PEER_HOSTS="10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4" \
#          bash scripts/launch_independent_node.sh
#        tar czf network-bundle.tgz -C .fortress-independent-0 .
#      Distribute the bundle to each host over a trusted channel (it holds keys).
#   2) Each host i (0..3):
#        NODE_INDEX=i NETWORK_BUNDLE=network-bundle.tgz \
#          PEER_HOSTS="10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4" \
#          bash scripts/launch_independent_node.sh
set -euo pipefail
cd "$(dirname "$0")/.."

NODE_INDEX="${NODE_INDEX:-0}"
PEER_HOSTS="${PEER_HOSTS:-127.0.0.1,127.0.0.1,127.0.0.1,127.0.0.1}"
HOME_DIR="${FORTRESS_HOME:-.fortress-independent-${NODE_INDEX}}"
BASE_PORT="${BASE_PORT:-18711}"
ALGORITHM="${ALGORITHM:-ed25519-demo}"

IFS=',' read -r -a HOSTS <<< "$PEER_HOSTS"
if [[ "${#HOSTS[@]}" -ne 4 ]]; then echo "PEER_HOSTS must list exactly 4 hosts"; exit 2; fi
if [[ "$PEER_HOSTS" == "127.0.0.1,127.0.0.1,127.0.0.1,127.0.0.1" ]]; then
  echo "WARNING: all peers are loopback; this is NOT an independent-host test."
fi

echo "Independent-node research launch (NOT production BFT)"
echo "Node index: $NODE_INDEX  Peer hosts: $PEER_HOSTS  Home: $HOME_DIR"

if [[ -n "${NETWORK_BUNDLE:-}" && ! -f "${HOME_DIR}/network.json" ]]; then
  mkdir -p "$HOME_DIR"
  tar xzf "$NETWORK_BUNDLE" -C "$HOME_DIR"
fi

if [[ ! -f "${HOME_DIR}/network.json" ]]; then
  PEER_ARGS=()
  for h in "${HOSTS[@]}"; do PEER_ARGS+=(--peer-host "$h"); done
  python3 -m fortress.network --home "$HOME_DIR" init \
    --algorithm "$ALGORITHM" --nodes 4 --consensus bft-lab --secure-transport \
    --base-port "$BASE_PORT" "${PEER_ARGS[@]}"
fi

if [[ "${INIT_ONLY:-0}" == "1" ]]; then
  echo "Init done. Package: tar czf network-bundle.tgz -C $HOME_DIR ."
  exit 0
fi

echo "Starting serve --node $NODE_INDEX"
exec python3 -m fortress.network --home "$HOME_DIR" serve --node "$NODE_INDEX"
