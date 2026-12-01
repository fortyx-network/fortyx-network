// FORTYX NETWORK v1.8 — pm2 ecosystem TEMPLATE.
// Copy to ecosystem.config.js, replace __FORTYX_HOME__ with the absolute
// path of this package, create the runtime directories, then:
//   pm2 start ecosystem.config.js && pm2 save
// No secrets belong in this file. Keys live in the node home and in the
// bridge service directory (0600), the Discord token in guardian/.env.
const HOME = "__FORTYX_HOME__"; // e.g. /home/you/fortyx-v1.8
const BIN = `${HOME}/bin`;
const NODE_HOME = `${HOME}/home`; // created by the Python tooling — see README quickstart step 2

const node = (i) => ({
  name: `fortyx-node${i}`,
  script: `${BIN}/fortress-node`,
  args: `serve --home ${NODE_HOME} --node ${i}`,
  cwd: HOME,
  env: { FORTYX_P2P_DANDELION: "on" },
  autorestart: true,
});

module.exports = {
  apps: [
    node(0), node(1), node(2), node(3),
    {
      name: "fortyx-evm-rpc",
      script: `${BIN}/fortress-evm-rpc`,
      args: `serve --home ${NODE_HOME} --port 18745`,
      cwd: HOME, autorestart: true,
    },
    {
      name: "fortyx-dashboard",
      script: `${BIN}/fortress-dashboard`,
      args: `--home ${NODE_HOME} --port 8765 --enable-devnet-services --enable-faucet`,
      cwd: HOME, autorestart: true,
    },
    {
      name: "fortyx-explorer",
      script: `${BIN}/fortress-explorer`,
      args: `--home ${NODE_HOME} --port 8770 --ui-dir ${HOME}/app/fortress/ui`,
      cwd: HOME, autorestart: true,
    },
    {
      name: "fortyx-public-proxy",
      script: `${BIN}/fortyx-public-proxy`,
      cwd: HOME, autorestart: true,
      // The compiled-in explorer target default is the production host's
      // Tailscale address; override for a local deployment.
      env: { FYX_PROXY_EXPL_TARGET: "127.0.0.1:8770" },
      // other overrides: FYX_PROXY_DASH_LISTEN / FYX_PROXY_EXPL_LISTEN /
      // FYX_PROXY_DASH_TARGET / FYX_PROXY_FAUCET_DB
    },
    {
      name: "fortyx-ai-serve",
      script: `${BIN}/fortyx-ai-app`,
      args: "serve --port 11434 --model merged/merged_q4_k_m.gguf " +
            "--mem-limit-mb 4096 --rag-index eval/rag_chunks_unified.json " +
            "--abstain-preset recommended",
      cwd: `${HOME}/ai/app`,
      autorestart: true, max_memory_restart: "4G",
    },
    {
      name: "fortyx-bridge-attester",
      script: `${BIN}/bridge-attester`,
      cwd: `${HOME}/bridge-service`, // you create this; holds keys (0600) + audit log
      env: { FORTYX_HOME: NODE_HOME, BRIDGE_DIR: `${HOME}/bridge-service` },
      autorestart: true,
    },
    {
      name: "fortyx-bridge-relay",
      script: `${BIN}/bridge-relay`,
      cwd: `${HOME}/bridge-service`,
      env: { FORTYX_HOME: NODE_HOME, BRIDGE_DIR: `${HOME}/bridge-service`,
             EXPLORER_URL: "http://127.0.0.1:8770" },
      autorestart: true,
    },
    {
      name: "fortyx-guardian",
      script: `${BIN}/fortyx-guardian`,
      cwd: `${HOME}/guardian`, // reads .env (DISCORD_TOKEN) from here
      autorestart: true,
    },
  ],
};
