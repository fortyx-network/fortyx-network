# FORTRESS — Platform Naming Specification (2026-11-18)

**Status: formalized by owner decision, 2026-11-18.** This document defines the
naming architecture for the L1 stack. It is a branding/documentation
specification only — it changes no identifier, wire format, or behaviour
(see "What does NOT change" below).

## Background

The chain was originally built as **FORTRESS L1** and later rebranded to
**FORTYX NETWORK**. The platform name never left the codebase: the Python
package is `fortress`, the Rust crates and binaries are `fortress-core`,
`fortress-node`, `fortress-engine`, `fortress-exec`, `fortress-p2p`,
`fortress-stark`, and protocol domain separators are `FORTRESS/…`
(e.g. `FORTRESS/P2P-GOSSIP/V1`, `FORTRESS/BRIDGE-ATTEST-NEAR/V1`).
This specification formalizes the name that was already there: **FORTRESS
is the platform; FORTYX NETWORK is the network built on it.**

## The four-layer name table

| Name | Layer | What it covers |
|---|---|---|
| **FORTRESS** | Platform / framework | The L1 platform itself: ledger, BFT consensus, execution engines (native + EVM), node software, P2P planes, STARK machinery, SDK-facing infrastructure. The thing you could, in principle, build another network on. |
| **FORTYX NETWORK** | Network | The specific network (chain instances, validator set, genesis, devnet deployments) running on the FORTRESS platform. |
| **FYX** | Native asset | The native asset of FORTYX NETWORK (500,000,000 FYX research-genesis allocation; no monetary value; mainnet NO-GO unchanged). |
| **FORTE** | Contract language | The typed smart-contract language (compiler, VM semantics, SDK) whose contracts execute on the platform. |

## Usage rules

1. **First mention of the platform:** "the FORTRESS L1 platform" or
   "the FORTRESS platform". Subsequent mentions: "FORTRESS".
2. **Describing the network:** "FORTYX NETWORK, built on FORTRESS" or
   "FORTYX NETWORK runs on the FORTRESS platform". Do not shorten the
   network to "FORTRESS" — in new material, FORTRESS names the platform
   only, never the network or the chain.
3. **Standard credit line:** **Powered by FORTRESS** — verbatim, in this
   exact English form in every language and locale (the credit line is a
   fixed string, like the brand names themselves). It appears in the
   dashboard footer (i18n key `idx.footer.002`) and the explorer footer
   area (i18n key `exp.footer.002`).
4. **Asset references:** FYX is "the native asset of FORTYX NETWORK".
   Do not call FYX "the FORTRESS token" — the asset belongs to the
   network layer, not the platform layer.
5. **Contracts:** "FORTE contracts", "written in FORTE", "deployed on
   FORTYX NETWORK". FORTE names the language only.
6. **Capitalization:** FORTRESS, FORTYX, FORTYX NETWORK, FYX and FORTE
   are written in all caps. The brand names are never translated in any
   locale (the UI i18n dictionaries carry them untranslated, like
   ML-DSA-65 and other proper nouns).
7. **Historical documents keep their original wording.** Older docs that
   use "FORTRESS" for the chain itself are provenance, not errors, and
   are not retroactively rewritten.

## What does NOT change

Formalizing the platform name is presentation only. The following
identifiers stay **exactly** as they are — renaming any of them would be
a protocol/compatibility change and is out of scope:

- Python package name: `fortress` (imports, `python -m fortress.…`).
- Rust crate and binary names: `fortress-core`, `fortress-node`,
  `fortress-engine`, `fortress-exec`, `fortress-p2p`, `fortress-stark`,
  `fortress-evm-revm`, `fortress-pq-proto`.
- Chain IDs (the `fortress-local-devnet-*` string-style IDs and the EVM
  sub-ledger chain 913702 / `0xdf126`).
- Genesis: contents and hashes of every existing genesis, including the
  resident devnet genesis.
- Cryptographic domain separators, e.g. `FORTRESS/P2P-GOSSIP/V1`,
  `FORTRESS/BRIDGE-ATTEST-NEAR/V1`, the vault AAD `FORTYX/VAULT/V1`,
  and all signature domains.
- Vault / key formats: `fortress-scrypt-aes256gcm-v1`, the wallet backup
  format id, and all on-disk store formats (`chain-store-sharded-v1`, …).
- Environment flags (`FORTYX_*`, `FORTRESS_EVM_BACKEND`, …), file names
  (`START_FORTRESS_*.bat/.sh`, …), API paths, and the dashboard/explorer
  asset names (`dashboard.css`, `dashboard.js`, …).

## Where the name now appears

- `README.md` — intro presents FORTYX NETWORK as the network on the
  FORTRESS platform, with the four-layer name table.
- `SECURITY.md` — current-facts intro notes the platform name.
- Dashboard UI footer — "Powered by FORTRESS" credit
  (i18n key `idx.footer.002`, all four locales).
- Explorer UI footer area — "Powered by FORTRESS" credit
  (i18n key `exp.footer.002`, all four locales).

## Informal collision note (NOT a trademark clearance)

A brief web check (2026-11-18, general web search only — **this is not a
trademark search, not legal advice, and not a clearance**) found no L1
blockchain platform branded exactly "FORTRESS". Prominent same-space
uses of the word do exist:

- **Fortress Trust / Fortress Financial Technologies ("Fortress Web3")** —
  a US Web3 infrastructure company (custody, payments, compliance,
  embeddable wallet/payment APIs; a chartered trust company). Well
  funded and well known in Web3 infrastructure, but it is a services
  company, not an L1 platform or chain.
- **AmericanFortress** (MatterFi; token $AF) — a privacy /
  post-quantum-signing layer for existing blockchains, with product
  names FortressNames™ / FortressID™. Thematically adjacent
  (post-quantum security), but a layer on other chains, not an L1
  platform; the brand is the compound "AmericanFortress".
- **Ternoa Fortress** — a named component network (TEE coprocessor /
  key-management network, mainnet 2023) inside the Ternoa L1 ecosystem.
  A component name, not the platform name of that ecosystem.
- **Fortress (FTS/FAI)** — a BNB Chain algorithmic money-market
  (lending) protocol launched 2021 by Jetfuel Finance. A DeFi
  application protocol, not an L1 platform.
- **Forta "FORTRESS"** — the name of the ML threat-detection model
  inside Forta Firewall (blockchain security infrastructure). A
  component/model name.

Conclusion of the informal check only: the exact slot "L1 platform
named FORTRESS" appears unoccupied in general web results, but
"FORTRESS" is a crowded word in Web3 generally (infrastructure
services, a PQ-adjacent privacy layer, DeFi). A formal trademark
clearance in the relevant jurisdictions/classes was **not** performed
and would be required before any commercial or mainnet use of the name.
