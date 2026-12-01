# fortress-pq-proto — RESEARCH PROTOTYPE, NOT PRODUCTION CODE

Measurement prototype for post-quantum key exchange on the FORTYX P2P
channel (Task P4, 2026-11-17). It is **not** wired into `fortress-node`
or `fortress-p2p`, and it must not be presented as a quantum-resistant
transport. Its only job is to produce honest numbers for the options
assessed in `docs/PQ_P2P_20261117.md`.

## What it measures

| Subcommand | What |
|---|---|
| `kx`   | Raw rustls key-exchange group cost (aws-lc-rs provider): X25519 vs MLKEM768 vs X25519MLKEM768 — share sizes, start/complete/full-exchange timings |
| `tls`  | Full TLS 1.3 handshakes over a local socket pair with real certificate verification (rcgen CA), per group: wall time + bytes on the wire |
| `app`  | Application-layer handshakes built from published constructions: X25519-only, ML-KEM-768-only, hybrid with an RFC 9954-style concatenation combiner into HKDF-SHA-256, and X-Wing (via the `x-wing` crate). Includes an ML-KEM implicit-rejection sanity check |
| `auth` | Identity signature cost for the peer-identity question: Ed25519 vs ML-DSA-65 vs dual attestation — key/signature sizes, sign/verify timings |
| `all`  | Everything (default) |

## Run

```sh
cargo run --release -- all
```

## Construction notes (no home-grown crypto)

* TLS hybrid group `X25519MLKEM768` (0x11EC): RFC 9954 framework,
  RFC 10024 group definition; implementation is rustls 0.23 +
  aws-lc-rs (ML-KEM per FIPS 203).
* ML-KEM-768: RustCrypto `ml-kem` crate (FIPS 203). The crate carries
  an upstream "never been independently audited" warning — see the
  assessment doc.
* X-Wing: RustCrypto `x-wing` crate implementing
  draft-connolly-cfrg-xwing-kem (still an Internet-Draft, Independent
  Submission stream — not an RFC).
* The app-layer "concat" combiner mirrors the TLS pattern: the two
  shared secrets are concatenated and fed to HKDF-SHA-256 with the
  handshake transcript bound in as salt, plus a FORTYX domain label.
  It is a *prototype of a published pattern*, labelled experimental
  in the assessment; it is not a new standard and must not be
  deployed as-is.
