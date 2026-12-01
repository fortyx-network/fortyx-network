# Arc USDC and HyperCore contract entry points

These EVM ABI extensions are added with `--chain-actions` to a compatible FORTE contract.

```sh
fortec build examples/portable_counter.forte --target arc --chain-actions --solc solc --out counter.arc.json
fortec build examples/portable_counter.forte --target hyperevm --chain-actions --solc solc --out counter.hyperevm.json
```

Both builds use solc 0.8.28. The option changes the emitted Solidity and deployment bytecode.
The IR code hash continues to identify the original FORTE program. The generated ABI entries
are separate from the FORTE instruction set and run on EVM. Existing entry points keep their
behavior. The deployer is the immutable owner. Target chain IDs are checked at call time.

## Arc

Amounts use six-decimal USDC units. For example, 1.25 USDC is `1250000`.
See [Circle's USDC asset description](https://www.circle.com/legal/mica-usdc-whitepaper).

| Entry point | Effect |
| --- | --- |
| `arc_send_native_usdc(recipient, amount6)` | Owner attaches exactly `amount6 * 10^12` native base units as transaction value. The contract forwards that value and reverts on failure. |
| `arc_transfer_usdc(recipient, amount6)` | Owner transfers from the contract's own USDC balance using the official ERC-20 interface. |
| `arc_transfer_from_usdc(recipient, amount6)` | Owner transfers from their own USDC using their ERC-20 allowance to the contract. |
| `arc_usdc_balance(account)` | Public read using the Arc ERC-20 USDC interface. Returns six-decimal base units. |

Arc uses one USDC balance with two decimal representations. Arc protocol-level
blocklisting, value-transfer restrictions, and system logs require Arc-specific
testing. The included smoke test uses separate mock token and native balances
to check argument conversion and calls.

## HyperCore

The contract submits a limit order or cancels by client ID through
[CoreWriter](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/hyperevm/interacting-with-hypercore).
Use the correct HyperCore asset ID and market precision. Both mutations are owner-only.

| Entry point | Inputs |
| --- | --- |
| `hyper_limit_order` | Asset ID, side, price × 10^8, size × 10^8, reduce-only, TIF (1 Alo, 2 Gtc, 3 Ioc), nonzero client order ID |
| `hyper_cancel_by_cloid` | Asset ID and the same client order ID |

The calling contract's address is the HyperCore actor. A successful EVM receipt
and submission event indicate an action was sent to CoreWriter. Check HyperCore
for delayed execution, rejection, or fill status. Each order action requires a
client order ID chosen by the caller. The SDK includes no automated trader or
API-key custody. The integration test uses a CoreWriter mock with the published ABI.
