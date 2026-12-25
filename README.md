# QuasarVault — Post-Quantum Smart Treasury & CAP-0084 Muxed Clearinghouse on Stellar Protocol 30 ("Bell")

[![QuasarVault CI](https://github.com/mrabhigyan/quasar-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/mrabhigyan/quasar-vault/actions/workflows/ci.yml)
[![Live Dashboard](https://img.shields.io/badge/Live_Dashboard-GitHub_Pages-38e8d6?style=flat-square)](https://mrabhigyan.github.io/quasar-vault/)
[![Stellar Protocol](https://img.shields.io/badge/Stellar-Protocol_30_(%22Bell%22)-a777ff?style=flat-square)](https://stellar.expert/explorer/testnet/contract/CAETMXWMOQGH6WTF5QZBFZBRWCAOVPJM73F46TQMV3R4J2PW2PF67RD3)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](./LICENSE)

**QuasarVault** is an institutional smart treasury, invoice clearinghouse, and AI-agent spending controller built natively for **Stellar Protocol 30 ("Bell")**. It unifies Stellar's newest protocol primitives into a single production-grade treasury stack:

1. **CAP-0087 Post-Quantum Smart Account (`NIST FIPS 204 ML-DSA-65`)** — Enforces hybrid classical (`Ed25519` / WebAuthn Passkey `secp256r1`) + lattice-based **3,309-byte `ML-DSA-65`** dual signatures in `__check_auth` via Stellar Core's native `ml_dsa_65_verify` host function, plus a scoped **Quantum-Only Emergency Recovery** path to rotate compromised classical keys without risking fund outflows.
2. **CAP-0084 Muxed Contract Addresses (`W...`)** — Turns **one deployed `QuasarVault` contract** into **$2^{64}$ deterministic 69-character `W...` deposit addresses**, isolating virtual sub-account balances and auto-reconciling customer invoices on-chain with **zero child-contract deployments**.
3. **Scoped AI-Agent Session Keys + Multi-Oracle Median Price Guard** — Delegates time-bounded WebAuthn Passkey (`secp256r1`) or `Ed25519` session keys to autonomous AI agents, strictly capped by **sub-account ID**, **token/recipient allowlists**, **per-transaction & rolling 24-hour USD limits**, and a cross-contract **Multi-Oracle Median + Spread Circuit Breaker (`QuasarPriceGuard`)**.

- **Live Interactive Web Dashboard:** https://mrabhigyan.github.io/quasar-vault/
- **Narrated Founder Walkthrough Video (YouTube 1080p):** https://youtu.be/ZqYwd7mqn_c ([Web Player](https://mrabhigyan.github.io/quasar-vault/demo.html) · [Direct MP4](https://mrabhigyan.github.io/quasar-vault/quasar-vault-demo.mp4))
- **DoraHacks BUIDL (`Stellar Hacks: Full Orbit`):** https://dorahacks.io/build/56169
- **Build & Agent Instructions:** [`AGENTS.md`](./AGENTS.md)

---

## Verified Stellar Testnet Deployment (Protocol 30)

All contracts are deployed and verified live on **Stellar Testnet (`https://soroban-testnet.stellar.org`, Protocol 30)**:

| Component | Identifier / Address | Explorer |
| --- | --- | --- |
| **`QuasarVault`** (CAP-0087 PQ Smart Account + CAP-0084 `W...` Router) | `CAETMXWMOQGH6WTF5QZBFZBRWCAOVPJM73F46TQMV3R4J2PW2PF67RD3` | [Stellar.Expert](https://stellar.expert/explorer/testnet/contract/CAETMXWMOQGH6WTF5QZBFZBRWCAOVPJM73F46TQMV3R4J2PW2PF67RD3) |
| **`QuasarPriceGuard`** (Multi-Oracle Median + Spread Circuit Breaker) | `CCBANGTKXVIF4JSGQTELC77MSGUZ7M5FXY32T5AN5U3NZJTMMR4S5T5O` | [Stellar.Expert](https://stellar.expert/explorer/testnet/contract/CCBANGTKXVIF4JSGQTELC77MSGUZ7M5FXY32T5AN5U3NZJTMMR4S5T5O) |
| **Native `XLM` SEP-41 SAC** | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` | [Stellar.Expert](https://stellar.expert/explorer/testnet/contract/CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC) |
| **Sample CAP-0084 `W...` Muxed Address** (`sub_account_id = 2026001`) | `WAETMXWMOQGH6WTF5QZBFZBRWCAOVPJM73F46TQMV3R4J2PW2PF66AAAAAAAAHXKCHKOC` | Encodes `QuasarVault` + uint64 `2026001` |

### End-to-End Live Testnet Transaction Proofs

| Step | Protocol 30 Feature | On-Chain Action | Verified Testnet Transaction |
| --- | --- | --- | --- |
| **1** | Soroban v30 WASM | Upload `quasar_price_guard.wasm` (12,792 B optimized) | [`7fa02b6afa65…8d276c58`](https://stellar.expert/explorer/testnet/tx/7fa02b6afa655e61926347209d0a1ace99a251f5e39db3ded88bb34c8d276c58) |
| **2** | Multi-Oracle Guard | Deploy `QuasarPriceGuard` (300 bps spread breaker, 2-of-3 quorum) | [`443d6e7abbfc…718d04f3`](https://stellar.expert/explorer/testnet/tx/443d6e7abbfcf07e12a8b4a42ccf292c103f1d83bc5144dd93919a6b718d04f3) |
| **3** | Median + Circuit Breaker | Submit 3 independent XLM/USD feeds (`$0.4020`, `$0.4040`, `$0.4060` → `$0.4040` median) | [`a85985e8337d…b1c7bc2`](https://stellar.expert/explorer/testnet/tx/a85985e8337d48368d3e8b1a74874632766aea0b993c518bef23ca1fbb1c7bc2) |
| **4** | Soroban v30 WASM | Upload `quasar_vault.wasm` (27,882 B optimized) | [`8a502786fe8c…c14eee5b`](https://stellar.expert/explorer/testnet/tx/8a502786fe8c1de76e1a0e0f54cac21d67ff83c0d4c3a2724b937b33c14eee5b) |
| **5** | **CAP-0087 `ML-DSA-65`** | Deploy `QuasarVault` with `Ed25519` Guardian + **1,952-byte FIPS 204 `ML-DSA-65` root key** | [`d09c4360e940…0fcb84f6`](https://stellar.expert/explorer/testnet/tx/d09c4360e9402af6e9b7648c216c6ad85b9de5d443971fa81b2030c10fcb84f6) |
| **6** | **CAP-0087 PQ `__check_auth`** | Authorize Invoice `#2026001` (100 XLM) via `HybridGuardian` (**64B Ed25519 + 3,309B `ML-DSA-65`**) | [`e043d21134cd…ddbd3cc2`](https://stellar.expert/explorer/testnet/tx/e043d21134cd77748cd8c6b69ac5ebdf7b2872ef28de4461e924887dddbd3cc2) |
| **7** | Scoped Passkey Policy | Register WebAuthn Passkey (`secp256r1`) AI Agent `#1` ($300/tx, $500/day, sub-account `#2026001`) | [`ddb5fbb75ace…4cc9ac65`](https://stellar.expert/explorer/testnet/tx/ddb5fbb75ace5f3e37016da56b8ac20329ed7c743f9b5ca849d646c24cc9ac65) |
| **8** | **CAP-0084 `W...` Muxed** | Customer deposits 100 XLM to `WAETMXWMOQGH6W…`, auto-settling Invoice `#2026001` | [`bc01e92b5c39…a4f0efa7`](https://stellar.expert/explorer/testnet/tx/bc01e92b5c39ab0b9b27e86a91767665a7b4901df0bc584f3479a10da4f0efa7) |
| **9** | Passkey + Price Guard | AI Agent `#1` executes 25 XLM (`$10.10` USD) payout from `#2026001` to allowlisted merchant | [`cef2578c1c92…884ca949`](https://stellar.expert/explorer/testnet/tx/cef2578c1c92c441f84cf6c430cddc9ae6c926f4c8d97b4109c0e58c884ca949) |

---

## Why QuasarVault? (Problem & Market Fit)

Modern payment processors, B2B stablecoin invoicing platforms, and autonomous AI-agent treasuries on Stellar face three structural bottlenecks:

1. **Per-Invoice Deposit Address Explosion:** Traditional smart-contract invoicing deploys a new child contract (or sweeps ephemeral classic accounts) for every customer or invoice. **QuasarVault uses Protocol 30 `CAP-0084` `W...` Muxed Contract Addresses** (`0xB0 || 32-byte contractId || 8-byte uint64 id || CRC16`) so a **single contract** natively accepts deposits across $2^{64}$ isolated virtual sub-accounts and auto-settles invoices in one atomic transaction.
2. **Post-Quantum Custody Mandate (NIST FIPS 204 / CNSA 2.0):** Institutional treasuries holding long-lived reserves need quantum-resistant authorization without losing WebAuthn/Ed25519 ergonomics. **QuasarVault uses Protocol 30 `CAP-0087` (`ml_dsa_65_verify`)** for hybrid dual-signature custody (`Ed25519`/`secp256r1` + `ML-DSA-65`) with domain separation (`QuasarVault:Protocol30:v1`), plus quantum-only emergency key rotation if a classical curve is compromised.
3. **Unsafe AI-Agent Key Delegation:** Giving an AI agent raw treasury keys risks total drain on prompt injection or oracle manipulation. **QuasarVault's `AgentSession` tier** binds each session key inside `__check_auth` to a single virtual sub-account, recipient/token allowlists, and real-time USD caps priced through **`QuasarPriceGuard`** (which halts spends if oracle feeds diverge beyond `max_deviation_bps` or lose quorum).

---

## Architecture

```mermaid
flowchart TD
    Cust["Customer / Exchange Depositor"] -->|"CAP-0084 69-char W... Muxed Address\n(Vault C... + 64-bit Invoice ID)"| Deposit["QuasarVault::deposit_muxed"]
    Deposit -->|"SEP-41 transfer + SubBalance[id] += amt\nPending -> Settled"| SubLedger[("Isolated Virtual Sub-Accounts\n& Invoice State")]

    Guardian["Treasury Guardian\nEd25519 + NIST FIPS 204 ML-DSA-65 (3,309B)"] -->|"Tier 1: HybridGuardian\nTier 2: QuantumRecovery (Key Rotation Only)"| CheckAuth["QuasarVault::__check_auth\n(Protocol 30 CustomAccountInterface)"]
    Agent["Autonomous AI Agent\nWebAuthn Passkey (secp256r1)"] -->|"Tier 3: AgentSession #id"| CheckAuth

    CheckAuth -->|"Cross-Contract USD Quote"| Guard["QuasarPriceGuard::quote_usd_value\n(Median + Staleness + 300 bps Circuit Breaker)"]
    Oracles["3 Independent Oracle Reporters\n(refl / redst / chainl)"] -->|"submit_price"| Guard

    CheckAuth -->|"Enforces Sub-Account Scope,\nAllowlists & Rolling 24h USD Cap"| Payout["QuasarVault::payout_subaccount"]
    Payout -->|"SEP-41 transfer"| Merchant["Allowlisted Merchant (G... / C... / W...)"]
```

---

## How to Run (Single-Command Demo & Full Build)

### 1. Single-Command Interactive Web Demo (Fastest)

Prerequisites: **Node.js 22+** (`npm` included). No `.env` file, secret keys, or browser wallet extension required.

```bash
cd web && npm install && npm start
```

Open `http://localhost:5173` in your browser:
- **Tab 1 (`CAP-0084 W… Muxed Sub-Accounts`):** Generate 69-character `W...` deposit addresses for any 64-bit invoice ID and query live sub-account balances & invoice status directly from `soroban-testnet.stellar.org`.
- **Tab 2 (`CAP-0087 ML-DSA-65 Quantum Workbench`):** Sign any 32-byte Soroban auth digest in-browser with **NIST FIPS 204 `ML-DSA-65`** (3,309-byte signature) and verify it **live inside Stellar Testnet's Protocol 30 VM**, or click **Flip 1 Lattice Byte** to watch Stellar Core reject tampered lattice signatures.
- **Tab 3 (`Live Testnet W… Deposit Execution`):** Auto-fund an ephemeral Testnet account via Friendbot and execute a real on-chain `deposit_muxed` transaction to any `W...` sub-account in one click.
- **Tab 4 (`Verified On-Chain Contracts & Tx Proofs`):** Inspect all deployed Contract IDs and 9 verified Stellar.Expert Testnet transactions.

### 2. Environment Variables (Optional — No Secrets Needed)

| Variable | Default | Description |
| --- | --- | --- |
| `SOROBAN_RPC_URL` | `https://soroban-testnet.stellar.org` | Soroban RPC endpoint used by `npm run testnet:verify` |
| `SOROBAN_NETWORK_PASSPHRASE` | `Test SDF Network ; September 2015` | Stellar network passphrase |

### 3. Run Automated Tests (Rust `proptest` + TypeScript `vitest`)

```bash
# 1. Soroban Rust unit tests + 64 proptest property-based fuzz cases
cargo test --workspace

# 2. Build optimized Soroban Protocol 30 WASM binaries (requires stellar-cli 30.0+)
stellar contract build

# 3. TypeScript CAP-0084 W... strkey & CAP-0087 ML-DSA-65 SDK unit tests + production build
cd web && npm test && npm run build
```

### 4. Re-Deploy Fresh Contracts & Re-Run All 9 Live Testnet Proofs

```bash
cd web && npm run testnet:verify
```

---

## Honest Scope & Implementation Disclosure

- **100% Real On-Chain Cryptography & Contracts:** Every feature in `QuasarVault` and `QuasarPriceGuard` runs unmocked on Stellar Testnet Protocol 30 (`verify_sig_ml_dsa_65`, `secp256r1_verify`, `ed25519_verify`, `MuxedAddress::to_strkey()`, `CustomAccountInterface::__check_auth`, and cross-contract SEP-41 token transfers).
- **Testnet Oracle Reporter Setup:** On Stellar Testnet, `QuasarPriceGuard` is populated by 3 distinct funded reporter keypairs (`refl`, `redst`, `chainl`) submitting signed `submit_price` transactions with a 30-day Testnet staleness window so judges can evaluate live quotes without running a 24/7 off-chain price-pusher daemon. On Mainnet, `max_staleness_secs` should be set to `60–300` seconds and fed by live oracle relayers.
- **Public Demo Key in Workbench:** The `ML-DSA-65` seed (`0x2a * 32`) pre-filled in Tab 2 of the web UI corresponds specifically to the **Testnet demo vault** so judges can test live on-chain `ML-DSA-65` signature verification immediately in the browser. Production vaults generate hardware/air-gapped `ML-DSA-65` seeds offline.

---

## License

MIT © 2026 Abhigyan ([@mrabhigyan](https://github.com/mrabhigyan))
