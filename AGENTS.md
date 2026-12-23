# AGENTS.md — QuasarVault Build, Test & Run Guide

QuasarVault is a **Post-Quantum Smart Treasury (`CAP-0087` NIST FIPS 204 `ML-DSA-65`) & Muxed Sub-Account Clearinghouse (`CAP-0084` `W...` Muxed Contract Addresses) + Multi-Oracle Median Price Guard** built natively on **Stellar Protocol 30 ("Bell")**.

## 1. Quickest Single-Command Demo Startup (No Local Rust Build Needed)

The repository ships with real deployed Stellar Testnet contracts and verified Protocol 30 transaction proofs pre-configured in [`web/src/lib/deployment.json`](./web/src/lib/deployment.json).

```bash
cd web && npm install && npm start
```

Open `http://localhost:5173` to:
1. Encode/decode 69-character **CAP-0084 `W...` muxed contract deposit addresses** for any 64-bit virtual sub-account or invoice ID and query live sub-ledger balances on Stellar Testnet RPC.
2. Generate **3,309-byte NIST FIPS 204 `ML-DSA-65` post-quantum signatures** in the browser and verify them **live inside Stellar Testnet's Protocol 30 VM** (`verify_sig_ml_dsa_65`), including a 1-byte lattice tamper rejection test.
3. Execute a **real 1-click Stellar Testnet `W...` muxed deposit** (auto-funded via Friendbot — no browser wallet extension required).

## 2. Environment Variables (Zero Secrets Required)

No `.env` file or secret keys are required to run the dashboard, unit tests, or fresh Testnet deployments (ephemeral accounts are funded automatically via Friendbot). Optional overrides for `web/scripts/verify-testnet.ts`:

| Variable | Default | Purpose |
| --- | --- | --- |
| `SOROBAN_RPC_URL` | `https://soroban-testnet.stellar.org` | Soroban JSON-RPC endpoint |
| `SOROBAN_NETWORK_PASSPHRASE` | `Test SDF Network ; September 2015` | Stellar network passphrase |

## 3. Repository Structure

- `contracts/quasar_vault/` — Soroban Protocol 30 smart account (`CustomAccountInterface` `__check_auth` with `HybridGuardian` Ed25519/Passkey + `ML-DSA-65`, `QuantumRecovery`, and USD-capped `AgentSession`) + `CAP-0084` `MuxedAddress` (`W...`) virtual sub-account clearinghouse & invoice engine.
- `contracts/quasar_price_guard/` — Multi-oracle median price aggregator with staleness filtering, minimum quorum enforcement, and basis-point spread circuit breaker.
- `artifacts/` — Compiled & optimized `wasm32v1-none` Protocol 30 WASM binaries (`quasar_vault.wasm`, `quasar_price_guard.wasm`).
- `web/` — React 19 + TypeScript + Vite dashboard, Protocol 30 cryptography/strkey SDK (`src/lib/protocol30.ts`), Vitest test suite, and automated Stellar Testnet deployment & end-to-end verification runner (`scripts/verify-testnet.ts`).

## 4. Full Test & Build Commands

### Rust Smart Contracts (Unit + `proptest` Property Tests & WASM Build)

Requires Rust `1.89+` with `wasm32v1-none` target and `stellar-cli 30.0+`:

```bash
cargo test --workspace
stellar contract build
```

### TypeScript SDK & Web Dashboard

Requires Node.js `22+`:

```bash
cd web
npm install
npm test
npm run build
```

### Fresh End-to-End Stellar Testnet Deployment & On-Chain Verification

Deploys fresh instances of `QuasarPriceGuard` and `QuasarVault` to Stellar Testnet, executes all 9 Protocol 30 verification transactions (multi-oracle feeds, `ML-DSA-65` hybrid `__check_auth`, Passkey `secp256r1` agent policy registration, `CAP-0084` `W...` muxed deposit & invoice settlement, and cross-contract oracle-guarded agent payout), and updates `web/src/lib/deployment.json`:

```bash
cd web
npm run testnet:verify
```
