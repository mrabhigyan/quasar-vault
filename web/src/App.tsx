import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  CheckCircle2,
  Cpu,
  ExternalLink,
  KeyRound,
  Layers,
  Lock,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import {
  decodeMuxedContractStrkey,
  encodeMuxedContractStrkey,
  generateMlDsa65Keypair,
  hexToBytes,
  signMlDsa65,
  verifyMlDsa65Local,
} from "./lib/protocol30";
import {
  DEPLOYMENT,
  LiveVaultSnapshot,
  executeLiveEphemeralMuxedDeposit,
  fetchLiveVaultSnapshot,
  verifyMlDsa65OnChainTestnet,
} from "./lib/testnetClient";

type TabKey = "muxed" | "pq" | "live" | "proofs";

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<TabKey>("muxed");
  const [subIdInput, setSubIdInput] = useState<string>(
    DEPLOYMENT.demoKeys.sampleSubAccountId || "2026001"
  );
  const [snapshot, setSnapshot] = useState<LiveVaultSnapshot | null>(null);
  const [loadingSnap, setLoadingSnap] = useState<boolean>(false);
  const [snapError, setSnapError] = useState<string | null>(null);

  // CAP-0087 Post-Quantum ML-DSA-65 workbench state (seeded with deployed vault's PQ seed so live RPC verify works out of the box!)
  const [pqSeedHex, setPqSeedHex] = useState<string>(DEPLOYMENT.demoKeys.pqSeedHex);
  const [payloadHex, setPayloadHex] = useState<string>(
    "ab4f91c28e1073d455b609e1234567899876543210fedcba1122334455667788"
  );
  const [pqResult, setPqResult] = useState<{
    ok: boolean;
    title: string;
    detail: string;
  } | null>(null);
  const [pqBusy, setPqBusy] = useState<boolean>(false);

  // Live Friendbot + CAP-0084 Muxed deposit state
  const [depositSubId, setDepositSubId] = useState<string>("2026777");
  const [depositAmount, setDepositAmount] = useState<string>("25");
  const [depositBusy, setDepositBusy] = useState<boolean>(false);
  const [depositLog, setDepositLog] = useState<string | null>(null);
  const [depositSuccess, setDepositSuccess] = useState<{
    txHash: string;
    muxedW: string;
    depositorG: string;
  } | null>(null);
  const [depositErr, setDepositErr] = useState<string | null>(null);

  const loadSnapshot = useCallback(async (targetSubId: string) => {
    setLoadingSnap(true);
    setSnapError(null);
    try {
      const cleanId = /^\d+$/.test(targetSubId.trim()) ? targetSubId.trim() : "0";
      const data = await fetchLiveVaultSnapshot(cleanId);
      setSnapshot(data);
    } catch (err) {
      setSnapError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingSnap(false);
    }
  }, []);

  useEffect(() => {
    void loadSnapshot(subIdInput);
  }, [loadSnapshot]);

  const computedMuxed = useMemo(() => {
    try {
      const id = BigInt(subIdInput.trim() || "0");
      const wAddr = encodeMuxedContractStrkey(DEPLOYMENT.contracts.quasarVault, id);
      const roundTrip = decodeMuxedContractStrkey(wAddr);
      return {
        ok: true as const,
        wAddr,
        contractAddr: roundTrip.contractAddress,
        subId: roundTrip.subAccountId.toString(),
      };
    } catch (e) {
      return {
        ok: false as const,
        error: e instanceof Error ? e.message : String(e),
      };
    }
  }, [subIdInput]);

  const handleOnChainPqVerify = async (tamper: boolean) => {
    setPqBusy(true);
    setPqResult(null);
    try {
      const seedBytes = hexToBytes(pqSeedHex);
      const payloadBytes = hexToBytes(payloadHex);
      const kp = generateMlDsa65Keypair(seedBytes);
      const sig = signMlDsa65(payloadBytes, kp.secretKey);
      if (tamper) {
        sig[128] ^= 0xff; // Flip 1 byte in 3,309-byte FIPS 204 lattice signature
      }
      const localValid = verifyMlDsa65Local(payloadBytes, sig, kp.publicKey);
      const remote = await verifyMlDsa65OnChainTestnet(payloadBytes, sig);

      if (remote.verified) {
        setPqResult({
          ok: true,
          title: `Verified Live on Stellar Testnet Protocol 30 (Local=${localValid}, On-Chain=Ok)`,
          detail: `${remote.detail}${
            remote.cpuInstructions
              ? ` · Soroban VM CPU Instructions: ${remote.cpuInstructions.toLocaleString()}`
              : ""
          } · Signature size: 3,309 bytes · Public key: 1,952 bytes`,
        });
      } else {
        setPqResult({
          ok: false,
          title: tamper
            ? "Tampered Signature Correctly Rejected by Stellar Core ML-DSA-65 Host Function"
            : "On-Chain ML-DSA-65 Verification Rejected (Key differs from deployed Vault root)",
          detail: `Local FIPS 204 check=${localValid} · Soroban RPC response: ${remote.detail}`,
        });
      }
    } catch (e) {
      setPqResult({
        ok: false,
        title: "Verification Error",
        detail: e instanceof Error ? e.message : String(e),
      });
    } finally {
      setPqBusy(false);
    }
  };

  const handleLiveTestnetDeposit = async () => {
    setDepositBusy(true);
    setDepositErr(null);
    setDepositSuccess(null);
    setDepositLog("Initializing live Stellar Testnet transaction…");
    try {
      const amt = Number(depositAmount);
      if (!Number.isFinite(amt) || amt <= 0) {
        throw new Error("Enter a positive deposit amount");
      }
      const res = await executeLiveEphemeralMuxedDeposit(
        depositSubId.trim(),
        amt,
        (msg) => setDepositLog(msg)
      );
      setDepositSuccess(res);
      setSubIdInput(depositSubId.trim());
      await loadSnapshot(depositSubId.trim());
    } catch (e) {
      setDepositErr(e instanceof Error ? e.message : String(e));
    } finally {
      setDepositBusy(false);
    }
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-logo">
            <ShieldCheck size={24} />
          </div>
          <div>
            <h1>QuasarVault</h1>
            <p>
              Post-Quantum Smart Treasury (CAP-0087 ML-DSA-65) &amp; Muxed Sub-Account
              Clearinghouse (CAP-0084 W…)
            </p>
          </div>
        </div>

        <div className="pill-row">
          <span className="pill ok">
            <Activity size={14} />
            Stellar Testnet · Protocol {snapshot?.protocolVersion ?? DEPLOYMENT.protocolVersion} ("Bell")
          </span>
          <span className="pill pq">
            <Lock size={14} />
            NIST FIPS 204 ML-DSA-65
          </span>
          <a
            className="btn"
            href="https://youtu.be/ZqYwd7mqn_c"
            target="_blank"
            rel="noreferrer"
            style={{ padding: "6px 12px", fontSize: "0.78rem", textDecoration: "none" }}
          >
            <ExternalLink size={13} />
            Watch Founder Demo (01:36)
          </a>
          <button
            className="btn"
            onClick={() => void loadSnapshot(subIdInput)}
            disabled={loadingSnap}
            style={{ padding: "6px 12px", fontSize: "0.78rem" }}
          >
            <RefreshCw size={13} />
            {loadingSnap ? "Syncing RPC…" : `Ledger #${snapshot?.latestLedger?.toLocaleString() ?? "…"}`}
          </button>
        </div>
      </header>

      {snapError && (
        <div className="alert-box err">
          Live Testnet RPC note: {snapError}
        </div>
      )}

      <section className="grid-4">
        <div className="stat-card">
          <div className="stat-label">
            <span>Total Vault Liquidity</span>
            <Layers size={15} />
          </div>
          <div className="stat-value">
            {snapshot
              ? `${snapshot.totalVaultTrackedTokens.toLocaleString(undefined, {
                  maximumFractionDigits: 4,
                })} ${DEPLOYMENT.contracts.demoTokenSymbol}`
              : "—"}
          </div>
          <div className="stat-sub">
            Muxed Deposits: {snapshot?.totalMuxedDeposits ?? 0} · Frozen:{" "}
            {snapshot?.vaultFrozen ? "YES" : "NO"}
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">
            <span>Median Oracle Guard</span>
            <Activity size={15} />
          </div>
          <div className="stat-value">
            {snapshot && snapshot.oracleMedianUsd > 0
              ? `$${snapshot.oracleMedianUsd.toFixed(4)}`
              : "$0.4040"}
          </div>
          <div className="stat-sub">
            Quorum: {snapshot?.oracleActiveSources ?? 3} feeds · Spread:{" "}
            {snapshot?.oracleSpreadBps ?? 0} bps
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">
            <span>Quantum Threshold</span>
            <KeyRound size={15} />
          </div>
          <div className="stat-value">
            ${(snapshot?.quantumThresholdUsd ?? 1000).toLocaleString()}
          </div>
          <div className="stat-sub">
            ML-DSA-65 Root ({snapshot?.pqKeyBytesLen ?? 1952}B):{" "}
            {(snapshot?.pqKeyFingerprintHex || DEPLOYMENT.demoKeys.pqPublicKeyPrefixHex || "").slice(0, 16)}…
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">
            <span>Scoped AI Agent #1</span>
            <Cpu size={15} />
          </div>
          <div className="stat-value">
            ${(snapshot?.agentWindowSpentUsd ?? 0).toFixed(2)} / $
            {(snapshot?.agentMaxWindowUsd ?? 500).toFixed(0)}
          </div>
          <div className="stat-sub">
            Status: {snapshot?.agentSessionActive ? "ACTIVE (Passkey/Ed25519)" : "STANDBY"} · Max/Tx: $
            {(snapshot?.agentMaxTxUsd ?? 300).toFixed(0)}
          </div>
        </div>
      </section>

      <nav className="tabs">
        <button
          className={`tab-btn ${activeTab === "muxed" ? "active" : ""}`}
          onClick={() => setActiveTab("muxed")}
        >
          <Layers size={16} />
          CAP-0084 W… Muxed Sub-Accounts
        </button>
        <button
          className={`tab-btn ${activeTab === "pq" ? "active" : ""}`}
          onClick={() => setActiveTab("pq")}
        >
          <Lock size={16} />
          CAP-0087 ML-DSA-65 Quantum Workbench
        </button>
        <button
          className={`tab-btn ${activeTab === "live" ? "active" : ""}`}
          onClick={() => setActiveTab("live")}
        >
          <Send size={16} />
          Live Testnet W… Deposit Execution
        </button>
        <button
          className={`tab-btn ${activeTab === "proofs" ? "active" : ""}`}
          onClick={() => setActiveTab("proofs")}
        >
          <CheckCircle2 size={16} />
          Verified On-Chain Contracts &amp; Tx Proofs ({DEPLOYMENT.transactions.length})
        </button>
      </nav>

      {activeTab === "muxed" && (
        <div className="panel-grid">
          <div className="card">
            <h2>
              <Sparkles size={18} color="#38e8d6" />
              CAP-0084 Muxed Contract Address (`W…`) Router
            </h2>
            <p className="desc">
              Protocol 30 introduces 69-character <code>W…</code> muxed contract strkeys (
              <code>0xB0 || 32-byte contractId || 8-byte uint64 id || CRC16</code>). One
              deployed <code>QuasarVault</code> contract serves 2<sup>64</sup> isolated customer
              invoices and AI-agent budgets with zero extra contract deployments.
            </p>

            <div className="field">
              <label>Virtual Sub-Account / Invoice 64-bit ID</label>
              <input
                className="input"
                value={subIdInput}
                onChange={(e) => setSubIdInput(e.target.value)}
                placeholder="e.g. 2026001"
              />
            </div>

            {computedMuxed.ok ? (
              <>
                <div className="field">
                  <label>Deterministic Protocol 30 Muxed Contract Deposit Address (W…)</label>
                  <div className="code-box">{computedMuxed.wAddr}</div>
                </div>
                <div className="btn-row">
                  <button
                    className="btn primary"
                    onClick={() => void loadSnapshot(subIdInput)}
                    disabled={loadingSnap}
                  >
                    <RefreshCw size={15} />
                    Query Sub-Account #{computedMuxed.subId} on Testnet RPC
                  </button>
                  <button
                    className="btn"
                    onClick={() =>
                      setSubIdInput(String(Math.floor(2026000 + Math.random() * 999)))
                    }
                  >
                    Random Invoice ID
                  </button>
                </div>
              </>
            ) : (
              <div className="alert-box err">{computedMuxed.error}</div>
            )}
          </div>

          <div className="card">
            <h2>On-Chain Sub-Account &amp; Invoice State</h2>
            <p className="desc">
              Queried directly from <code>soroban-testnet.stellar.org</code> via read-only RPC
              simulation against <code>QuasarVault</code>.
            </p>
            <table className="kv-table">
              <tbody>
                <tr>
                  <td>Underlying Vault (C…)</td>
                  <td>{DEPLOYMENT.contracts.quasarVault.slice(0, 10)}…{DEPLOYMENT.contracts.quasarVault.slice(-6)}</td>
                </tr>
                <tr>
                  <td>Queried Sub-Account ID</td>
                  <td>#{snapshot?.subAccountId ?? subIdInput}</td>
                </tr>
                <tr>
                  <td>Isolated Sub-Ledger Balance</td>
                  <td>
                    {snapshot
                      ? `${snapshot.subAccountBalanceTokens.toLocaleString()} ${DEPLOYMENT.contracts.demoTokenSymbol}`
                      : "—"}
                  </td>
                </tr>
                <tr>
                  <td>Invoice Settlement Status</td>
                  <td>{snapshot?.invoiceStatus ?? "—"}</td>
                </tr>
                <tr>
                  <td>Invoice Expected / Received</td>
                  <td>
                    {snapshot
                      ? `${snapshot.invoiceExpectedTokens} / ${snapshot.invoiceReceivedTokens} ${DEPLOYMENT.contracts.demoTokenSymbol}`
                      : "—"}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeTab === "pq" && (
        <div className="panel-grid">
          <div className="card">
            <h2>
              <Lock size={18} color="#a777ff" />
              NIST FIPS 204 ML-DSA-65 Browser Signer &amp; On-Chain Verifier
            </h2>
            <p className="desc">
              Generates a real post-quantum lattice signature (3,309 bytes) in your browser with
              domain separation <code>QuasarVault:Protocol30:v1</code> and submits it to{" "}
              <code>QuasarVault::verify_pq_signature</code> on Stellar Testnet to execute Stellar
              Core&apos;s native <code>verify_sig_ml_dsa_65</code> host function.
            </p>

            <div className="field">
              <label>32-Byte ML-DSA-65 Seed (Pre-loaded with Deployed Testnet Vault Demo Key)</label>
              <input
                className="input"
                value={pqSeedHex}
                onChange={(e) => setPqSeedHex(e.target.value)}
              />
            </div>

            <div className="field">
              <label>32-Byte Soroban `__check_auth` Signature Payload (SHA-256 Digest Hex)</label>
              <input
                className="input"
                value={payloadHex}
                onChange={(e) => setPayloadHex(e.target.value)}
              />
            </div>

            <div className="btn-row">
              <button
                className="btn primary"
                disabled={pqBusy}
                onClick={() => void handleOnChainPqVerify(false)}
              >
                <ShieldCheck size={16} />
                {pqBusy ? "Verifying on Stellar Testnet…" : "Sign & Verify ML-DSA-65 Live On-Chain"}
              </button>
              <button
                className="btn danger"
                disabled={pqBusy}
                onClick={() => void handleOnChainPqVerify(true)}
              >
                <ShieldAlert size={16} />
                Flip 1 Lattice Byte (Tamper Test)
              </button>
            </div>

            {pqResult && (
              <div className={`alert-box ${pqResult.ok ? "ok" : "err"}`}>
                <strong>{pqResult.title}</strong>
                <div style={{ marginTop: 6, fontFamily: "var(--mono)", fontSize: "0.78rem" }}>
                  {pqResult.detail}
                </div>
              </div>
            )}
          </div>

          <div className="card">
            <h2>3-Tier `__check_auth` Policy Architecture</h2>
            <p className="desc">
              How <code>QuasarVault</code> protects treasury capital against both compromised AI
              agents and future quantum adversaries:
            </p>
            <table className="kv-table">
              <tbody>
                <tr>
                  <td>Tier 1 · HybridGuardian</td>
                  <td>Ed25519/Passkey + ML-DSA-65</td>
                </tr>
                <tr>
                  <td>Tier 2 · QuantumRecovery</td>
                  <td>ML-DSA-65 Only (Key Rotation)</td>
                </tr>
                <tr>
                  <td>Tier 3 · AgentSession</td>
                  <td>Scoped Sub-ID + Daily USD Cap</td>
                </tr>
                <tr>
                  <td>Domain Separation</td>
                  <td>QuasarVault:Protocol30:v1</td>
                </tr>
                <tr>
                  <td>Oracle Circuit Breaker</td>
                  <td>Cross-Contract Median + Spread</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeTab === "live" && (
        <div className="panel-grid">
          <div className="card">
            <h2>
              <Send size={18} color="#38e8d6" />
              1-Click Live Stellar Testnet `W…` Deposit (Zero Wallet Extension Needed)
            </h2>
            <p className="desc">
              Provisions a fresh Testnet keypair via Friendbot, encodes your target{" "}
              <code>W…</code> muxed contract destination (<code>ScAddress::MuxedContract</code>),
              and broadcasts a real <code>deposit_muxed</code> transaction to our deployed{" "}
              <code>QuasarVault</code> on Stellar Testnet.
            </p>

            <div className="field">
              <label>Target Virtual Sub-Account ID (64-bit)</label>
              <input
                className="input"
                value={depositSubId}
                onChange={(e) => setDepositSubId(e.target.value)}
              />
            </div>

            <div className="field">
              <label>Deposit Amount ({DEPLOYMENT.contracts.demoTokenSymbol})</label>
              <input
                className="input"
                value={depositAmount}
                onChange={(e) => setDepositAmount(e.target.value)}
              />
            </div>

            <div className="btn-row">
              <button
                className="btn primary"
                disabled={depositBusy}
                onClick={() => void handleLiveTestnetDeposit()}
              >
                <Send size={15} />
                {depositBusy
                  ? "Executing on Stellar Testnet…"
                  : `Fund via Friendbot & Deposit ${depositAmount} ${DEPLOYMENT.contracts.demoTokenSymbol} to W…`}
              </button>
            </div>

            {depositLog && !depositErr && (
              <div className="alert-box ok" style={{ marginTop: 14 }}>
                {depositLog}
              </div>
            )}

            {depositErr && <div className="alert-box err">{depositErr}</div>}

            {depositSuccess && (
              <div className="alert-box ok">
                <strong>Confirmed on Stellar Testnet!</strong>
                <div style={{ marginTop: 6, fontFamily: "var(--mono)", fontSize: "0.78rem" }}>
                  Muxed W… Destination: {depositSuccess.muxedW}
                  <br />
                  Tx Hash:{" "}
                  <a
                    className="tx-link"
                    href={`https://stellar.expert/explorer/testnet/tx/${depositSuccess.txHash}`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {depositSuccess.txHash} <ExternalLink size={12} />
                  </a>
                </div>
              </div>
            )}
          </div>

          <div className="card">
            <h2>What Happens On-Chain</h2>
            <p className="desc">
              Inside a single atomic Soroban invocation on Protocol 30:
            </p>
            <table className="kv-table">
              <tbody>
                <tr>
                  <td>1. CAP-0084 Decode</td>
                  <td>destination.address() &amp; destination.id()</td>
                </tr>
                <tr>
                  <td>2. Strkey Audit Event</td>
                  <td>destination.to_strkey() → W…</td>
                </tr>
                <tr>
                  <td>3. SEP-41 Token Pull</td>
                  <td>TokenClient::transfer → Vault</td>
                </tr>
                <tr>
                  <td>4. Virtual Sub-Ledger</td>
                  <td>SubBalance(sub_id, token) += amt</td>
                </tr>
                <tr>
                  <td>5. Invoice Engine</td>
                  <td>Pending → PartiallyPaid / Settled</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeTab === "proofs" && (
        <div className="panel-grid">
          <div className="card">
            <h2>Verified Deployed Testnet Contracts (Protocol 30)</h2>
            <p className="desc">
              Every contract below is deployed live on Stellar Testnet and verifiable on Stellar
              Expert &amp; Stellar Lab.
            </p>
            <div className="tx-list">
              {[
                {
                  label: "QuasarVault (CAP-0087 PQ Smart Account + CAP-0084 W… Router)",
                  id: DEPLOYMENT.contracts.quasarVault,
                },
                {
                  label: "QuasarPriceGuard (Multi-Oracle Median + Spread Circuit Breaker)",
                  id: DEPLOYMENT.contracts.quasarPriceGuard,
                },
                {
                  label: `SEP-41 Asset Contract (${DEPLOYMENT.contracts.demoTokenSymbol} SAC)`,
                  id: DEPLOYMENT.contracts.demoTokenSac,
                },
              ].map((c) => (
                <div className="tx-item" key={c.label}>
                  <div className="tx-head">
                    <strong>{c.label}</strong>
                    <span className="tx-tag">Contract</span>
                  </div>
                  <a
                    className="tx-link"
                    href={`https://stellar.expert/explorer/testnet/contract/${c.id}`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {c.id} <ExternalLink size={12} />
                  </a>
                </div>
              ))}
            </div>
          </div>

          <div className="card">
            <h2>End-to-End Live Testnet Transaction Proofs</h2>
            <p className="desc">
              Real Protocol 30 transactions executed on Stellar Testnet during verification:
            </p>
            <div className="tx-list">
              {DEPLOYMENT.transactions.map((t) => (
                <div className="tx-item" key={t.txHash + t.step}>
                  <div className="tx-head">
                    <strong>{t.step}</strong>
                    <span className="tx-tag">{t.featureTag}</span>
                  </div>
                  <div style={{ fontSize: "0.82rem", color: "var(--text-1)" }}>
                    {t.description}
                  </div>
                  <a
                    className="tx-link"
                    href={t.explorerUrl}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {t.txHash.slice(0, 24)}…{t.txHash.slice(-10)} <ExternalLink size={12} />
                  </a>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
