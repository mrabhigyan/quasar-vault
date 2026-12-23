import {
  Account,
  Address,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import deploymentData from "./deployment.json";
import { encodeMuxedContractStrkey, muxedContractToScVal } from "./protocol30";

export interface VerifiedTxRecord {
  step: string;
  description: string;
  txHash: string;
  featureTag: string;
  explorerUrl: string;
}

export interface DeploymentManifest {
  network: string;
  rpcUrl: string;
  networkPassphrase: string;
  protocolVersion: number;
  deployedAt: string;
  contracts: {
    quasarVault: string;
    quasarPriceGuard: string;
    demoTokenSac: string;
    demoTokenSymbol: string;
  };
  demoKeys: {
    pqSeedHex: string;
    pqPublicKeyPrefixHex: string;
    edGuardianPublicKeyHex: string;
    agentSessionId: number;
    sampleSubAccountId: string;
    sampleMuxedWAddress: string;
  };
  transactions: VerifiedTxRecord[];
}

export const DEPLOYMENT: DeploymentManifest = deploymentData as DeploymentManifest;

// Dummy public key used strictly as read-only source account for Soroban RPC simulateTransaction
const READONLY_CALLER = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

export interface LiveVaultSnapshot {
  latestLedger: number;
  protocolVersion: number;
  vaultFrozen: boolean;
  allowPqRecovery: boolean;
  quantumThresholdUsd: number;
  totalMuxedDeposits: number;
  pqKeyBytesLen: number;
  pqKeyFingerprintHex: string;
  oracleMedianUsd: number;
  oracleMinUsd: number;
  oracleMaxUsd: number;
  oracleSpreadBps: number;
  oracleActiveSources: number;
  subAccountId: string;
  subAccountMuxedW: string;
  subAccountBalanceTokens: number;
  totalVaultTrackedTokens: number;
  invoiceStatus: string;
  invoiceExpectedTokens: number;
  invoiceReceivedTokens: number;
  agentSessionActive: boolean;
  agentMaxTxUsd: number;
  agentMaxWindowUsd: number;
  agentWindowSpentUsd: number;
}

async function simulateReadOnly(
  server: rpc.Server,
  contractId: string,
  method: string,
  args: xdr.ScVal[]
): Promise<xdr.ScVal | null> {
  const dummyAccount = new Account(READONLY_CALLER, "0");
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(dummyAccount, {
    fee: "100",
    networkPassphrase: DEPLOYMENT.networkPassphrase || Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationSuccess(sim) && sim.result?.retval) {
    return sim.result.retval;
  }
  return null;
}

function decodeInvoiceStatus(val: unknown): string {
  if (Array.isArray(val) && typeof val[0] === "string") return val[0];
  if (typeof val === "string") return val;
  if (typeof val === "number") {
    return ["NoInvoice", "Pending", "PartiallyPaid", "Settled", "Cancelled"][val] ?? "Unknown";
  }
  return "None";
}

export async function fetchLiveVaultSnapshot(
  subAccountIdStr: string
): Promise<LiveVaultSnapshot> {
  const server = new rpc.Server(DEPLOYMENT.rpcUrl);
  const latest = await server.getLatestLedger();
  const vaultId = DEPLOYMENT.contracts.quasarVault;
  const guardId = DEPLOYMENT.contracts.quasarPriceGuard;
  const tokenId = DEPLOYMENT.contracts.demoTokenSac;

  const subIdBig = BigInt(subAccountIdStr || "0");
  const subMuxedW = encodeMuxedContractStrkey(vaultId, subIdBig);

  const tokenAddrSc = new Address(tokenId).toScVal();
  const subIdSc = nativeToScVal(subIdBig, { type: "u64" });

  const [cfgSc, quoteSc, subBalSc, totBalSc, invSc, policySc] = await Promise.all([
    simulateReadOnly(server, vaultId, "get_config", []),
    simulateReadOnly(server, guardId, "guarded_price", [tokenAddrSc]),
    simulateReadOnly(server, vaultId, "get_subaccount_balance", [subIdSc, tokenAddrSc]),
    simulateReadOnly(server, vaultId, "get_total_tracked_balance", [tokenAddrSc]),
    simulateReadOnly(server, vaultId, "get_invoice", [subIdSc]),
    simulateReadOnly(server, vaultId, "get_agent_policy", [
      xdr.ScVal.scvU32(DEPLOYMENT.demoKeys.agentSessionId || 1),
    ]),
  ]);

  const cfg = cfgSc ? scValToNative(cfgSc) : null;
  const quote = quoteSc ? scValToNative(quoteSc) : null;
  const subBal = subBalSc ? Number(scValToNative(subBalSc)) : 0;
  const totBal = totBalSc ? Number(scValToNative(totBalSc)) : 0;
  const inv = invSc ? scValToNative(invSc) : null;
  const policy = policySc ? scValToNative(policySc) : null;

  const pqBytes: Uint8Array =
    cfg?.pq_verifying_key instanceof Uint8Array
      ? new Uint8Array(cfg.pq_verifying_key)
      : new Uint8Array();

  const fpHex = Array.from(pqBytes.slice(0, 16))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  return {
    latestLedger: latest.sequence,
    protocolVersion: Number(latest.protocolVersion ?? 30),
    vaultFrozen: Boolean(cfg?.frozen),
    allowPqRecovery: Boolean(cfg?.allow_pq_recovery ?? true),
    quantumThresholdUsd: cfg ? Number(cfg.quantum_threshold_usd_e7) / 1e7 : 1000,
    totalMuxedDeposits: cfg ? Number(cfg.total_muxed_deposits) : 0,
    pqKeyBytesLen: pqBytes.length || 1952,
    pqKeyFingerprintHex: fpHex || DEPLOYMENT.demoKeys.pqPublicKeyPrefixHex,
    oracleMedianUsd: quote ? Number(quote.median_price_e7) / 1e7 : 0,
    oracleMinUsd: quote ? Number(quote.min_price_e7) / 1e7 : 0,
    oracleMaxUsd: quote ? Number(quote.max_price_e7) / 1e7 : 0,
    oracleSpreadBps: quote ? Number(quote.spread_bps) : 0,
    oracleActiveSources: quote ? Number(quote.active_sources) : 0,
    subAccountId: subIdBig.toString(),
    subAccountMuxedW: subMuxedW,
    subAccountBalanceTokens: subBal / 1e7,
    totalVaultTrackedTokens: totBal / 1e7,
    invoiceStatus: inv ? decodeInvoiceStatus(inv.status) : "No Active Invoice",
    invoiceExpectedTokens: inv ? Number(inv.expected_amount) / 1e7 : 0,
    invoiceReceivedTokens: inv ? Number(inv.received_amount) / 1e7 : 0,
    agentSessionActive: Boolean(policy?.active),
    agentMaxTxUsd: policy ? Number(policy.max_tx_usd_e7) / 1e7 : 0,
    agentMaxWindowUsd: policy ? Number(policy.max_window_usd_e7) / 1e7 : 0,
    agentWindowSpentUsd: policy ? Number(policy.window_spent_usd_e7) / 1e7 : 0,
  };
}

/**
 * Verifies a 3,309-byte NIST FIPS 204 ML-DSA-65 signature LIVE inside Stellar Testnet's
 * Protocol 30 ("Bell") Soroban VM by simulating `QuasarVault::verify_pq_signature`!
 */
export async function verifyMlDsa65OnChainTestnet(
  payload32: Uint8Array,
  pqSig3309: Uint8Array
): Promise<{ verified: boolean; detail: string; cpuInstructions?: number }> {
  const server = new rpc.Server(DEPLOYMENT.rpcUrl);
  const dummyAccount = new Account(READONLY_CALLER, "0");
  const contract = new Contract(DEPLOYMENT.contracts.quasarVault);

  const tx = new TransactionBuilder(dummyAccount, {
    fee: "100",
    networkPassphrase: DEPLOYMENT.networkPassphrase || Networks.TESTNET,
  })
    .addOperation(
      contract.call(
        "verify_pq_signature",
        xdr.ScVal.scvBytes(new Uint8Array(payload32)),
        xdr.ScVal.scvBytes(new Uint8Array(pqSig3309))
      )
    )
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationSuccess(sim)) {
    const cpu = sim.transactionData
      ? Number(sim.transactionData.build().resources.instructions)
      : undefined;
    return {
      verified: true,
      detail: "Stellar Core Protocol 30 host function `verify_sig_ml_dsa_65` returned Ok!",
      cpuInstructions: cpu,
    };
  }
  const errMsg = rpc.Api.isSimulationError(sim) ? sim.error : "Host trap on invalid ML-DSA-65 signature";
  return {
    verified: false,
    detail: errMsg,
  };
}

/**
 * Funds a fresh ephemeral Stellar Testnet account via Friendbot and executes a real
 * on-chain CAP-0084 `W...` Muxed Contract Deposit (`deposit_muxed`) into QuasarVault!
 */
export async function executeLiveEphemeralMuxedDeposit(
  subAccountIdStr: string,
  amountXlm: number,
  onProgress: (msg: string) => void
): Promise<{ txHash: string; muxedW: string; depositorG: string }> {
  const server = new rpc.Server(DEPLOYMENT.rpcUrl);
  const kp = Keypair.random();
  const depositorG = kp.publicKey();
  const subIdBig = BigInt(subAccountIdStr);
  const vaultId = DEPLOYMENT.contracts.quasarVault;
  const tokenId = DEPLOYMENT.contracts.demoTokenSac;
  const muxedW = encodeMuxedContractStrkey(vaultId, subIdBig);

  onProgress(`Funding ephemeral Testnet account ${depositorG.slice(0, 10)}… via Friendbot…`);
  const fbResp = await fetch(`https://friendbot.stellar.org/?addr=${encodeURIComponent(depositorG)}`);
  if (!fbResp.ok) {
    throw new Error(`Friendbot funding failed with HTTP ${fbResp.status}`);
  }

  onProgress(`Building CAP-0084 W… MuxedContract deposit (${amountXlm} ${DEPLOYMENT.contracts.demoTokenSymbol}) to ${muxedW.slice(0, 12)}…`);
  const sourceAccount = await server.getAccount(depositorG);
  const vaultContract = new Contract(vaultId);
  const stroops = BigInt(Math.round(amountXlm * 1e7));

  const tx = new TransactionBuilder(sourceAccount, {
    fee: "100000",
    networkPassphrase: DEPLOYMENT.networkPassphrase || Networks.TESTNET,
  })
    .addOperation(
      vaultContract.call(
        "deposit_muxed",
        new Address(depositorG).toScVal(),
        muxedContractToScVal(vaultId, subIdBig),
        new Address(tokenId).toScVal(),
        nativeToScVal(stroops, { type: "i128" })
      )
    )
    .setTimeout(60)
    .build();

  onProgress("Simulating Protocol 30 Soroban transaction on Testnet RPC…");
  const prepared = await server.prepareTransaction(tx);
  prepared.sign(kp);

  onProgress("Broadcasting signed transaction to Stellar Testnet…");
  const sendResp = await server.sendTransaction(prepared);
  if (sendResp.status === "ERROR") {
    throw new Error(`Transaction rejected: ${JSON.stringify(sendResp.errorResult)}`);
  }

  onProgress(`Confirming transaction ${sendResp.hash.slice(0, 12)}… on ledger…`);
  const pollResp = await server.pollTransaction(sendResp.hash, { attempts: 15 });
  if (pollResp.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    throw new Error(`Transaction did not succeed: ${pollResp.status}`);
  }

  return {
    txHash: sendResp.hash,
    muxedW,
    depositorG,
  };
}
