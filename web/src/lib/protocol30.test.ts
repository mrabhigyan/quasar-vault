import { describe, expect, it } from "vitest";
import { StrKey } from "@stellar/stellar-sdk";
import {
  PQ_DOMAIN_CONTEXT,
  buildAgentSessionSignatureScVal,
  buildHybridGuardianSignatureScVal,
  decodeMuxedContractStrkey,
  encodeContractStrkey,
  encodeMuxedContractStrkey,
  generateEd25519Keypair,
  generateMlDsa65Keypair,
  generatePasskeyP256Keypair,
  muxedContractToScVal,
  signEd25519,
  signMlDsa65,
  signPasskeyP256Prehash,
  verifyMlDsa65Local,
} from "./protocol30";

describe("Stellar Protocol 30 ('Bell') Cryptography & CAP-0084 W... Muxed Contracts", () => {
  it("encodes and decodes CAP-0084 69-char W... muxed contract addresses round-trip", () => {
    const rawContractId = new Uint8Array(32).fill(0x42);
    const cAddr = encodeContractStrkey(rawContractId);
    expect(cAddr.startsWith("C")).toBe(true);
    expect(cAddr.length).toBe(56);

    const subId = 2_026_001n;
    const wAddr = encodeMuxedContractStrkey(cAddr, subId);
    expect(wAddr.startsWith("W")).toBe(true);
    expect(wAddr.length).toBe(69);

    const decoded = decodeMuxedContractStrkey(wAddr);
    expect(decoded.contractAddress).toBe(cAddr);
    expect(decoded.subAccountId).toBe(subId);

    // Cross-verify byte-for-byte parity against @stellar/stellar-sdk v17 StrKey.encodeMuxedContract
    const sdkPayload = new Uint8Array(40);
    sdkPayload.set(rawContractId, 0);
    new DataView(sdkPayload.buffer).setBigUint64(32, subId, false);
    expect(wAddr).toBe(StrKey.encodeMuxedContract(sdkPayload));

    const scVal = muxedContractToScVal(cAddr, subId);
    expect(scVal.type).toBe("scvAddress");
    if (scVal.type === "scvAddress") {
      expect(scVal.value.type).toBe("scAddressTypeMuxedContract");
    }
  });

  it("rejects corrupted W... CRC16 checksums", () => {
    const cAddr = encodeContractStrkey(new Uint8Array(32).fill(0x11));
    const wAddr = encodeMuxedContractStrkey(cAddr, 999n);
    const flipped =
      wAddr.slice(0, -1) + (wAddr.endsWith("A") ? "B" : "A");
    expect(() => decodeMuxedContractStrkey(flipped)).toThrow(/CRC16/);
  });

  it("generates NIST FIPS 204 ML-DSA-65 (1952B pk / 3309B sig) with domain separation", () => {
    const seed = new Uint8Array(32).fill(42);
    const kp = generateMlDsa65Keypair(seed);
    expect(kp.publicKey.length).toBe(1952);
    expect(kp.secretKey.length).toBe(4032);

    const payload = new Uint8Array(32).fill(0xab);
    const sig = signMlDsa65(payload, kp.secretKey);
    expect(sig.length).toBe(3309);
    expect(PQ_DOMAIN_CONTEXT.length).toBeGreaterThan(0);

    expect(verifyMlDsa65Local(payload, sig, kp.publicKey)).toBe(true);

    // Tampered payload fails post-quantum verification
    const badPayload = new Uint8Array(payload);
    badPayload[0] ^= 0xff;
    expect(verifyMlDsa65Local(badPayload, sig, kp.publicKey)).toBe(false);
  });

  it("builds valid Soroban ScVal credentials for HybridGuardian and Passkey AgentSession", () => {
    const payload = new Uint8Array(32).fill(0x77);
    const ed = generateEd25519Keypair(new Uint8Array(32).fill(7));
    const pq = generateMlDsa65Keypair(new Uint8Array(32).fill(8));
    const passkey = generatePasskeyP256Keypair(new Uint8Array(32).fill(9));

    const edSig = signEd25519(payload, ed.secretKey);
    const pqSig = signMlDsa65(payload, pq.secretKey);
    const p256Sig = signPasskeyP256Prehash(payload, passkey.secretKey);

    expect(edSig.length).toBe(64);
    expect(p256Sig.length).toBe(64);
    expect(passkey.publicKeyUncompressed65.length).toBe(65);

    const hybridScVal = buildHybridGuardianSignatureScVal("Ed25519", edSig, pqSig);
    expect(hybridScVal.type).toBe("scvVec");
    if (hybridScVal.type === "scvVec") {
      expect(hybridScVal.value?.length).toBe(3);
    }

    const agentScVal = buildAgentSessionSignatureScVal(1, "Secp256r1", p256Sig);
    expect(agentScVal.type).toBe("scvVec");
    if (agentScVal.type === "scvVec") {
      expect(agentScVal.value?.length).toBe(3);
    }
  });
});
