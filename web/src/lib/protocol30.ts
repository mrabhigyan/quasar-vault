import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { ed25519 } from "@noble/curves/ed25519";
import { p256 } from "@noble/curves/p256";
import { Address, authorizeEntry, xdr } from "@stellar/stellar-sdk";

export const PQ_DOMAIN_CONTEXT = new TextEncoder().encode("QuasarVault:Protocol30:v1");

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const VERSION_CONTRACT_C = 2 << 3; // 16 ('C')
const VERSION_MUXED_CONTRACT_W = 22 << 3; // 176 ('W')

/**
 * CRC16-XMODEM checksum used by Stellar Strkey (SEP-0023 / CAP-0084),
 * returned as 2-byte little-endian Uint8Array.
 */
export function crc16XmodemLE(data: Uint8Array): Uint8Array {
  let crc = 0x0000;
  for (let i = 0; i < data.length; i++) {
    crc ^= data[i] << 8;
    for (let bit = 0; bit < 8; bit++) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return new Uint8Array([crc & 0xff, (crc >> 8) & 0xff]);
}

function base32EncodeNoPad(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function base32DecodeNoPad(input: string): Uint8Array {
  const clean = input.trim().replace(/=+$/, "").toUpperCase();
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character '${clean[i]}' at index ${i}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export function decodeContractStrkey(cAddress: string): Uint8Array {
  const raw = base32DecodeNoPad(cAddress);
  if (raw.length !== 35 || raw[0] !== VERSION_CONTRACT_C) {
    throw new Error(`Expected 56-char C... contract strkey, received '${cAddress}'`);
  }
  const expectedCrc = crc16XmodemLE(raw.subarray(0, 33));
  if (raw[33] !== expectedCrc[0] || raw[34] !== expectedCrc[1]) {
    throw new Error("Invalid CRC16 checksum on C... contract strkey");
  }
  return raw.subarray(1, 33);
}

export function encodeContractStrkey(contractId32: Uint8Array): string {
  if (contractId32.length !== 32) {
    throw new Error(`contractId must be 32 bytes, got ${contractId32.length}`);
  }
  const payload = new Uint8Array(33);
  payload[0] = VERSION_CONTRACT_C;
  payload.set(contractId32, 1);
  const crc = crc16XmodemLE(payload);
  const full = new Uint8Array(35);
  full.set(payload, 0);
  full.set(crc, 33);
  return base32EncodeNoPad(full);
}

/**
 * CAP-0084: Encodes a Soroban `C...` contract address + 64-bit virtual sub-account ID
 * into a 69-character Protocol 30 `W...` Muxed Contract Strkey.
 */
export function encodeMuxedContractStrkey(
  contractStrkey: string,
  subAccountId: bigint | number
): string {
  const id = typeof subAccountId === "number" ? BigInt(subAccountId) : subAccountId;
  if (id < 0n || id > 0xffff_ffff_ffff_ffffn) {
    throw new Error(`subAccountId out of uint64 range: ${id.toString()}`);
  }
  const contractId = decodeContractStrkey(contractStrkey);
  const payload = new Uint8Array(41);
  payload[0] = VERSION_MUXED_CONTRACT_W;
  payload.set(contractId, 1);
  const view = new DataView(payload.buffer);
  view.setBigUint64(33, id, false); // big-endian uint64 per CAP-0084 / stellar-strkey
  const crc = crc16XmodemLE(payload);
  const full = new Uint8Array(43);
  full.set(payload, 0);
  full.set(crc, 41);
  return base32EncodeNoPad(full);
}

/**
 * CAP-0084: Decodes a 69-character `W...` Muxed Contract Strkey into its underlying
 * `C...` contract address, raw 32-byte contract ID, and 64-bit sub-account ID.
 */
export function decodeMuxedContractStrkey(wAddress: string): {
  contractAddress: string;
  contractId: Uint8Array;
  subAccountId: bigint;
} {
  const raw = base32DecodeNoPad(wAddress);
  if (raw.length !== 43 || raw[0] !== VERSION_MUXED_CONTRACT_W) {
    throw new Error(`Expected 69-char W... muxed contract strkey, got '${wAddress}'`);
  }
  const expectedCrc = crc16XmodemLE(raw.subarray(0, 41));
  if (raw[41] !== expectedCrc[0] || raw[42] !== expectedCrc[1]) {
    throw new Error("Invalid CRC16 checksum on W... muxed contract strkey");
  }
  const contractId = raw.subarray(1, 33);
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const subAccountId = view.getBigUint64(33, false);
  return {
    contractAddress: encodeContractStrkey(contractId),
    contractId: new Uint8Array(contractId),
    subAccountId,
  };
}

/**
 * Builds a Protocol 30 `ScVal::Address(ScAddress::MuxedContract)` XDR value
 * ready for Soroban contract calls accepting `MuxedAddress`.
 */
export function muxedContractToScVal(
  contractStrkey: string,
  subAccountId: bigint | number
): xdr.ScVal {
  const id = typeof subAccountId === "number" ? BigInt(subAccountId) : subAccountId;
  const wStrkey = encodeMuxedContractStrkey(contractStrkey, id);
  return Address.fromString(wStrkey).toScVal();
}

export interface MlDsa65Keypair {
  seed: Uint8Array; // 32 bytes
  publicKey: Uint8Array; // 1,952 bytes (FIPS 204 ML-DSA-65)
  secretKey: Uint8Array; // 4,032 bytes (FIPS 204 ML-DSA-65)
}

/**
 * CAP-0087: Deterministic NIST FIPS 204 ML-DSA-65 keypair generation from a 32-byte seed.
 */
export function generateMlDsa65Keypair(seed32?: Uint8Array): MlDsa65Keypair {
  const seed =
    seed32 ??
    globalThis.crypto.getRandomValues(new Uint8Array(32));
  if (seed.length !== 32) {
    throw new Error(`ML-DSA-65 seed must be 32 bytes, got ${seed.length}`);
  }
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  return { seed, publicKey, secretKey };
}

/**
 * CAP-0087: Signs a 32-byte Soroban authorization payload using NIST FIPS 204 ML-DSA-65
 * with QuasarVault's domain-separation context (`QuasarVault:Protocol30:v1`).
 */
export function signMlDsa65(payload32: Uint8Array, secretKey: Uint8Array): Uint8Array {
  if (payload32.length !== 32) {
    throw new Error(`Expected 32-byte Soroban auth payload, got ${payload32.length}`);
  }
  return ml_dsa65.sign(secretKey, payload32, PQ_DOMAIN_CONTEXT);
}

export function verifyMlDsa65Local(
  payload32: Uint8Array,
  signature3309: Uint8Array,
  publicKey1952: Uint8Array
): boolean {
  const verifyWithCtx = ml_dsa65.verify as (
    pk: Uint8Array,
    msg: Uint8Array,
    sig: Uint8Array,
    ctx?: Uint8Array
  ) => boolean;
  return verifyWithCtx(publicKey1952, payload32, signature3309, PQ_DOMAIN_CONTEXT);
}

export function generateEd25519Keypair(seed32?: Uint8Array): {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
} {
  const secretKey = seed32 ?? ed25519.utils.randomPrivateKey();
  const publicKey = ed25519.getPublicKey(secretKey);
  return { secretKey, publicKey };
}

export function signEd25519(payload32: Uint8Array, secretKey32: Uint8Array): Uint8Array {
  return ed25519.sign(payload32, secretKey32);
}

export function generatePasskeyP256Keypair(seed32?: Uint8Array): {
  secretKey: Uint8Array;
  publicKeyUncompressed65: Uint8Array;
} {
  const secretKey = seed32 ?? p256.utils.randomPrivateKey();
  const publicKeyUncompressed65 = p256.getPublicKey(secretKey, false);
  return { secretKey, publicKeyUncompressed65 };
}

export function signPasskeyP256Prehash(
  payload32: Uint8Array,
  secretKey32: Uint8Array
): Uint8Array {
  const sig = p256.sign(payload32, secretKey32, { lowS: true, prehash: false });
  return sig.toCompactRawBytes();
}

export function buildClassicalPublicKeyScVal(
  kind: "Ed25519" | "Secp256r1",
  publicKey: Uint8Array
): xdr.ScVal {
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol(kind),
    xdr.ScVal.scvBytes(new Uint8Array(publicKey)),
  ]);
}

export function buildClassicalSigScVal(
  kind: "Ed25519" | "Secp256r1",
  sig64: Uint8Array
): xdr.ScVal {
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol(kind),
    xdr.ScVal.scvBytes(new Uint8Array(sig64)),
  ]);
}

export function buildHybridGuardianSignatureScVal(
  classicalKind: "Ed25519" | "Secp256r1",
  classicalSig64: Uint8Array,
  pqSig3309: Uint8Array
): xdr.ScVal {
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("HybridGuardian"),
    buildClassicalSigScVal(classicalKind, classicalSig64),
    xdr.ScVal.scvBytes(new Uint8Array(pqSig3309)),
  ]);
}

export function buildQuantumRecoverySignatureScVal(pqSig3309: Uint8Array): xdr.ScVal {
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("QuantumRecovery"),
    xdr.ScVal.scvBytes(new Uint8Array(pqSig3309)),
  ]);
}

export function buildAgentSessionSignatureScVal(
  sessionId: number,
  classicalKind: "Ed25519" | "Secp256r1",
  classicalSig64: Uint8Array
): xdr.ScVal {
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("AgentSession"),
    xdr.ScVal.scvU32(sessionId),
    buildClassicalSigScVal(classicalKind, classicalSig64),
  ]);
}

/**
 * Authorizes a Soroban `SorobanAuthorizationEntry` (including Protocol 30 / CAP-71
 * `sorobanCredentialsAddressV2`) using a custom `QuasarSignature` XDR credential
 * consumed by `QuasarVault::__check_auth`.
 */
export async function authorizeEntryWithQuasar(
  entry: xdr.SorobanAuthorizationEntry,
  networkPassphrase: string,
  signatureExpirationLedger: number,
  signPayload: (payload32: Uint8Array) => xdr.ScVal
): Promise<{ entry: xdr.SorobanAuthorizationEntry; payload32: Uint8Array }> {
  let capturedPayload = new Uint8Array(32);
  const signedEntry = await authorizeEntry(
    entry,
    async (_preimage, payload) => {
      capturedPayload = new Uint8Array(payload);
      return {
        signatureScVal: signPayload(capturedPayload),
      };
    },
    signatureExpirationLedger,
    networkPassphrase
  );
  return { entry: signedEntry, payload32: capturedPayload };
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/, "");
  if (clean.length % 2 !== 0) throw new Error("Hex string must have even length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function addressToScVal(addrStr: string): xdr.ScVal {
  if (addrStr.startsWith("W")) {
    const decoded = decodeMuxedContractStrkey(addrStr);
    return muxedContractToScVal(decoded.contractAddress, decoded.subAccountId);
  }
  return new Address(addrStr).toScVal();
}
