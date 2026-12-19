/**
 * VerifiableAgentGuard — Cryptographic Core (Pure Web Crypto API)
 *
 * Implements W3C DID `did:key` (Ed25519 / Multicodec 0xed01), W3C DID Core 1.0
 * Document resolution, RFC-8785-style canonical JSON serialization, HKDF-SHA256
 * per-claim salt derivation, and domain-separated SHA-256 Merkle inclusion proofs
 * for zero-PII selective disclosure credentials.
 *
 * Zero external runtime dependencies. Runs identically on Cloudflare Workers and Node.js 20+.
 */

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map(BASE58_ALPHABET.split("").map((ch, idx) => [ch, idx]));

// W3C Multicodec varint prefix for Ed25519 public key (0xed -> 0xed 0x01)
const ED25519_MULTICODEC_PREFIX = new Uint8Array([0xed, 0x01]);

export function utf8ToBytes(str) {
  return ENCODER.encode(String(str));
}

export function bytesToUtf8(bytes) {
  return DECODER.decode(bytes);
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function toBase64Url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function fromBase64Url(str) {
  if (typeof str !== "string" || str.length === 0 || str.length % 4 === 1 || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error("Invalid base64url string");
  }
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function encodeBase58(bytes) {
  const input = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (input.length === 0) return "";

  let zeros = 0;
  while (zeros < input.length && input[zeros] === 0) zeros++;

  const digits = [0];
  for (let i = zeros; i < input.length; i++) {
    let carry = input[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }

  let result = "1".repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) {
    result += BASE58_ALPHABET[digits[i]];
  }
  return result;
}

export function decodeBase58(str) {
  if (typeof str !== "string" || str.length === 0) {
    throw new Error("Invalid base58 string");
  }
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") zeros++;

  const bytes = [0];
  for (let i = zeros; i < str.length; i++) {
    const val = BASE58_MAP.get(str[i]);
    if (val === undefined) {
      throw new Error(`Invalid base58 character: ${str[i]}`);
    }
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }

  const out = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out[out.length - 1 - i] = bytes[i];
  }
  // Remove leading accidental 0 when non-empty decoded value had only leading ones
  if (zeros === str.length) {
    return new Uint8Array(zeros);
  }
  return out;
}

/**
 * Deterministic canonical JSON serialization (RFC-8785 style sorted object keys).
 * Guarantees byte-identical signing payloads across Cloudflare Workers, browsers, and Node.
 */
export function canonicalize(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (typeof value.toJSON === "function") {
    return canonicalize(value.toJSON());
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalize(item === undefined ? null : item)).join(",") + "]";
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return (
    "{" +
    keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(",") +
    "}"
  );
}

export async function sha256Bytes(input) {
  const data = typeof input === "string" ? utf8ToBytes(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

export async function sha256Hex(input) {
  return bytesToHex(await sha256Bytes(input));
}

export function randomBytes(length = 32) {
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}

export function randomId(prefix = "id", byteLength = 12) {
  return `${prefix}_${bytesToHex(randomBytes(byteLength))}`;
}

/**
 * Generates an extractable Ed25519 key pair using Web Crypto and derives its
 * W3C `did:key:z6Mk...` identifier + Terminal 3 T3N interop alias (`did:t3n:agent:...`).
 */
export async function generateEd25519Identity() {
  const keyPair = await crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"]
  );
  const rawPublicKey = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  const publicKeyJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const privateKeyJwk = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
  const did = publicKeyToDidKey(rawPublicKey);
  const t3nAlias = await deriveT3nAlias(rawPublicKey);
  const publicKeyMultibase = did.slice("did:key:".length);

  return {
    did,
    t3nAlias,
    publicKeyMultibase,
    publicKeyHex: bytesToHex(rawPublicKey),
    publicKeyJwk,
    privateKeyJwk,
    keyPair,
  };
}

export function publicKeyToDidKey(rawPublicKeyBytes) {
  const raw = rawPublicKeyBytes instanceof Uint8Array ? rawPublicKeyBytes : new Uint8Array(rawPublicKeyBytes);
  if (raw.length !== 32) {
    throw new Error(`Expected 32-byte Ed25519 public key, received ${raw.length} bytes`);
  }
  const prefixed = new Uint8Array(ED25519_MULTICODEC_PREFIX.length + raw.length);
  prefixed.set(ED25519_MULTICODEC_PREFIX, 0);
  prefixed.set(raw, ED25519_MULTICODEC_PREFIX.length);
  return `did:key:z${encodeBase58(prefixed)}`;
}

export function didKeyToPublicKeyBytes(did) {
  if (typeof did !== "string" || !did.startsWith("did:key:z")) {
    throw new Error("Invalid did:key format — expected did:key:z...");
  }
  const parts = did.split("#");
  if (parts.length > 2) {
    throw new Error("Invalid did:key format — unexpected fragment separator");
  }
  const multibasePart = parts[0].slice("did:key:z".length);
  const decoded = decodeBase58(multibasePart);
  if (decoded.length !== 34 || decoded[0] !== 0xed || decoded[1] !== 0x01) {
    throw new Error("Unsupported did:key multicodec — expected Ed25519 (0xed01)");
  }
  return decoded.slice(2);
}

export async function deriveT3nAlias(rawPublicKeyBytes) {
  const hash = await sha256Hex(`t3n-agent-did:v1:${bytesToHex(rawPublicKeyBytes)}`);
  return `did:t3n:agent:${hash.slice(0, 32)}`;
}

export async function importEd25519PublicKeyFromDid(did) {
  const raw = didKeyToPublicKeyBytes(did);
  return crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, true, ["verify"]);
}

export async function importEd25519PrivateKeyFromJwk(privateKeyJwk) {
  if (!privateKeyJwk || privateKeyJwk.kty !== "OKP" || privateKeyJwk.crv !== "Ed25519" || !privateKeyJwk.d) {
    throw new Error("Invalid Ed25519 privateKeyJwk");
  }
  return crypto.subtle.importKey("jwk", privateKeyJwk, { name: "Ed25519" }, true, ["sign"]);
}

export async function signCanonicalObject(obj, privateKeyOrJwk) {
  const key =
    privateKeyOrJwk instanceof CryptoKey
      ? privateKeyOrJwk
      : await importEd25519PrivateKeyFromJwk(privateKeyOrJwk);
  const payload = canonicalize(obj);
  const sigBuf = await crypto.subtle.sign({ name: "Ed25519" }, key, utf8ToBytes(payload));
  return {
    signature: toBase64Url(new Uint8Array(sigBuf)),
    payloadHash: await sha256Hex(payload),
  };
}

export async function verifyCanonicalObjectSignature(obj, signatureBase64Url, didOrPublicKey) {
  try {
    const publicKey =
      didOrPublicKey instanceof CryptoKey
        ? didOrPublicKey
        : await importEd25519PublicKeyFromDid(didOrPublicKey);
    const payload = canonicalize(obj);
    const sigBytes = fromBase64Url(signatureBase64Url);
    if (sigBytes.length !== 64) return false;
    return await crypto.subtle.verify({ name: "Ed25519" }, publicKey, sigBytes, utf8ToBytes(payload));
  } catch {
    return false;
  }
}

/**
 * Resolves a W3C DID Core 1.0 Document directly from any `did:key:z6Mk...` Ed25519 DID,
 * enriching it with Terminal 3 T3N interoperability metadata (`alsoKnownAs`, verification methods).
 */
export async function resolveDidDocument(did) {
  const cleanDid = typeof did === "string" ? did.split("#")[0].trim() : "";
  const rawPublicKey = didKeyToPublicKeyBytes(cleanDid);
  const publicKeyMultibase = cleanDid.slice("did:key:".length);
  const verificationMethodId = `${cleanDid}#${publicKeyMultibase}`;
  const t3nAlias = await deriveT3nAlias(rawPublicKey);
  const publicKeyJwk = {
    kty: "OKP",
    crv: "Ed25519",
    x: toBase64Url(rawPublicKey),
  };

  return {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/multikey/v1",
      "https://terminal3.io/ns/t3n-interop/v1",
    ],
    id: cleanDid,
    alsoKnownAs: [t3nAlias],
    verificationMethod: [
      {
        id: verificationMethodId,
        type: "Multikey",
        controller: cleanDid,
        publicKeyMultibase,
        publicKeyJwk,
      },
    ],
    authentication: [verificationMethodId],
    assertionMethod: [verificationMethodId],
    capabilityDelegation: [verificationMethodId],
    capabilityInvocation: [verificationMethodId],
    t3nInterop: {
      t3nAlias,
      keyType: "Ed25519",
      multicodec: "0xed01",
      keyFingerprintSha256: await sha256Hex(rawPublicKey),
      trustModel: "self-certifying-did-key + t3n-verifiable-credential-envelope",
    },
  };
}

/**
 * Derives a high-entropy 256-bit per-claim blinding salt via Web Crypto HKDF-SHA256.
 */
export async function deriveClaimSaltHKDF(masterSecretBytes, credentialId, claimKey) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    masterSecretBytes,
    "HKDF",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: utf8ToBytes(`verifiable-agent-guard:cred:${credentialId}`),
      info: utf8ToBytes(`t3-vc-claim-salt:v1:${claimKey}`),
    },
    baseKey,
    256
  );
  return toBase64Url(new Uint8Array(bits));
}

export async function hashClaimLeaf(key, value, salt) {
  return sha256Hex(`t3-vc-leaf:v1|${key}|${canonicalize(value)}|${salt}`);
}

export async function hashMerklePair(leftHash, rightHash) {
  return sha256Hex(`t3-vc-node:v1|${leftHash}|${rightHash}`);
}

/**
 * Builds a deterministic, domain-separated binary Merkle tree over all salted claim commitments.
 */
export async function buildSaltedClaimMerkleTree(claimsObj, credentialId, masterSecretBytes = randomBytes(32)) {
  const sortedKeys = Object.keys(claimsObj)
    .filter((k) => claimsObj[k] !== undefined)
    .sort();
  if (sortedKeys.length === 0) {
    throw new Error("At least one claim is required to build a Merkle commitment tree");
  }

  const leaves = [];
  const salts = {};
  for (const key of sortedKeys) {
    const salt = await deriveClaimSaltHKDF(masterSecretBytes, credentialId, key);
    const leafHash = await hashClaimLeaf(key, claimsObj[key], salt);
    salts[key] = salt;
    leaves.push({ key, value: claimsObj[key], salt, leafHash });
  }

  const levels = [leaves.map((l) => l.leafHash)];
  let current = levels[0];
  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      next.push(await hashMerklePair(left, right));
    }
    levels.push(next);
    current = next;
  }

  const root = current[0];
  return {
    root,
    algorithm: "SHA-256-HKDF-Salted-Merkle-v1",
    leafCount: leaves.length,
    sortedKeys,
    salts,
    leaves,
    levels,
  };
}

export function extractMerkleProof(tree, claimKey) {
  const index = tree.sortedKeys.indexOf(claimKey);
  if (index === -1) {
    throw new Error(`Claim key not found in Merkle tree: ${claimKey}`);
  }
  const siblings = [];
  let cursor = index;
  for (let levelIdx = 0; levelIdx < tree.levels.length - 1; levelIdx++) {
    const level = tree.levels[levelIdx];
    const isRight = cursor % 2 === 1;
    const siblingIdx = isRight ? cursor - 1 : cursor + 1 < level.length ? cursor + 1 : cursor;
    siblings.push({
      position: isRight ? "left" : "right",
      hash: level[siblingIdx],
    });
    cursor = Math.floor(cursor / 2);
  }

  return {
    key: claimKey,
    index,
    leafCount: tree.leafCount,
    leafHash: tree.leaves[index].leafHash,
    salt: tree.leaves[index].salt,
    siblings,
  };
}

/**
 * Independently verifies a single disclosed claim against the signed `claimsMerkleRoot`.
 */
export async function verifyClaimMerkleProof({ key, value, salt, proof, expectedRoot }) {
  if (
    !proof ||
    typeof proof !== "object" ||
    !Array.isArray(proof.siblings) ||
    typeof salt !== "string" ||
    salt.length === 0 ||
    typeof expectedRoot !== "string" ||
    !/^[0-9a-f]{64}$/i.test(expectedRoot)
  ) {
    return { valid: false, reason: "MALFORMED_PROOF" };
  }
  if (proof.key !== undefined && proof.key !== key) {
    return { valid: false, reason: "PROOF_KEY_MISMATCH" };
  }
  if (proof.siblings.length > 64) {
    return { valid: false, reason: "PROOF_DEPTH_EXCEEDED" };
  }
  const recomputedLeaf = await hashClaimLeaf(key, value, salt);
  if (recomputedLeaf !== proof.leafHash) {
    return { valid: false, reason: "LEAF_HASH_MISMATCH", recomputedLeaf };
  }
  let acc = recomputedLeaf;
  for (const step of proof.siblings) {
    if (
      !step ||
      typeof step.hash !== "string" ||
      !/^[0-9a-f]{64}$/i.test(step.hash) ||
      (step.position !== "left" && step.position !== "right")
    ) {
      return { valid: false, reason: "INVALID_SIBLING_STEP" };
    }
    acc =
      step.position === "left"
        ? await hashMerklePair(step.hash, acc)
        : await hashMerklePair(acc, step.hash);
  }
  if (acc !== expectedRoot) {
    return { valid: false, reason: "MERKLE_ROOT_MISMATCH", computedRoot: acc };
  }
  return { valid: true, recomputedLeaf, computedRoot: acc };
}
