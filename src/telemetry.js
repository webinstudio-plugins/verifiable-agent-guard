/**
 * VerifiableAgentGuard — Persistent Cloudflare KV & In-Memory Telemetry Registry
 *
 * Persists unique Agent DIDs (both W3C `did:key` and `did:t3n` aliases), W3C VCs issued/verified,
 * Zero-PII selective disclosures, shielded PII fields, firewall blocks by attack category,
 * MCP JSON-RPC calls, and redacted audit receipts to Cloudflare KV (`TELEMETRY_KV`).
 * Falls back gracefully to in-memory state in local Node.js unit tests (zero KV required).
 * Never stores raw PII — only cryptographic hashes, DIDs, and redacted audit receipts.
 */

const TELEMETRY_KV_KEY = "vag:telemetry:v1";
const MAX_RECENT = 24;
const MAX_RECENT_GUARD = 12;
const MAX_DID_RECORDS = 200;

function createEmptyState() {
  return {
    startedAt: null,
    uniqueAgentDids: [],
    agentDidRecords: {},
    vcsIssued: 0,
    vcsVerified: 0,
    presentationsGenerated: 0,
    presentationsVerified: 0,
    revocationsIssued: 0,
    piiFieldsShielded: 0,
    guardAllowed: 0,
    guardDenied: 0,
    blocksByCategory: {
      SPEND_CAP_EXCEEDED: 0,
      PII_LEAK_DETECTED: 0,
      SECRET_LEAK_DETECTED: 0,
      PROMPT_INJECTION_DETECTED: 0,
      CREDENTIAL_REVOKED: 0,
      SCOPE_NOT_AUTHORIZED: 0,
      CRYPTO_OR_OTHER: 0,
    },
    mcpCalls: 0,
    recentReceipts: [],
    recentGuardDecisions: [],
  };
}

let memoryState = createEmptyState();

function ensureStarted(s) {
  if (!s.startedAt) {
    s.startedAt = new Date().toISOString();
  }
  return s.startedAt;
}

function normalizeState(raw) {
  const base = createEmptyState();
  if (!raw || typeof raw !== "object") return base;
  return {
    ...base,
    ...raw,
    uniqueAgentDids: Array.isArray(raw.uniqueAgentDids) ? raw.uniqueAgentDids : [],
    agentDidRecords:
      raw.agentDidRecords && typeof raw.agentDidRecords === "object" ? raw.agentDidRecords : {},
    blocksByCategory: {
      ...base.blocksByCategory,
      ...(raw.blocksByCategory && typeof raw.blocksByCategory === "object"
        ? raw.blocksByCategory
        : {}),
    },
    recentReceipts: Array.isArray(raw.recentReceipts) ? raw.recentReceipts.slice(0, MAX_RECENT) : [],
    recentGuardDecisions: Array.isArray(raw.recentGuardDecisions)
      ? raw.recentGuardDecisions.slice(0, MAX_RECENT_GUARD)
      : [],
  };
}

async function loadState(env) {
  const kv = env?.TELEMETRY_KV;
  if (!kv) {
    ensureStarted(memoryState);
    return memoryState;
  }
  try {
    const stored = await kv.get(TELEMETRY_KV_KEY, "json");
    if (stored) {
      const normalized = normalizeState(stored);
      ensureStarted(normalized);
      memoryState = normalized;
      return normalized;
    }
  } catch {
    // Fall back to in-memory isolate state if KV read momentarily fails
  }
  ensureStarted(memoryState);
  return memoryState;
}

async function persistState(s, env) {
  memoryState = s;
  const kv = env?.TELEMETRY_KV;
  if (!kv) return;
  try {
    await kv.put(TELEMETRY_KV_KEY, JSON.stringify(s));
  } catch {
    // Never fail an API request solely due to telemetry KV write throttling
  }
}

function addUniqueDid(s, holderDid, meta = {}) {
  if (!holderDid || holderDid === "did:key:unknown") return;
  if (!s.uniqueAgentDids.includes(holderDid)) {
    s.uniqueAgentDids.push(holderDid);
  }
  const existing = s.agentDidRecords[holderDid] || {};
  s.agentDidRecords[holderDid] = {
    did: holderDid,
    t3nAlias: meta.t3nAlias || existing.t3nAlias || null,
    credentialId: meta.credentialId || existing.credentialId || null,
    agentName: meta.agentName || existing.agentName || null,
    issuedAt: existing.issuedAt || meta.issuedAt || new Date().toISOString(),
    lastSeenAt: new Date().toISOString(),
    revoked: meta.revoked !== undefined ? Boolean(meta.revoked) : Boolean(existing.revoked),
  };

  // Cap stored detail map while preserving total unique DID set bounded cleanly
  const keys = Object.keys(s.agentDidRecords);
  if (keys.length > MAX_DID_RECORDS) {
    delete s.agentDidRecords[keys[0]];
  }
}

function pushRecent(s, entry) {
  ensureStarted(s);
  s.recentReceipts.unshift(entry);
  if (s.recentReceipts.length > MAX_RECENT) {
    s.recentReceipts.length = MAX_RECENT;
  }
}

export async function recordVcIssued(
  { holderDid, holderT3nAlias = null, credentialId, agentName = null, shieldedPiiCount = 0 },
  env = null
) {
  const s = await loadState(env);
  addUniqueDid(s, holderDid, {
    t3nAlias: holderT3nAlias,
    credentialId,
    agentName,
    revoked: false,
  });
  s.vcsIssued += 1;
  s.piiFieldsShielded += Number(shieldedPiiCount) || 0;
  pushRecent(s, {
    event: "VC_ISSUED",
    decision: "ISSUED",
    credentialId,
    agentDid: holderDid,
    detail: `Zero-PII Ed25519 VC minted (${shieldedPiiCount} PII fields Merkle-shielded)`,
    timestamp: new Date().toISOString(),
  });
  await persistState(s, env);
}

export async function recordVcVerified({ credentialId, valid }, env = null) {
  const s = await loadState(env);
  s.vcsVerified += 1;
  pushRecent(s, {
    event: "VC_VERIFIED",
    decision: valid ? "VALID" : "INVALID",
    credentialId,
    detail: valid ? "Stateless Ed25519 issuer proof verified" : "VC verification rejected",
    timestamp: new Date().toISOString(),
  });
  await persistState(s, env);
}

export async function recordPresentationGenerated(
  { holderDid, holderT3nAlias = null, hiddenPiiCount = 0, presentationId },
  env = null
) {
  const s = await loadState(env);
  addUniqueDid(s, holderDid, { t3nAlias: holderT3nAlias });
  s.presentationsGenerated += 1;
  s.piiFieldsShielded += Number(hiddenPiiCount) || 0;
  pushRecent(s, {
    event: "VP_GENERATED",
    decision: "DISCLOSED",
    presentationId,
    agentDid: holderDid,
    detail: `Selective disclosure VP signed (${hiddenPiiCount} PII fields hidden)`,
    timestamp: new Date().toISOString(),
  });
  await persistState(s, env);
}

export async function recordPresentationVerified({ presentationId, valid }, env = null) {
  const s = await loadState(env);
  s.presentationsVerified += 1;
  pushRecent(s, {
    event: "VP_VERIFIED",
    decision: valid ? "VALID" : "INVALID",
    presentationId,
    detail: valid ? "Holder Ed25519 + Merkle proofs verified" : "VP proof rejected",
    timestamp: new Date().toISOString(),
  });
  await persistState(s, env);
}

export async function recordRevocation({ credentialId, reason }, env = null) {
  const s = await loadState(env);
  s.revocationsIssued += 1;
  for (const rec of Object.values(s.agentDidRecords)) {
    if (rec && rec.credentialId === credentialId) {
      rec.revoked = true;
    }
  }
  pushRecent(s, {
    event: "VC_REVOKED",
    decision: "REVOKED",
    credentialId,
    detail: `Signed revocation receipt emitted (${reason})`,
    timestamp: new Date().toISOString(),
  });
  await persistState(s, env);
}

export async function recordGuardDecision(result, env = null) {
  const s = await loadState(env);
  if (result.allowed) {
    s.guardAllowed += 1;
  } else {
    s.guardDenied += 1;
    let categorized = false;
    for (const code of result.reasonCodes || []) {
      if (code in s.blocksByCategory) {
        s.blocksByCategory[code] += 1;
        categorized = true;
      }
    }
    if (!categorized) {
      s.blocksByCategory.CRYPTO_OR_OTHER += 1;
    }
  }
  const r = result.auditReceipt;
  if (r?.agentDid && r.agentDid !== "did:key:unknown") {
    addUniqueDid(s, r.agentDid, { credentialId: r.credentialId });
  }
  const seq = s.guardAllowed + s.guardDenied;
  const guardEntry = {
    event: "GUARD_DECISION",
    decision: result.decision,
    ledgerSeq: seq,
    receiptId: r?.receiptId,
    agentDid: r?.agentDid,
    toolName: r?.toolName,
    reasonCodes: result.reasonCodes,
    actionHash: r?.actionHash?.slice(0, 16),
    timestamp: r?.timestamp || new Date().toISOString(),
  };
  pushRecent(s, guardEntry);
  s.recentGuardDecisions.unshift(guardEntry);
  if (s.recentGuardDecisions.length > MAX_RECENT_GUARD) {
    s.recentGuardDecisions.length = MAX_RECENT_GUARD;
  }
  await persistState(s, env);
  return seq;
}

export async function recordMcpCall(method, toolName = null, env = null, { logToFeed = true } = {}) {
  const s = await loadState(env);
  s.mcpCalls += 1;
  if (toolName && logToFeed) {
    pushRecent(s, {
      event: "MCP_TOOL_CALL",
      decision: "OK",
      toolName,
      detail: `JSON-RPC ${method} -> ${toolName}`,
      timestamp: new Date().toISOString(),
    });
  }
  await persistState(s, env);
}

export async function getTelemetrySnapshot(env = null) {
  const s = await loadState(env);
  return {
    startedAt: ensureStarted(s),
    persistence: env?.TELEMETRY_KV ? "cloudflare-kv" : "in-memory",
    metrics: {
      uniqueAgentDids: s.uniqueAgentDids.length,
      vcsIssued: s.vcsIssued,
      vcsVerified: s.vcsVerified,
      presentationsGenerated: s.presentationsGenerated,
      presentationsVerified: s.presentationsVerified,
      revocationsIssued: s.revocationsIssued,
      piiFieldsShielded: s.piiFieldsShielded,
      guardAllowed: s.guardAllowed,
      guardDenied: s.guardDenied,
      totalGuardEvaluations: s.guardAllowed + s.guardDenied,
      mcpCalls: s.mcpCalls,
    },
    blocksByCategory: { ...s.blocksByCategory },
    recentAuditFeed: s.recentReceipts.slice(0, 14),
    recentGuardDecisions: s.recentGuardDecisions.slice(0, 8),
  };
}

/**
 * Returns the persistent directory of all Authority & Autonomous Agent DIDs involved
 * in this deployment (supporting both W3C `did:key` and Terminal 3 `did:t3n` aliases).
 */
export async function getDidsDirectory(env = null, authority = null) {
  const s = await loadState(env);
  const agentDids = Object.values(s.agentDidRecords).sort((a, b) =>
    String(b.lastSeenAt || "").localeCompare(String(a.lastSeenAt || ""))
  );
  return {
    persistence: env?.TELEMETRY_KV ? "cloudflare-kv" : "in-memory",
    t3Environment: env?.T3_ENVIRONMENT || "testnet",
    authority: authority
      ? {
          role: "credential-issuer-and-policy-authority",
          didKey: authority.did,
          t3nAlias: authority.t3nAlias,
        }
      : null,
    totalUniqueAgentDids: s.uniqueAgentDids.length,
    totalDidsIncludingAuthority: s.uniqueAgentDids.length + (authority ? 1 : 0),
    agentDids,
    exportedAt: new Date().toISOString(),
  };
}

export function resetTelemetryForTests() {
  memoryState = createEmptyState();
}
