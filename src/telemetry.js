/**
 * VerifiableAgentGuard — Live Adoption, DID & Guard Telemetry Registry
 *
 * Tracks unique Agent DIDs issued, W3C VCs verified, Zero-PII selective disclosures,
 * shielded PII fields, firewall blocks by attack category, and MCP invocations.
 * Never stores raw PII — only cryptographic hashes, DIDs, and redacted audit receipts.
 */

const state = {
  startedAt: null,
  uniqueAgentDids: new Set(),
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
};

function ensureStarted() {
  if (!state.startedAt) {
    state.startedAt = new Date().toISOString();
  }
  return state.startedAt;
}

const MAX_RECENT = 24;

function pushRecent(entry) {
  ensureStarted();
  state.recentReceipts.unshift(entry);
  if (state.recentReceipts.length > MAX_RECENT) {
    state.recentReceipts.length = MAX_RECENT;
  }
}

export function recordVcIssued({ holderDid, credentialId, shieldedPiiCount = 0 }) {
  if (holderDid) state.uniqueAgentDids.add(holderDid);
  state.vcsIssued += 1;
  state.piiFieldsShielded += Number(shieldedPiiCount) || 0;
  pushRecent({
    event: "VC_ISSUED",
    decision: "ISSUED",
    credentialId,
    agentDid: holderDid,
    detail: `Zero-PII Ed25519 VC minted (${shieldedPiiCount} PII fields Merkle-shielded)`,
    timestamp: new Date().toISOString(),
  });
}

export function recordVcVerified({ credentialId, valid }) {
  state.vcsVerified += 1;
  pushRecent({
    event: "VC_VERIFIED",
    decision: valid ? "VALID" : "INVALID",
    credentialId,
    detail: valid ? "Stateless Ed25519 issuer proof verified" : "VC verification rejected",
    timestamp: new Date().toISOString(),
  });
}

export function recordPresentationGenerated({ holderDid, hiddenPiiCount = 0, presentationId }) {
  if (holderDid) state.uniqueAgentDids.add(holderDid);
  state.presentationsGenerated += 1;
  state.piiFieldsShielded += Number(hiddenPiiCount) || 0;
  pushRecent({
    event: "VP_GENERATED",
    decision: "DISCLOSED",
    presentationId,
    agentDid: holderDid,
    detail: `Selective disclosure VP signed (${hiddenPiiCount} PII fields hidden)`,
    timestamp: new Date().toISOString(),
  });
}

export function recordPresentationVerified({ presentationId, valid }) {
  state.presentationsVerified += 1;
  pushRecent({
    event: "VP_VERIFIED",
    decision: valid ? "VALID" : "INVALID",
    presentationId,
    detail: valid ? "Holder Ed25519 + Merkle proofs verified" : "VP proof rejected",
    timestamp: new Date().toISOString(),
  });
}

export function recordRevocation({ credentialId, reason }) {
  state.revocationsIssued += 1;
  pushRecent({
    event: "VC_REVOKED",
    decision: "REVOKED",
    credentialId,
    detail: `Signed revocation receipt emitted (${reason})`,
    timestamp: new Date().toISOString(),
  });
}

export function recordGuardDecision(result) {
  if (result.allowed) {
    state.guardAllowed += 1;
  } else {
    state.guardDenied += 1;
    let categorized = false;
    for (const code of result.reasonCodes || []) {
      if (code in state.blocksByCategory) {
        state.blocksByCategory[code] += 1;
        categorized = true;
      }
    }
    if (!categorized) {
      state.blocksByCategory.CRYPTO_OR_OTHER += 1;
    }
  }
  const r = result.auditReceipt;
  if (r?.agentDid && r.agentDid !== "did:key:unknown") {
    state.uniqueAgentDids.add(r.agentDid);
  }
  pushRecent({
    event: "GUARD_DECISION",
    decision: result.decision,
    receiptId: r?.receiptId,
    agentDid: r?.agentDid,
    toolName: r?.toolName,
    reasonCodes: result.reasonCodes,
    actionHash: r?.actionHash?.slice(0, 16),
    timestamp: r?.timestamp || new Date().toISOString(),
  });
}

export function recordMcpCall(method, toolName = null) {
  state.mcpCalls += 1;
  if (toolName) {
    pushRecent({
      event: "MCP_TOOL_CALL",
      decision: "OK",
      toolName,
      detail: `JSON-RPC ${method} -> ${toolName}`,
      timestamp: new Date().toISOString(),
    });
  }
}

export function getTelemetrySnapshot() {
  return {
    startedAt: ensureStarted(),
    metrics: {
      uniqueAgentDids: state.uniqueAgentDids.size,
      vcsIssued: state.vcsIssued,
      vcsVerified: state.vcsVerified,
      presentationsGenerated: state.presentationsGenerated,
      presentationsVerified: state.presentationsVerified,
      revocationsIssued: state.revocationsIssued,
      piiFieldsShielded: state.piiFieldsShielded,
      guardAllowed: state.guardAllowed,
      guardDenied: state.guardDenied,
      totalGuardEvaluations: state.guardAllowed + state.guardDenied,
      mcpCalls: state.mcpCalls,
    },
    blocksByCategory: { ...state.blocksByCategory },
    recentAuditFeed: state.recentReceipts.slice(0, 14),
  };
}

export function resetTelemetryForTests() {
  state.uniqueAgentDids.clear();
  state.vcsIssued = 0;
  state.vcsVerified = 0;
  state.presentationsGenerated = 0;
  state.presentationsVerified = 0;
  state.revocationsIssued = 0;
  state.piiFieldsShielded = 0;
  state.guardAllowed = 0;
  state.guardDenied = 0;
  for (const key of Object.keys(state.blocksByCategory)) {
    state.blocksByCategory[key] = 0;
  }
  state.mcpCalls = 0;
  state.recentReceipts = [];
}
