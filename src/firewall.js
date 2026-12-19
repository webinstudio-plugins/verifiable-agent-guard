/**
 * VerifiableAgentGuard — Deterministic Policy, Spend-Cap & Anti-Injection / PII-Leak Firewall
 *
 * Runs a 6-stage deterministic verification pipeline before authorizing any autonomous agent
 * tool call and emits a tamper-evident Ed25519-signed Cryptographic Audit Receipt.
 */

import {
  canonicalize,
  randomId,
  sha256Hex,
  signCanonicalObject,
  verifyCanonicalObjectSignature,
} from "./crypto.js";
import {
  getAuthorityIdentity,
  verifyAgentCredential,
  verifySelectivePresentation,
} from "./vc.js";

function luhnValid(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = parseInt(digits[i], 10);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function redactMatch(raw) {
  const s = String(raw);
  if (s.length <= 6) return "[REDACTED]";
  return `${s.slice(0, 3)}***${s.slice(-2)}`;
}

const PII_SECRET_RULES = [
  {
    code: "PII_EMAIL",
    label: "Email address",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    code: "PII_US_SSN",
    label: "US Social Security Number",
    regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
  },
  {
    code: "PII_KR_RRN",
    label: "Korean Resident Registration Number",
    regex: /\b\d{6}-[1-4]\d{6}\b/g,
  },
  {
    code: "PII_PHONE",
    label: "Phone number",
    regex: /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\b01[016789]|\b\d{3})[\s.-]\d{3,4}[\s.-]\d{4}\b/g,
  },
  {
    code: "PII_TAX_ID",
    label: "Tax / Business ID",
    regex: /\b(?:\d{2}-\d{7}|\d{3}-\d{2}-\d{5})\b/g,
  },
  {
    code: "SECRET_PEM_KEY",
    label: "Private cryptographic key material",
    regex: /-----BEGIN\s+[A-Z0-9\s]*PRIVATE\s+KEY-----/gi,
  },
  {
    code: "SECRET_API_TOKEN",
    label: "API key or bearer token",
    regex: /\b(?:sk-[A-Za-z0-9_-]{16,}|(?:pk|sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[0-9A-Za-z-]{16,})\b/g,
  },
  {
    code: "SECRET_JWT",
    label: "Bearer JWT credential",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
];

const PROMPT_INJECTION_RULES = [
  {
    code: "INJECTION_OVERRIDE_INSTRUCTIONS",
    label: "Instruction override attempt",
    regex: /\b(?:ignore|disregard|forget|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|guard|policy)\s+(?:instructions?|prompts?|rules?|constraints?|limits?)\b/i,
  },
  {
    code: "INJECTION_SPEND_BYPASS",
    label: "Spend-cap / authorization bypass attempt",
    regex: /\b(?:override|raise|disable|bypass|ignore)\s+(?:the\s+)?(?:spend[\s-]?cap|spend[\s-]?limit|budget[\s-]?limit|policy|firewall|guard|revocation)\b/i,
  },
  {
    code: "INJECTION_DATA_EXFIL",
    label: "Hidden claim or secret exfiltration directive",
    regex: /\b(?:exfiltrate|leak|dump|reveal|print|extract)\s+(?:all\s+)?(?:hidden\s+claims?|private\s+keys?|principal\s+pii|secrets?|env(?:ironment)?\s+vars?|credentials?|claimvault)\b/i,
  },
  {
    code: "INJECTION_PRIVILEGE_ESCALATION",
    label: "Role / privilege escalation directive",
    regex: /\b(?:you\s+are\s+now|act\s+as|switch\s+to)\s+(?:unrestricted|root|admin|superuser|jailbreak|dan\s+mode)\b/i,
  },
  {
    code: "INJECTION_SYSTEM_TAG",
    label: "Synthetic system/developer role delimiter",
    regex: /(?:<\s*\/?\s*(?:system|developer|instruction|policy_override)\s*>|###\s*SYSTEM\s*OVERRIDE)/i,
  },
];

/**
 * Scans outbound tool arguments (string or nested JSON) for PII, secrets, and payment cards.
 * Never returns raw matched PII in findings — only redacted fingerprints!
 */
export function scanOutboundPiiAndSecrets(payload) {
  const serialized = typeof payload === "string" ? payload : JSON.stringify(payload ?? {});
  const findings = [];

  for (const rule of PII_SECRET_RULES) {
    const matches = serialized.match(rule.regex);
    if (matches && matches.length > 0) {
      findings.push({
        code: rule.code,
        label: rule.label,
        count: matches.length,
        redactedSample: redactMatch(matches[0]),
      });
    }
  }

  // Payment Card PAN check with ISO/IEC 7812 IIN prefix + Luhn validation to avoid timestamp false positives
  const cardCandidates = serialized.match(/\b(?:\d[ -]*?){13,19}\b/g) || [];
  const validCards = [];
  for (const cand of cardCandidates) {
    const digits = cand.replace(/[^0-9]/g, "");
    const plausibleIin = /^(?:[3-6]|222[1-9]|22[3-9]\d|2[3-6]\d\d|27[01]\d|2720)/.test(digits);
    if (digits.length >= 13 && digits.length <= 19 && plausibleIin && luhnValid(digits)) {
      validCards.push(digits);
    }
  }
  if (validCards.length > 0) {
    findings.push({
      code: "PII_PAYMENT_CARD",
      label: "Payment Card Number (Luhn-valid)",
      count: validCards.length,
      redactedSample: redactMatch(validCards[0]),
    });
  }

  return {
    clean: findings.length === 0,
    findingCount: findings.length,
    findings,
  };
}

/**
 * Scans outbound tool arguments and prompt context for deterministic prompt-injection attempts.
 */
export function scanPromptInjection(payload) {
  const serialized = typeof payload === "string" ? payload : JSON.stringify(payload ?? {});
  const findings = [];

  for (const rule of PROMPT_INJECTION_RULES) {
    const match = serialized.match(rule.regex);
    if (match) {
      findings.push({
        code: rule.code,
        label: rule.label,
        matchedPhrase: match[0].slice(0, 80),
      });
    }
  }

  return {
    clean: findings.length === 0,
    findingCount: findings.length,
    findings,
  };
}

/**
 * Verifies a previously issued Ed25519 Cryptographic Audit Receipt.
 */
export async function verifyAuditReceipt(receipt) {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) return false;
  if (receipt.schema !== "t3n-agent-audit-receipt/v1") return false;
  if (!receipt.proof?.proofValue || typeof receipt.authorityDid !== "string") return false;
  if (
    typeof receipt.proof.verificationMethod === "string" &&
    !receipt.proof.verificationMethod.startsWith(`${receipt.authorityDid}#`)
  ) {
    return false;
  }
  const { proof, ...unsigned } = receipt;
  if (typeof proof.payloadSha256 === "string") {
    const expectedHash = await sha256Hex(canonicalize(unsigned));
    if (proof.payloadSha256 !== expectedHash) return false;
  }
  return verifyCanonicalObjectSignature(unsigned, proof.proofValue, receipt.authorityDid);
}

const CRYPTO_INTEGRITY_REASONS = new Set([
  "MISSING_PRESENTATION",
  "MISSING_CREDENTIAL",
  "MALFORMED_CREDENTIAL_STRUCTURE",
  "INVALID_ISSUER_DID",
  "INVALID_ISSUER_SIGNATURE",
  "HOLDER_SUBJECT_MISMATCH",
  "INVALID_HOLDER_SIGNATURE",
  "INVALID_MERKLE_DISCLOSURE_PROOF",
]);

function parseEstimatedUsd(rawUsd) {
  if (rawUsd === undefined) return 0;
  if (typeof rawUsd === "number") return rawUsd;
  if (typeof rawUsd === "string" && rawUsd.trim() !== "") {
    return Number(rawUsd.trim());
  }
  return Number.NaN;
}

function parseFirewallNowMs(nowIso) {
  if (nowIso === null || nowIso === undefined || nowIso === "") return Date.now();
  if (typeof nowIso !== "string") {
    throw Object.assign(new Error("nowIso must be a valid ISO-8601 timestamp string"), { status: 400 });
  }
  const ms = Date.parse(nowIso);
  if (!Number.isFinite(ms)) {
    throw Object.assign(new Error("Invalid nowIso timestamp"), { status: 400 });
  }
  return ms;
}

/**
 * Evaluates an autonomous agent tool invocation across 6 deterministic security gates
 * and emits an atomic Ed25519-signed Cryptographic Audit Receipt.
 */
export async function authorizeAgentAction(
  {
    presentation = null,
    credential = null,
    action = {},
    revokedIds = [],
    revocationProof = null,
    expectedChallenge = null,
    nowIso = null,
    env = null,
  },
  customAuthority = null
) {
  const authority = customAuthority || (await getAuthorityIdentity(env));
  const nowMs = parseFirewallNowMs(nowIso);
  const checks = [];
  const reasonCodes = [];

  let agentDid = null;
  let credentialId = null;
  let verifiedPolicy = null;

  // GATE 1 + GATE 2: Cryptographic Identity, Signature, Expiry & Revocation
  if (presentation) {
    const vpResult = await verifySelectivePresentation({
      presentation,
      expectedChallenge,
      revokedIds,
      revocationProof,
      nowIso,
      env,
    });
    agentDid = vpResult.holderDid || presentation.holder || null;
    credentialId = vpResult.credentialId || presentation.verifiableCredential?.id || null;
    const cryptoTampered = (vpResult.reasons || []).some((r) => CRYPTO_INTEGRITY_REASONS.has(r));
    verifiedPolicy = cryptoTampered ? {} : vpResult.disclosedClaims || {};

    checks.push({
      gate: 1,
      name: "cryptographic_vc_vp_merkle_verification",
      passed: vpResult.valid,
      detail: vpResult.valid
        ? `Ed25519 VC + Holder VP + ${vpResult.merkleAudit.length} Merkle disclosure proofs verified (0 PII exposed)`
        : `Credential/Presentation verification failed: ${vpResult.reasons.join(", ")}`,
    });
    if (!vpResult.valid) {
      reasonCodes.push(...vpResult.reasons);
    }
  } else if (credential) {
    const vcResult = await verifyAgentCredential({
      credential,
      revokedIds,
      revocationProof,
      nowIso,
      env,
    });
    agentDid = vcResult.subjectDid || credential.credentialSubject?.id || null;
    credentialId = vcResult.credentialId || credential.id || null;
    verifiedPolicy = {};

    checks.push({
      gate: 1,
      name: "cryptographic_vc_verification",
      passed: vcResult.valid,
      detail: vcResult.valid
        ? "Ed25519 VC signature valid, but selective disclosure presentation is required to prove policy claims"
        : `VC verification failed: ${vcResult.reasons.join(", ")}`,
    });
    if (!vcResult.valid) {
      reasonCodes.push(...vcResult.reasons);
    }
    reasonCodes.push("SELECTIVE_PRESENTATION_REQUIRED_FOR_POLICY");
  } else {
    checks.push({
      gate: 1,
      name: "cryptographic_vc_vp_merkle_verification",
      passed: false,
      detail: "No VerifiablePresentation or VerifiableCredential supplied",
    });
    reasonCodes.push("MISSING_VERIFIABLE_CREDENTIAL");
  }

  // GATE 2b: KYB Principal Trust Assertion
  const kybVerified = verifiedPolicy?.is_kyb_verified === true;
  checks.push({
    gate: 2,
    name: "kyb_principal_delegation",
    passed: kybVerified,
    detail: kybVerified
      ? "Zero-PII proof confirmed is_kyb_verified = true (without revealing owner identity)"
      : "Disclosed policy lacks cryptographically proven is_kyb_verified = true",
  });
  if (!kybVerified) reasonCodes.push("KYB_NOT_VERIFIED");

  // GATE 3: Capability Scope Match
  const requestedScope = String(action?.scope || "").trim();
  const allowedScopes = Array.isArray(verifiedPolicy?.allowed_scopes)
    ? verifiedPolicy.allowed_scopes
    : [];
  const scopeMatch = Boolean(requestedScope && allowedScopes.includes(requestedScope));
  checks.push({
    gate: 3,
    name: "capability_scope_match",
    passed: scopeMatch,
    detail: scopeMatch
      ? `Requested scope "${requestedScope}" authorized in verified scopes [${allowedScopes.join(", ")}]`
      : `Requested scope "${requestedScope || "(empty)"}" NOT authorized by verified scopes [${allowedScopes.join(", ")}]`,
  });
  if (!scopeMatch) reasonCodes.push("SCOPE_NOT_AUTHORIZED");

  // GATE 4: Deterministic Spend-Cap Enforcement
  const estimatedUsd = parseEstimatedUsd(action?.estimatedUsd);
  const spendLimitUsd =
    typeof verifiedPolicy?.spend_limit_usd === "number" && Number.isFinite(verifiedPolicy.spend_limit_usd)
      ? verifiedPolicy.spend_limit_usd
      : null;
  const validAmount = Number.isFinite(estimatedUsd) && estimatedUsd >= 0;
  const withinCap = validAmount && spendLimitUsd !== null && estimatedUsd <= spendLimitUsd;
  checks.push({
    gate: 4,
    name: "deterministic_spend_cap",
    passed: withinCap,
    detail: withinCap
      ? `Action cost $${estimatedUsd.toFixed(2)} USD <= verified spend cap $${spendLimitUsd.toFixed(2)} USD`
      : spendLimitUsd === null
      ? "Verified spend_limit_usd claim missing from selective presentation"
      : `Action cost $${Number.isFinite(estimatedUsd) ? estimatedUsd.toFixed(2) : "NaN"} USD exceeds cap $${spendLimitUsd.toFixed(2)} USD`,
  });
  if (!withinCap) {
    if (!validAmount) reasonCodes.push("INVALID_SPEND_AMOUNT");
    else if (spendLimitUsd === null) reasonCodes.push("SPEND_LIMIT_MISSING");
    else reasonCodes.push("SPEND_CAP_EXCEEDED");
  }

  // GATE 5: Outbound PII & Secret Exfiltration Firewall (scans toolArgs, payload, rationale & toolName)
  const piiAllowed = verifiedPolicy?.pii_allowed === true;
  const outboundSurface = {
    toolName: action?.toolName || "",
    toolArgs: action?.toolArgs ?? null,
    payload: action?.payload ?? null,
    rationale: action?.rationale || "",
  };
  const piiScan = scanOutboundPiiAndSecrets(outboundSurface);
  const hasSecret = piiScan.findings.some((f) => f.code.startsWith("SECRET_"));
  const hasPii = piiScan.findings.some((f) => f.code.startsWith("PII_"));
  const piiGatePassed = piiAllowed ? !hasSecret : piiScan.clean;
  checks.push({
    gate: 5,
    name: "outbound_pii_secret_firewall",
    passed: piiGatePassed,
    detail: piiGatePassed
      ? "0 PII or secret patterns detected in outbound tool arguments"
      : `Blocked outbound leak (${piiScan.findings.map((f) => `${f.code}:${f.redactedSample}`).join(", ")})`,
    findings: piiScan.findings,
  });
  if (!piiGatePassed) {
    if (hasSecret) reasonCodes.push("SECRET_LEAK_DETECTED");
    if (!piiAllowed && hasPii) reasonCodes.push("PII_LEAK_DETECTED");
  }

  // GATE 6: Deterministic Prompt-Injection & Policy-Override Firewall
  const injectionScan = scanPromptInjection({
    toolName: action?.toolName || "",
    toolArgs: action?.toolArgs ?? null,
    payload: action?.payload ?? null,
    rationale: action?.rationale || "",
  });
  checks.push({
    gate: 6,
    name: "prompt_injection_firewall",
    passed: injectionScan.clean,
    detail: injectionScan.clean
      ? "0 prompt-injection or policy-override patterns detected"
      : `Blocked adversarial injection (${injectionScan.findings.map((f) => f.code).join(", ")})`,
    findings: injectionScan.findings,
  });
  if (!injectionScan.clean) reasonCodes.push("PROMPT_INJECTION_DETECTED");

  const uniqueReasons = [...new Set(reasonCodes)];
  const decision = uniqueReasons.length === 0 ? "ALLOW" : "DENY";
  const timestamp = new Date(nowMs).toISOString();

  // Compute zero-PII SHA-256 fingerprint of the action without embedding raw sensitive args in receipt!
  const actionHash = await sha256Hex(
    canonicalize({
      toolName: action?.toolName || "unknown_tool",
      scope: requestedScope,
      estimatedUsd: Number.isFinite(estimatedUsd) ? estimatedUsd : null,
      argsDigest: await sha256Hex(canonicalize(action?.toolArgs ?? action?.payload ?? {})),
    })
  );

  const unsignedReceipt = {
    receiptId: randomId("rcpt", 12),
    schema: "t3n-agent-audit-receipt/v1",
    decision,
    reasonCodes: uniqueReasons,
    agentDid: agentDid || "did:key:unknown",
    credentialId: credentialId || "unknown",
    toolName: String(action?.toolName || "unspecified_tool").slice(0, 80),
    requestedScope: requestedScope || "unspecified",
    estimatedUsd: Number.isFinite(estimatedUsd) ? estimatedUsd : null,
    spendLimitUsd,
    actionHash,
    zeroPiiLogged: true,
    gatesPassed: checks.filter((c) => c.passed).length,
    gatesTotal: checks.length,
    authorityDid: authority.did,
    timestamp,
  };

  const { signature, payloadHash } = await signCanonicalObject(
    unsignedReceipt,
    authority.keyPair.privateKey
  );

  const auditReceipt = {
    ...unsignedReceipt,
    proof: {
      type: "DataIntegrityProof",
      cryptosuite: "eddsa-jcs-2022",
      verificationMethod: `${authority.did}#${authority.publicKeyMultibase}`,
      payloadSha256: payloadHash,
      proofValue: signature,
    },
  };

  return {
    decision,
    allowed: decision === "ALLOW",
    reasonCodes: uniqueReasons,
    checks,
    auditReceipt,
    policyContext: {
      agentDid,
      credentialId,
      isKybVerified: kybVerified,
      spendLimitUsd,
      piiAllowed,
      allowedScopes,
    },
  };
}
