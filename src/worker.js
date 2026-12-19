/**
 * VerifiableAgentGuard — Cloudflare Worker HTTP & Streamable MCP Entrypoint (v1.1.0)
 *
 * Pure Web Crypto (Ed25519 + SHA-256 + HKDF) zero-PII W3C DID/VC issuance,
 * selective disclosure presentation, 6-gate deterministic policy/spend-cap/PII/injection
 * firewall, Terminal 3 (T3N) enclave/gateway interop adapter, persistent Cloudflare KV
 * telemetry + DID registry, and Streamable HTTP MCP server (`POST /mcp`).
 *
 * Built by Webin Studio (145-65-00656) for the Terminal 3 Build+Scale Agent Micro Grant.
 */

import { resolveDidDocument } from "./crypto.js";
import { authorizeAgentAction, verifyAuditReceipt } from "./firewall.js";
import { handleMcpJsonRpc, MCP_PROTOCOL_VERSION, MCP_SERVER_INFO, MCP_TOOLS } from "./mcp.js";
import {
  getT3nIntegrationStatus,
  resolveT3nRuntimeConfig,
  syncAuditReceiptToT3nEnclave,
} from "./t3n-adapter.js";
import {
  getDidsDirectory,
  getTelemetrySnapshot,
  recordGuardDecision,
  recordMcpCall,
  recordPresentationGenerated,
  recordPresentationVerified,
  recordRevocation,
  recordVcIssued,
  recordVcVerified,
} from "./telemetry.js";
import { renderTrustCockpitHtml } from "./ui.js";
import {
  createSelectivePresentation,
  getAuthorityIdentity,
  getRevocationRecordPersisted,
  getRevocationRegistrySnapshot,
  issueAgentCredential,
  revokeCredential,
  verifyAgentCredential,
  verifySelectivePresentation,
} from "./vc.js";

const MAX_BODY_BYTES = 262144;
const MAX_MCP_BATCH = 20;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, HEAD, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, MCP-Protocol-Version",
};

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

const ROUTE_ALLOWED_METHODS = {
  "/": "GET, HEAD, OPTIONS",
  "/index.html": "GET, HEAD, OPTIONS",
  "/api/health": "GET, HEAD, OPTIONS",
  "/api/telemetry": "GET, HEAD, OPTIONS",
  "/api/dids": "GET, HEAD, OPTIONS",
  "/api/t3n/status": "GET, HEAD, OPTIONS",
  "/api/did/resolve": "GET, HEAD, OPTIONS",
  "/api/vc/status": "GET, HEAD, OPTIONS",
  "/api/vc/issue": "POST, OPTIONS",
  "/api/vc/verify": "POST, OPTIONS",
  "/api/vc/present": "POST, OPTIONS",
  "/api/vc/verify-presentation": "POST, OPTIONS",
  "/api/vc/revoke": "POST, OPTIONS",
  "/api/guard/authorize": "POST, OPTIONS",
  "/api/receipt/verify": "POST, OPTIONS",
  "/mcp": "GET, POST, HEAD, OPTIONS",
};

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function jsonResponse(data, status = 200, extraHeaders = {}, isHead = false) {
  return new Response(isHead ? null : JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS,
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

async function readJsonBody(request, { allowArray = false } = {}) {
  const contentLength = Number(request.headers.get("content-length"));
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    throw Object.assign(new Error(`Request body exceeds ${MAX_BODY_BYTES} byte limit`), { status: 413 });
  }
  const text = await request.text();
  if (new TextEncoder().encode(text).length > MAX_BODY_BYTES) {
    throw Object.assign(new Error(`Request body exceeds ${MAX_BODY_BYTES} byte limit`), { status: 413 });
  }
  if (!text || !text.trim()) return {};
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw Object.assign(new Error("Invalid JSON request body"), { status: 400 });
  }
  if (allowArray && Array.isArray(parsed)) return parsed;
  if (!isPlainObject(parsed)) {
    throw Object.assign(new Error("JSON request body must be a JSON object"), { status: 400 });
  }
  return parsed;
}

export async function handleRequest(request, env = {}) {
  const url = new URL(request.url);
  const { pathname } = url;
  const method = request.method.toUpperCase();

  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const isRead = method === "GET" || method === "HEAD";
  const isHead = method === "HEAD";

  try {
    // 1. Interactive Institutional Trust Cockpit UI
    if (isRead && (pathname === "/" || pathname === "/index.html")) {
      const authority = await getAuthorityIdentity(env);
      const html = isHead
        ? null
        : renderTrustCockpitHtml({
            origin: url.origin,
            authorityDid: authority.did,
            issuerT3nAlias: authority.t3nAlias,
          });
      return new Response(html, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-cache",
          ...SECURITY_HEADERS,
        },
      });
    }

    // 2. Live Health & Crypto Capabilities Discovery
    if (isRead && pathname === "/api/health") {
      const authority = await getAuthorityIdentity(env);
      const t3n = resolveT3nRuntimeConfig(env);
      return jsonResponse(
        {
          status: "ok",
          service: env.APP_NAME || "VerifiableAgentGuard",
          version: env.APP_VERSION || "1.1.0",
          builder: "Webin Studio (145-65-00656)",
          t3NetworkMode: t3n.mode,
          t3EnclaveBacked: t3n.enclaveBacked,
          t3SdkTarget: t3n.sdkTarget,
          kvPersistence: Boolean(env.TELEMETRY_KV),
          authorityDid: authority.did,
          authorityT3nAlias: authority.t3nAlias,
          cryptoPrimitives: ["Ed25519", "SHA-256", "HKDF-SHA256", "W3C-DID-Key-v0.7", "W3C-VC-v2.0"],
          endpoints: {
            ui: `${url.origin}/`,
            health: `${url.origin}/api/health`,
            telemetry: `${url.origin}/api/telemetry`,
            dids: `${url.origin}/api/dids`,
            t3nStatus: `${url.origin}/api/t3n/status`,
            didResolve: `${url.origin}/api/did/resolve?did=...`,
            vcStatus: `${url.origin}/api/vc/status`,
            vcIssue: `${url.origin}/api/vc/issue`,
            vcVerify: `${url.origin}/api/vc/verify`,
            vcPresent: `${url.origin}/api/vc/present`,
            vcVerifyPresentation: `${url.origin}/api/vc/verify-presentation`,
            vcRevoke: `${url.origin}/api/vc/revoke`,
            guardAuthorize: `${url.origin}/api/guard/authorize`,
            receiptVerify: `${url.origin}/api/receipt/verify`,
            mcp: `${url.origin}/mcp`,
          },
          timestamp: new Date().toISOString(),
        },
        200,
        {},
        isHead
      );
    }

    // 3. Persistent Live Adoption, DID & Guard Telemetry
    if (isRead && pathname === "/api/telemetry") {
      const [authority, telemetry] = await Promise.all([
        getAuthorityIdentity(env),
        getTelemetrySnapshot(env),
      ]);
      return jsonResponse(
        {
          authorityDid: authority.did,
          authorityT3nAlias: authority.t3nAlias,
          revocationRegistryCount: Math.max(
            getRevocationRegistrySnapshot().length,
            telemetry.metrics.revocationsIssued
          ),
          ...telemetry,
        },
        200,
        {},
        isHead
      );
    }

    // 3b. Persistent Public DID Directory (Authority + All Unique Agent did:key & did:t3n Aliases)
    if (isRead && pathname === "/api/dids") {
      const authority = await getAuthorityIdentity(env);
      const directory = await getDidsDirectory(env, authority);
      return jsonResponse(directory, 200, {}, isHead);
    }

    // 3c. Terminal 3 (T3N) Enclave & Tenant Maps Interoperability Status
    if (isRead && pathname === "/api/t3n/status") {
      const [authority, telemetry] = await Promise.all([
        getAuthorityIdentity(env),
        getTelemetrySnapshot(env),
      ]);
      return jsonResponse(getT3nIntegrationStatus(env, authority, telemetry), 200, {}, isHead);
    }

    // 3d. W3C BitstringStatusList & Live Credential Revocation Status Lookup
    if (isRead && pathname === "/api/vc/status") {
      const [authority, telemetry] = await Promise.all([
        getAuthorityIdentity(env),
        getTelemetrySnapshot(env),
      ]);
      const credentialId = url.searchParams.get("credentialId")?.trim() || null;
      const revocationRecord = credentialId
        ? await getRevocationRecordPersisted(credentialId, env)
        : null;
      return jsonResponse(
        {
          "@context": ["https://www.w3.org/ns/credentials/v2"],
          id: `${url.origin}/api/vc/status`,
          type: ["VerifiableCredential", "BitstringStatusListCredential"],
          issuer: authority.did,
          statusPurpose: "revocation",
          persistence: env.TELEMETRY_KV ? "cloudflare-kv" : "in-memory",
          revokedCount: Math.max(
            getRevocationRegistrySnapshot().length,
            telemetry.metrics.revocationsIssued
          ),
          lookup: credentialId
            ? {
                credentialId,
                revoked: Boolean(revocationRecord),
                revocationProof: revocationRecord || null,
              }
            : null,
          checkedAt: new Date().toISOString(),
        },
        200,
        {},
        isHead
      );
    }

    // 4. Stateless W3C DID Document Resolver
    if (isRead && pathname === "/api/did/resolve") {
      const did = url.searchParams.get("did") || (await getAuthorityIdentity(env)).did;
      const doc = await resolveDidDocument(did);
      return jsonResponse({ resolved: true, didDocument: doc }, 200, {}, isHead);
    }

    // 5. Issue W3C Ed25519 Agent Delegation VC (Zero-PII Merkle Commitment Envelope)
    if (method === "POST" && pathname === "/api/vc/issue") {
      const body = await readJsonBody(request);
      const issued = await issueAgentCredential(body, null, env);
      await recordVcIssued(
        {
          holderDid: issued.holderDid,
          holderT3nAlias: issued.holderT3nAlias,
          credentialId: issued.summary.credentialId,
          agentName: issued.credential.credentialSubject.agentName,
          shieldedPiiCount: issued.summary.shieldedPiiCount,
        },
        env
      );
      return jsonResponse(issued, 201);
    }

    // 6. Stateless Ed25519 VC Verification
    if (method === "POST" && pathname === "/api/vc/verify") {
      const body = await readJsonBody(request);
      const result = await verifyAgentCredential({
        credential: body.credential,
        revokedIds: body.revokedIds,
        revocationProof: body.revocationProof,
        nowIso: body.nowIso,
        env,
      });
      await recordVcVerified({ credentialId: result.credentialId, valid: result.valid }, env);
      return jsonResponse(result);
    }

    // 7. Generate Zero-PII Selective Disclosure Verifiable Presentation
    if (method === "POST" && pathname === "/api/vc/present") {
      const body = await readJsonBody(request);
      const presentation = await createSelectivePresentation({
        credential: body.credential,
        claimVault: body.claimVault,
        discloseKeys: body.discloseKeys,
        challenge: body.challenge,
        domain: body.domain,
        allowPiiDisclosure: body.allowPiiDisclosure === true,
      });
      await recordPresentationGenerated(
        {
          holderDid: presentation.holder,
          holderT3nAlias: presentation.holderT3nAlias,
          hiddenPiiCount: presentation.selectiveDisclosure.hiddenPiiCount,
          presentationId: presentation.id,
        },
        env
      );
      return jsonResponse({ presentation }, 201);
    }

    // 8. Verify Zero-PII Selective Disclosure Presentation (Holder Ed25519 + Merkle Proofs)
    if (method === "POST" && pathname === "/api/vc/verify-presentation") {
      const body = await readJsonBody(request);
      const result = await verifySelectivePresentation({
        presentation: body.presentation,
        expectedChallenge: body.expectedChallenge || null,
        revokedIds: body.revokedIds,
        revocationProof: body.revocationProof,
        nowIso: body.nowIso,
        env,
      });
      await recordPresentationVerified({ presentationId: result.presentationId, valid: result.valid }, env);
      return jsonResponse(result);
    }

    // 9. Revoke Credential + Persist to KV + Emit Portable Signed Revocation Receipt
    if (method === "POST" && pathname === "/api/vc/revoke") {
      const body = await readJsonBody(request);
      const credentialId = typeof body.credentialId === "string" ? body.credentialId.trim() : "";
      if (!credentialId || credentialId.length > 200 || /[\r\n\0]/.test(credentialId)) {
        return jsonResponse({ error: "credentialId must be a valid non-empty string (<= 200 chars)" }, 400);
      }
      const revocationProof = await revokeCredential(
        {
          credentialId,
          reason: body.reason || "PRINCIPAL_REVOKED_DELEGATION",
        },
        null,
        env
      );
      await recordRevocation({ credentialId, reason: revocationProof.reason }, env);
      return jsonResponse({ revoked: true, persistedToKv: Boolean(env.TELEMETRY_KV), revocationProof });
    }

    // 10. 6-Gate Deterministic Policy, Spend-Cap, PII-Leak & Prompt-Injection Firewall
    if (method === "POST" && pathname === "/api/guard/authorize") {
      const body = await readJsonBody(request);
      if (body.action !== undefined && !isPlainObject(body.action)) {
        return jsonResponse({ error: "action must be a JSON object" }, 400);
      }
      const result = await authorizeAgentAction({
        presentation: body.presentation,
        credential: body.credential,
        action: body.action || {},
        revokedIds: body.revokedIds,
        revocationProof: body.revocationProof,
        expectedChallenge: body.expectedChallenge || null,
        nowIso: body.nowIso || null,
        env,
      });
      const seq = await recordGuardDecision(result, env);
      result.t3nLedgerSync = await syncAuditReceiptToT3nEnclave(result.auditReceipt, env, seq);
      return jsonResponse(result);
    }

    // 11. Stateless Cryptographic Audit Receipt Verifier
    if (method === "POST" && pathname === "/api/receipt/verify") {
      const body = await readJsonBody(request);
      const valid = await verifyAuditReceipt(body.auditReceipt || body.receipt);
      return jsonResponse({
        valid,
        receiptId: (body.auditReceipt || body.receipt)?.receiptId || null,
        authorityDid: (body.auditReceipt || body.receipt)?.authorityDid || null,
      });
    }

    // 12. Live Streamable HTTP MCP Server (`GET/HEAD /mcp` discovery + `POST /mcp` JSON-RPC 2.0)
    if (pathname === "/mcp") {
      if (isRead) {
        if (!isHead) await recordMcpCall("GET /mcp", null, env);
        return jsonResponse(
          {
            protocol: "Model Context Protocol (Streamable HTTP)",
            protocolVersion: MCP_PROTOCOL_VERSION,
            transport: "streamable-http",
            endpoint: `${url.origin}/mcp`,
            registryId: "io.github.webinstudio-plugins/verifiable-agent-guard",
            serverInfo: MCP_SERVER_INFO,
            tools: MCP_TOOLS.map((t) => ({ name: t.name, description: t.description })),
          },
          200,
          { "MCP-Protocol-Version": MCP_PROTOCOL_VERSION },
          isHead
        );
      }
      if (method === "POST") {
        let payload;
        try {
          payload = await readJsonBody(request, { allowArray: true });
        } catch (err) {
          if (err?.status === 413) {
            return jsonResponse(
              { jsonrpc: "2.0", id: null, error: { code: -32600, message: err.message } },
              413
            );
          }
          const isTypeErr = err?.message?.includes("must be a JSON object");
          return jsonResponse(
            {
              jsonrpc: "2.0",
              id: null,
              error: {
                code: isTypeErr ? -32600 : -32700,
                message: isTypeErr ? "Invalid JSON-RPC 2.0 request" : "Parse error: invalid JSON",
              },
            },
            400
          );
        }

        if (Array.isArray(payload)) {
          if (payload.length === 0 || payload.length > MAX_MCP_BATCH) {
            return jsonResponse(
              {
                jsonrpc: "2.0",
                id: null,
                error: {
                  code: -32600,
                  message:
                    payload.length === 0
                      ? "Invalid Request: JSON-RPC batch must not be empty"
                      : `Invalid Request: JSON-RPC batch exceeds maximum of ${MAX_MCP_BATCH} items`,
                },
              },
              400
            );
          }
          const results = [];
          for (const item of payload) {
            const res = await handleMcpJsonRpc(item, env);
            if (res.body !== null) results.push(res.body);
          }
          if (results.length === 0) {
            return new Response(null, { status: 202, headers: CORS_HEADERS });
          }
          return jsonResponse(results, 200, { "MCP-Protocol-Version": MCP_PROTOCOL_VERSION });
        }

        const res = await handleMcpJsonRpc(payload, env);
        if (res.body === null) {
          return new Response(null, {
            status: res.status,
            headers: { ...CORS_HEADERS, "MCP-Protocol-Version": MCP_PROTOCOL_VERSION },
          });
        }
        return jsonResponse(res.body, res.status, { "MCP-Protocol-Version": MCP_PROTOCOL_VERSION });
      }
    }

    if (ROUTE_ALLOWED_METHODS[pathname]) {
      return jsonResponse(
        { error: "Method Not Allowed", method, path: pathname, allow: ROUTE_ALLOWED_METHODS[pathname] },
        405,
        { Allow: ROUTE_ALLOWED_METHODS[pathname] }
      );
    }

    return jsonResponse({ error: "Not Found", path: pathname }, 404);
  } catch (err) {
    const status = typeof err?.status === "number" ? err.status : 400;
    return jsonResponse(
      {
        error: err?.message || "Bad Request",
        path: pathname,
      },
      status
    );
  }
}

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env, ctx);
  },
};
