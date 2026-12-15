/**
 * VerifiableAgentGuard — Cloudflare Worker HTTP & Streamable MCP Entrypoint
 *
 * Pure Web Crypto (Ed25519 + SHA-256 + HKDF) zero-PII W3C DID/VC issuance,
 * selective disclosure presentation, 6-gate deterministic policy/spend-cap/PII/injection
 * firewall, and Streamable HTTP MCP server (`POST /mcp`).
 *
 * Built by Webin Studio (145-65-00656) for the Terminal 3 Build+Scale Agent Micro Grant.
 */

import { resolveDidDocument } from "./crypto.js";
import { authorizeAgentAction, verifyAuditReceipt } from "./firewall.js";
import { handleMcpJsonRpc, MCP_PROTOCOL_VERSION, MCP_SERVER_INFO, MCP_TOOLS } from "./mcp.js";
import {
  getTelemetrySnapshot,
  recordGuardDecision,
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
  getRevocationRegistrySnapshot,
  issueAgentCredential,
  revokeCredential,
  verifyAgentCredential,
  verifySelectivePresentation,
} from "./vc.js";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, Accept, Mcp-Session-Id",
};

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
};

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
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

async function readJsonBody(request) {
  const text = await request.text();
  if (!text || !text.trim()) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw Object.assign(new Error("Invalid JSON request body"), { status: 400 });
  }
}

export async function handleRequest(request, env = {}) {
  const url = new URL(request.url);
  const { pathname } = url;
  const method = request.method.toUpperCase();

  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  try {
    // 1. Interactive Institutional Trust Cockpit UI
    if (method === "GET" && (pathname === "/" || pathname === "/index.html")) {
      const authority = await getAuthorityIdentity();
      const html = renderTrustCockpitHtml({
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
    if (method === "GET" && pathname === "/api/health") {
      const authority = await getAuthorityIdentity();
      return jsonResponse({
        status: "ok",
        service: env.APP_NAME || "VerifiableAgentGuard",
        version: env.APP_VERSION || "1.0.0",
        builder: "Webin Studio (145-65-00656)",
        t3NetworkMode: env.T3_NETWORK_MODE || "t3n-interop-v1",
        authorityDid: authority.did,
        authorityT3nAlias: authority.t3nAlias,
        cryptoPrimitives: ["Ed25519", "SHA-256", "HKDF-SHA256", "W3C-DID-Key-v0.7", "W3C-VC-v2.0"],
        endpoints: {
          ui: `${url.origin}/`,
          health: `${url.origin}/api/health`,
          telemetry: `${url.origin}/api/telemetry`,
          didResolve: `${url.origin}/api/did/resolve?did=...`,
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
      });
    }

    // 3. Live Adoption, DID & Guard Telemetry
    if (method === "GET" && pathname === "/api/telemetry") {
      const authority = await getAuthorityIdentity();
      return jsonResponse({
        authorityDid: authority.did,
        authorityT3nAlias: authority.t3nAlias,
        revocationRegistryCount: getRevocationRegistrySnapshot().length,
        ...getTelemetrySnapshot(),
      });
    }

    // 4. Stateless W3C DID Document Resolver
    if (method === "GET" && pathname === "/api/did/resolve") {
      const did = url.searchParams.get("did") || (await getAuthorityIdentity()).did;
      const doc = await resolveDidDocument(did);
      return jsonResponse({ resolved: true, didDocument: doc });
    }

    // 5. Issue W3C Ed25519 Agent Delegation VC (Zero-PII Merkle Commitment Envelope)
    if (method === "POST" && pathname === "/api/vc/issue") {
      const body = await readJsonBody(request);
      const issued = await issueAgentCredential(body);
      recordVcIssued({
        holderDid: issued.holderDid,
        credentialId: issued.summary.credentialId,
        shieldedPiiCount: issued.summary.shieldedPiiCount,
      });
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
      });
      recordVcVerified({ credentialId: result.credentialId, valid: result.valid });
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
      recordPresentationGenerated({
        holderDid: presentation.holder,
        hiddenPiiCount: presentation.selectiveDisclosure.hiddenPiiCount,
        presentationId: presentation.id,
      });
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
      });
      recordPresentationVerified({ presentationId: result.presentationId, valid: result.valid });
      return jsonResponse(result);
    }

    // 9. Revoke Credential + Emit Portable Signed Revocation Receipt
    if (method === "POST" && pathname === "/api/vc/revoke") {
      const body = await readJsonBody(request);
      if (!body.credentialId) {
        return jsonResponse({ error: "credentialId is required" }, 400);
      }
      const revocationProof = await revokeCredential({
        credentialId: body.credentialId,
        reason: body.reason || "PRINCIPAL_REVOKED_DELEGATION",
      });
      recordRevocation({ credentialId: body.credentialId, reason: revocationProof.reason });
      return jsonResponse({ revoked: true, revocationProof });
    }

    // 10. 6-Gate Deterministic Policy, Spend-Cap, PII-Leak & Prompt-Injection Firewall
    if (method === "POST" && pathname === "/api/guard/authorize") {
      const body = await readJsonBody(request);
      const result = await authorizeAgentAction({
        presentation: body.presentation,
        credential: body.credential,
        action: body.action || {},
        revokedIds: body.revokedIds,
        revocationProof: body.revocationProof,
        expectedChallenge: body.expectedChallenge || null,
        nowIso: body.nowIso || null,
      });
      recordGuardDecision(result);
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

    // 12. Live Streamable HTTP MCP Server (`GET /mcp` discovery + `POST /mcp` JSON-RPC 2.0)
    if (pathname === "/mcp") {
      if (method === "GET") {
        return jsonResponse({
          protocol: "Model Context Protocol (Streamable HTTP)",
          protocolVersion: MCP_PROTOCOL_VERSION,
          transport: "streamable-http",
          endpoint: `${url.origin}/mcp`,
          serverInfo: MCP_SERVER_INFO,
          tools: MCP_TOOLS.map((t) => ({ name: t.name, description: t.description })),
        });
      }
      if (method === "POST") {
        let payload;
        try {
          payload = await readJsonBody(request);
        } catch {
          return jsonResponse(
            { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON" } },
            400
          );
        }

        // Support JSON-RPC batch arrays as well as single objects
        if (Array.isArray(payload)) {
          const results = [];
          for (const item of payload) {
            const res = await handleMcpJsonRpc(item);
            if (res.body !== null) results.push(res.body);
          }
          if (results.length === 0) {
            return new Response(null, { status: 202, headers: CORS_HEADERS });
          }
          return jsonResponse(results, 200);
        }

        const res = await handleMcpJsonRpc(payload);
        if (res.body === null) {
          return new Response(null, { status: res.status, headers: CORS_HEADERS });
        }
        return jsonResponse(res.body, res.status);
      }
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
