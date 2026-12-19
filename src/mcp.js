/**
 * VerifiableAgentGuard — Live Streamable HTTP MCP Server (JSON-RPC 2.0)
 *
 * Exposes 4 real cryptographic verification & policy tools + 3 read-only resources
 * so Claude Desktop, Cursor, Terminal 3 Agent Gateway, and peer autonomous agents
 * can verify DIDs, Ed25519 VCs, Zero-PII Selective Disclosure Presentations,
 * deterministic firewall policies, and T3N interoperability natively.
 */

import { resolveDidDocument } from "./crypto.js";
import { authorizeAgentAction } from "./firewall.js";
import { getT3nIntegrationStatus, syncAuditReceiptToT3nEnclave } from "./t3n-adapter.js";
import {
  getTelemetrySnapshot,
  recordGuardDecision,
  recordMcpCall,
  recordPresentationVerified,
  recordVcVerified,
} from "./telemetry.js";
import {
  DEFAULT_DISCLOSABLE_POLICY_KEYS,
  getAuthorityIdentity,
  SENSITIVE_PII_CLAIM_KEYS,
  verifyAgentCredential,
  verifySelectivePresentation,
} from "./vc.js";

export const MCP_PROTOCOL_VERSION = "2025-03-26";

export const MCP_SERVER_INFO = {
  name: "verifiable-agent-guard-mcp",
  version: "1.1.0",
  title: "VerifiableAgentGuard — Terminal 3 Zero-PII Agent Trust MCP",
  vendor: "Webin Studio (145-65-00656)",
};

export const MCP_TOOLS = [
  {
    name: "t3_verify_agent_vc",
    description:
      "Cryptographically verify a W3C Ed25519 Autonomous Agent Verifiable Credential (did:key signature, temporal validity window, revocation status, and zero-PII envelope check).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["credential"],
      properties: {
        credential: {
          type: "object",
          description: "The W3C Verifiable Credential v2.0 object to verify.",
        },
        revokedIds: {
          type: "array",
          items: { type: "string" },
          description: "Optional list of revoked credential IDs to enforce.",
        },
        revocationProof: {
          type: "object",
          description: "Optional signed CredentialRevocationReceipt proving revocation across isolates.",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "t3_verify_selective_presentation",
    description:
      "Verify a Zero-PII Selective Disclosure Verifiable Presentation: validates Issuer Ed25519 VC, Holder Ed25519 signature, replay challenge nonce, every HKDF-salted Merkle inclusion proof against claimsMerkleRoot, and zero raw PII exposure.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["presentation"],
      properties: {
        presentation: {
          type: "object",
          description: "The ZeroPiiSelectiveDisclosurePresentation object signed by the agent holder.",
        },
        expectedChallenge: {
          type: "string",
          description: "Optional verifier challenge nonce to prevent replay attacks.",
        },
        revokedIds: {
          type: "array",
          items: { type: "string" },
          description: "Optional revoked credential IDs.",
        },
        revocationProof: {
          type: "object",
          description: "Optional signed CredentialRevocationReceipt.",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "t3_check_agent_policy",
    description:
      "Run the 6-gate deterministic Agent Authorization Firewall (Ed25519 VC/VP + Merkle proof + KYB + revocation + capability scope match + spend-cap enforcement + outbound PII/secret leak scan + prompt-injection firewall) and return a signed Ed25519 Audit Receipt.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["presentation", "action"],
      properties: {
        presentation: {
          type: "object",
          description: "Zero-PII Selective Disclosure Presentation proving the agent's policy claims.",
        },
        action: {
          type: "object",
          required: ["toolName", "scope"],
          properties: {
            toolName: { type: "string", description: "Target tool or API action name." },
            scope: { type: "string", description: "Requested capability scope (e.g. read:sec_filings)." },
            estimatedUsd: { type: "number", description: "Estimated USD execution cost for spend-cap enforcement." },
            toolArgs: {
              description: "Outbound tool arguments scanned for PII, secrets, and prompt-injection payloads.",
            },
            rationale: { type: "string", description: "Optional agent rationale text scanned for injection." },
          },
        },
        expectedChallenge: {
          type: "string",
          description: "Optional verifier challenge nonce to prevent presentation replay.",
        },
        revokedIds: { type: "array", items: { type: "string" } },
        revocationProof: { type: "object" },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "t3_inspect_did_document",
    description:
      "Resolve any W3C did:key Ed25519 identifier (did:key:z6Mk...) into a W3C DID Core 1.0 Document with Multikey, publicKeyJwk, verification relationships, and Terminal 3 T3N interoperability metadata (did:t3n:agent alias).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["did"],
      properties: {
        did: {
          type: "string",
          description: "W3C Ed25519 did:key identifier (e.g. did:key:z6Mk...).",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

export const MCP_RESOURCES = [
  {
    uri: "t3://guard/policy-schema",
    name: "VerifiableAgentGuard Zero-PII Policy Schema",
    description: "Disclosable policy keys, shielded PII claim keys, and 6-gate firewall specification.",
    mimeType: "application/json",
  },
  {
    uri: "t3://guard/telemetry",
    name: "Live Persistent Agent DID & Guard Telemetry Snapshot",
    description: "Persistent count of unique agent DIDs, verifications, shielded PII claims, and firewall blocks.",
    mimeType: "application/json",
  },
  {
    uri: "t3://guard/t3n-interop",
    name: "Terminal 3 (T3N) Enclave & Tenant Maps Interop Status",
    description: "SDK mapping (@terminal3/t3n-sdk), runtime mode, and z:<tid>:policy / z:<tid>:ledger map projections.",
    mimeType: "application/json",
  },
];

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function jsonRpcError(id, code, message, data = undefined) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  return { jsonrpc: "2.0", id: id ?? null, error };
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

const KNOWN_MCP_TOOLS = new Set(MCP_TOOLS.map((t) => t.name));

async function executeMcpTool(name, args = {}, env = null) {
  if (!isPlainObject(args)) {
    throw Object.assign(new Error("Tool arguments must be a JSON object"), { code: -32602 });
  }
  switch (name) {
    case "t3_verify_agent_vc": {
      if (!isPlainObject(args.credential)) {
        throw Object.assign(new Error("Missing required object argument: credential"), { code: -32602 });
      }
      const result = await verifyAgentCredential({
        credential: args.credential,
        revokedIds: args.revokedIds,
        revocationProof: args.revocationProof,
        env,
      });
      await recordVcVerified({ credentialId: result.credentialId, valid: result.valid }, env);
      return result;
    }
    case "t3_verify_selective_presentation": {
      if (!isPlainObject(args.presentation)) {
        throw Object.assign(new Error("Missing required object argument: presentation"), { code: -32602 });
      }
      const result = await verifySelectivePresentation({
        presentation: args.presentation,
        expectedChallenge: args.expectedChallenge || null,
        revokedIds: args.revokedIds,
        revocationProof: args.revocationProof,
        env,
      });
      await recordPresentationVerified({ presentationId: result.presentationId, valid: result.valid }, env);
      return result;
    }
    case "t3_check_agent_policy": {
      if (!isPlainObject(args.presentation) || !isPlainObject(args.action)) {
        throw Object.assign(new Error("Missing required object arguments: presentation and action"), {
          code: -32602,
        });
      }
      const result = await authorizeAgentAction({
        presentation: args.presentation,
        action: args.action,
        expectedChallenge: args.expectedChallenge || null,
        revokedIds: args.revokedIds,
        revocationProof: args.revocationProof,
        env,
      });
      const seq = await recordGuardDecision(result, env);
      result.t3nLedgerSync = await syncAuditReceiptToT3nEnclave(result.auditReceipt, env || {}, seq);
      return result;
    }
    case "t3_inspect_did_document": {
      if (typeof args.did !== "string" || !args.did.trim()) {
        throw Object.assign(new Error("Missing required string argument: did"), { code: -32602 });
      }
      try {
        return await resolveDidDocument(args.did.trim());
      } catch (err) {
        throw Object.assign(new Error(err?.message || "Invalid did:key identifier"), { code: -32602 });
      }
    }
    default:
      throw Object.assign(new Error(`Unknown MCP tool: ${name}`), { code: -32601 });
  }
}

export async function handleMcpJsonRpc(payload, env = null) {
  if (!payload || typeof payload !== "object" || payload.jsonrpc !== "2.0" || typeof payload.method !== "string") {
    return {
      status: 400,
      body: jsonRpcError(payload?.id ?? null, -32600, "Invalid JSON-RPC 2.0 request"),
    };
  }

  const { id, method, params = {} } = payload;

  if (method.startsWith("notifications/") && id === undefined) {
    await recordMcpCall(method, null, env);
    return { status: 202, body: null };
  }

  try {
    switch (method) {
      case "initialize": {
        await recordMcpCall(method, null, env);
        return {
          status: 200,
          body: jsonRpcResult(id, {
            protocolVersion: params?.protocolVersion || MCP_PROTOCOL_VERSION,
            capabilities: {
              tools: { listChanged: false },
              resources: { subscribe: false, listChanged: false },
            },
            serverInfo: MCP_SERVER_INFO,
            instructions:
              "Use t3_inspect_did_document, t3_verify_agent_vc, t3_verify_selective_presentation, and t3_check_agent_policy to verify peer autonomous agent credentials and enforce zero-PII spend-cap policies.",
          }),
        };
      }
      case "ping": {
        await recordMcpCall(method, null, env);
        return { status: 200, body: jsonRpcResult(id, { ok: true, timestamp: new Date().toISOString() }) };
      }
      case "tools/list": {
        await recordMcpCall(method, null, env);
        return { status: 200, body: jsonRpcResult(id, { tools: MCP_TOOLS }) };
      }
      case "tools/call": {
        const toolName = params?.name;
        const toolArgs = params?.arguments ?? {};
        if (typeof toolName !== "string" || !toolName.trim()) {
          return {
            status: 200,
            body: jsonRpcError(id, -32602, "params.name must be a tool name string"),
          };
        }
        if (!KNOWN_MCP_TOOLS.has(toolName)) {
          await recordMcpCall(method, null, env, { logToFeed: false });
          return {
            status: 200,
            body: jsonRpcError(id, -32601, `Unknown MCP tool: ${toolName}`),
          };
        }
        const toolOutput = await executeMcpTool(toolName, toolArgs, env);
        await recordMcpCall(method, toolName, env, { logToFeed: true });
        return {
          status: 200,
          body: jsonRpcResult(id, {
            content: [{ type: "text", text: JSON.stringify(toolOutput, null, 2) }],
            structuredContent: toolOutput,
            isError: false,
          }),
        };
      }
      case "resources/list": {
        await recordMcpCall(method, null, env);
        return { status: 200, body: jsonRpcResult(id, { resources: MCP_RESOURCES }) };
      }
      case "resources/read": {
        await recordMcpCall(method, null, env);
        const uri = params?.uri;
        if (uri === "t3://guard/policy-schema") {
          const schemaDoc = {
            schema: "t3n-agent-policy-schema/v1",
            disclosablePolicyKeys: DEFAULT_DISCLOSABLE_POLICY_KEYS,
            shieldedPiiClaimKeys: Array.from(SENSITIVE_PII_CLAIM_KEYS),
            gates: [
              "1. Ed25519 VC + Holder VP + Salted Merkle Disclosure Proofs",
              "2. Zero-PII KYB Principal Trust Assertion",
              "3. Capability Scope Match",
              "4. Deterministic Spend-Cap Enforcement",
              "5. Outbound PII & Secret Leak Firewall (Luhn, SSN, RRN, Email, Keys, JWT)",
              "6. Prompt-Injection & Policy-Override Firewall",
            ],
          };
          return {
            status: 200,
            body: jsonRpcResult(id, {
              contents: [{ uri, mimeType: "application/json", text: JSON.stringify(schemaDoc, null, 2) }],
            }),
          };
        }
        if (uri === "t3://guard/telemetry") {
          const snap = await getTelemetrySnapshot(env);
          return {
            status: 200,
            body: jsonRpcResult(id, {
              contents: [
                {
                  uri,
                  mimeType: "application/json",
                  text: JSON.stringify(snap, null, 2),
                },
              ],
            }),
          };
        }
        if (uri === "t3://guard/t3n-interop") {
          const [authority, snap] = await Promise.all([
            getAuthorityIdentity(env),
            getTelemetrySnapshot(env),
          ]);
          const status = getT3nIntegrationStatus(env || {}, authority, snap);
          return {
            status: 200,
            body: jsonRpcResult(id, {
              contents: [
                {
                  uri,
                  mimeType: "application/json",
                  text: JSON.stringify(status, null, 2),
                },
              ],
            }),
          };
        }
        return { status: 200, body: jsonRpcError(id, -32002, `Resource not found: ${uri}`) };
      }
      default:
        return { status: 200, body: jsonRpcError(id, -32601, `Method not found: ${method}`) };
    }
  } catch (err) {
    const code = typeof err?.code === "number" ? err.code : -32603;
    return {
      status: 200,
      body: jsonRpcError(id, code, err?.message || "Internal MCP error"),
    };
  }
}
