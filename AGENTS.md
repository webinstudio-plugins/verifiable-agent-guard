# AGENTS.md — VerifiableAgentGuard Engineering & Agent Reference

This document defines the architecture, cryptographic invariants, MCP interface, and verification workflow for autonomous agents and human contributors working on **VerifiableAgentGuard** (`Webin Studio`, `145-65-00656`).

## Live Deployment & Artifacts

- **Live Web Cockpit:** `https://verifiable-agent-guard.thenthenthen.workers.dev`
- **Live MCP Endpoint (Streamable HTTP JSON-RPC 2.0):** `https://verifiable-agent-guard.thenthenthen.workers.dev/mcp`
- **Public Repository:** `https://github.com/webinstudio-plugins/verifiable-agent-guard`

### Verified Live UI Captures (`1440×900`)
- Hero, Telemetry & Zero-PII Cryptographic Privacy Diff: `docs/screenshots/01-hero-identity-merkle.png`
- 6-Gate Policy Firewall (`DENY` on Outbound PII/Secret Leak) & Verified Ed25519 Receipt: `docs/screenshots/02-firewall-deny-receipt.png`
- Live Streamable HTTP MCP Inspector & Zero-PII Audit Feed: `docs/screenshots/03-mcp-inspector-audit.png`

## Cryptographic & Privacy Invariants (Must Never Break)

1. **Zero Runtime Dependencies / Pure Web Crypto Only:**
   - `src/crypto.js` must rely strictly on standard `crypto.subtle` (`Ed25519`, `SHA-256`, `HKDF`) and `crypto.getRandomValues` so the exact same code runs identically in Cloudflare Workers and Node.js 20+.
2. **Zero Raw PII On-Wire & In Audit Logs:**
   - `issueAgentCredential` (`src/vc.js`) must NEVER include `principal_email`, `principal_tax_id`, `principal_legal_name`, `kyb_registry_ref`, `principal_phone`, or `beneficial_owner_id` in the signed W3C VC envelope — only `claimsMerkleRoot` and key names.
   - `createSelectivePresentation` must block `SENSITIVE_PII_CLAIM_KEYS` unless `allowPiiDisclosure: true` is explicitly forced.
   - `scanOutboundPiiAndSecrets` (`src/firewall.js`) must ONLY emit redacted samples (`123***89`, `sk-***ef`) and must NEVER echo raw detected PII/secrets into the signed Audit Receipt or telemetry feed.
3. **Stateless Self-Certifying Verification:**
   - Every `did:key:z6Mk...` embeds the 32-byte Ed25519 public key (`0xed 0x01` multicodec varint prefix + base58btc).
   - `verifyAgentCredential`, `verifySelectivePresentation`, `verifyAuditReceipt`, and `verifyRevocationProof` must verify cryptographically across stateless edge isolates without requiring any shared database or third-party API key.
4. **Domain-Separated Merkle & Canonical JSON:**
   - All signatures operate on RFC-8785-style recursively sorted `canonicalize(obj)`.
   - Merkle leaves use prefix `t3-vc-leaf:v1|` and internal nodes use `t3-vc-node:v1|` to prevent second-preimage attacks.

## MCP Server Contract (`src/mcp.js`)

Protocol version `2025-03-26`, transport Streamable HTTP (`POST /mcp`, discovery `GET /mcp`).

- **Tools (4):**
  1. `t3_verify_agent_vc`
  2. `t3_verify_selective_presentation`
  3. `t3_check_agent_policy`
  4. `t3_inspect_did_document`
- **Resources (2):**
  1. `t3://guard/policy-schema`
  2. `t3://guard/telemetry`

## Verification Commands

Always run before committing or deploying:

```bash
npm run check
npm test
npx wrangler deploy
```

All **46 tests** in `tests/verifiable-agent-guard.test.js` must pass (`fail 0`) and `src/ui.js`'s embedded `<script>` must parse cleanly with zero console errors.
