# AGENTS.md — VerifiableAgentGuard (`v1.1.0`) Engineering & Agent Reference

Architecture, cryptographic invariants, Terminal 3 (`T3N`) interop adapter, Cloudflare KV persistence, MCP Registry contract, and verification workflow for **VerifiableAgentGuard** (`Webin Studio`, `145-65-00656`).

## Live Deployment & Artifacts

- **Live Web Cockpit:** `https://verifiable-agent-guard.thenthenthen.workers.dev`
- **Live MCP Endpoint (Streamable HTTP JSON-RPC 2.0):** `https://verifiable-agent-guard.thenthenthen.workers.dev/mcp`
- **Official MCP Registry ID:** `io.github.webinstudio-plugins/verifiable-agent-guard` (`server.json`)
- **Public Repository:** `https://github.com/webinstudio-plugins/verifiable-agent-guard`
- **1080p Demo Video (H.264 MP4, 66s):** `https://github.com/webinstudio-plugins/verifiable-agent-guard/releases/download/v1.1.0/verifiable-agent-guard-v1.1.0-demo.mp4`

### Verified Live UI Captures (`1440×900`)
- Hero, Telemetry & Zero-PII Cryptographic Privacy Diff: `docs/screenshots/01-hero-identity-merkle.png`
- 6-Gate Policy Firewall (`DENY` on Outbound PII/Secret Leak) & Verified Ed25519 Receipt: `docs/screenshots/02-firewall-deny-receipt.png`
- Live Streamable HTTP MCP Inspector & Zero-PII Audit Feed: `docs/screenshots/03-mcp-inspector-audit.png`

## Cryptographic, Persistence & Privacy Invariants

1. **Zero Runtime Dependencies / Pure Web Crypto Only:**
   - `src/crypto.js` relies strictly on standard `crypto.subtle` (`Ed25519`, `SHA-256`, `HKDF`) and `crypto.getRandomValues` so identical code runs on Cloudflare Workers and Node.js 20+.
2. **Zero Raw PII On-Wire & In Audit Logs:**
   - `issueAgentCredential` (`src/vc.js`) must NEVER include `principal_email`, `principal_tax_id`, `principal_legal_name`, `kyb_registry_ref`, `principal_phone`, or `beneficial_owner_id` in the signed W3C VC envelope.
   - `scanOutboundPiiAndSecrets` (`src/firewall.js`) emits ONLY redacted samples (`123***89`, `sk-***ef`) and never echoes raw PII/secrets into Audit Receipts or KV telemetry.
3. **Honest Terminal 3 (`T3N`) Enclave Adapter (`src/t3n-adapter.js`):**
   - Never fabricate TEE quotes or enclave attestations.
   - When `T3N_NODE_URL` + (`T3N_API_KEY` or `T3N_TENANT_DID`) are configured, run in `t3n-enclave-bridge` mode (`enclaveBacked: true`). Otherwise explicitly report `mode: "portable-edge-ed25519-t3n-interop"` (`enclaveBacked: false`) while projecting accurate `z:<tid>:policy`, `z:<tid>:ledger` (`entry:000000000N`), and `z:<tid>:revocations` structures matching `@terminal3/t3n-sdk@^5.47.1`.
4. **Cloudflare KV Persistence (`TELEMETRY_KV`):**
   - Persists canonical Authority Ed25519 identity (`vag:authority:demo:v1`), telemetry + DID directory (`vag:telemetry:v1`), and revocations (`vag:revoked:<credentialId>`) with graceful in-memory fallback when `env.TELEMETRY_KV` is absent in unit tests.

## MCP Server Contract (`src/mcp.js`)

Protocol version `2025-03-26`, transport Streamable HTTP (`POST /mcp`, discovery `GET /mcp`).
- **Tools (4):** `t3_verify_agent_vc`, `t3_verify_selective_presentation`, `t3_check_agent_policy`, `t3_inspect_did_document`
- **Resources (3):** `t3://guard/policy-schema`, `t3://guard/telemetry`, `t3://guard/t3n-interop`

## Verification Commands

```bash
npm run check
npm test
npx wrangler deploy
```

All **56 tests** in `tests/verifiable-agent-guard.test.js` must pass (`fail 0`).
