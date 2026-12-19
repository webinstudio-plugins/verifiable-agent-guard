# VerifiableAgentGuard `v1.1.0`

**Zero-PII W3C DID/VC Selective-Disclosure Identity, 6-Gate Deterministic Policy Firewall, Terminal 3 (`T3N`) Interop Adapter, Persistent Cloudflare KV Telemetry & Live Streamable HTTP MCP Server for Autonomous AI Agents.**

[![Live Demo](https://img.shields.io/badge/Live_Demo-Cloudflare_Workers_%2B_KV-10B981?style=flat-square)](https://verifiable-agent-guard.thenthenthen.workers.dev)
[![Demo Video](https://img.shields.io/badge/Demo_Video-1080p_MP4_(66s)-F59E0B?style=flat-square)](https://github.com/webinstudio-plugins/verifiable-agent-guard/releases/download/v1.1.0/verifiable-agent-guard-v1.1.0-demo.mp4)
[![MCP Server](https://img.shields.io/badge/MCP-Streamable_HTTP_2025--03--26-38BDF8?style=flat-square)](https://verifiable-agent-guard.thenthenthen.workers.dev/mcp)
[![Tests](https://img.shields.io/badge/Tests-68%2F68_Passing-10B981?style=flat-square)](tests/verifiable-agent-guard.test.js)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate?style=flat-square)](LICENSE)

> Built by **Webin Studio (`145-65-00656`)** for the **Terminal 3 Build+Scale Agent Micro Grant** on DoraHacks.
> **Live Cockpit:** https://verifiable-agent-guard.thenthenthen.workers.dev · **Live MCP Endpoint:** https://verifiable-agent-guard.thenthenthen.workers.dev/mcp · **Demo Video (1080p MP4):** [Download / Watch v1.1.0 Walkthrough](https://github.com/webinstudio-plugins/verifiable-agent-guard/releases/download/v1.1.0/verifiable-agent-guard-v1.1.0-demo.mp4)

---

## Why VerifiableAgentGuard?

Autonomous AI agents increasingly query financial filings, execute bounded API transactions, and invoke external MCP tools on behalf of verified human or corporate principals — yet today's agent toolchains rely on **static bearer API keys**, leak **raw user PII** into third-party logs, and lack **cryptographic spend-cap, revocation, or prompt-injection enforcement**.

**VerifiableAgentGuard v1.1.0** solves this with a zero-dependency, `$0/mo` edge-native trust layer aligned directly with **Terminal 3's Agent Developer Kit (`@terminal3/t3n-sdk@^5.47.1`), `did:t3n`, `z:<tid>:*` tenant maps, and Agent Gateway MCP architecture**:

1. **Zero-PII W3C DID & Verifiable Credentials (`Ed25519` + `HKDF-SHA256` Salted Merkle Commitments)**
   - Mints self-certifying W3C `did:key:z6Mk...` (multicodec `0xed01`) agent identities paired with deterministic Terminal 3 interop aliases (`did:t3n:agent:<sha256>`).
   - Signs W3C VC v2.0 `AutonomousAgentDelegationCredential` envelopes (`eddsa-jcs-2022`) containing **ZERO raw PII** — only a domain-separated SHA-256 `claimsMerkleRoot` over HKDF-salted private and policy claims.
   - In the browser cockpit, principal PII (`principal_email`, `principal_tax_id`, `principal_legal_name`, `kyb_registry_ref`) is additionally client-side salted and hashed **before leaving the browser**.
2. **Selective Disclosure Verifiable Presentations (`POST /api/vc/present` & `/api/vc/verify-presentation`)**
   - Agents release **only** minimal policy predicates (`is_kyb_verified=true`, `spend_limit_usd<=25`, `pii_allowed=false`, `allowed_scopes`) alongside per-claim HKDF-salted Merkle inclusion proofs and a challenge-bound Holder Ed25519 signature.
3. **6-Gate Deterministic Policy, Spend-Cap, PII-Leak & Prompt-Injection Firewall (`POST /api/guard/authorize`)**
   - Evaluates every outbound agent tool call fail-closed across 6 deterministic gates:
     - **Gate 1:** Issuer Ed25519 VC + Holder Ed25519 VP + Merkle inclusion proofs + **KV-persisted & portable signed revocation check**.
     - **Gate 2:** Zero-PII KYB principal verification (`is_kyb_verified === true`).
     - **Gate 3:** Capability scope allowlist match (`read:sec_filings`, `execute:max_usd_25`, `verify:peer_vc`).
     - **Gate 4:** Hard numeric spend-cap enforcement (`estimatedUsd <= spend_limit_usd`).
     - **Gate 5:** Outbound PII & secret exfiltration scanner (Emails, US SSNs, Korean RRNs, Luhn-validated payment cards, Tax IDs, PEM private keys, API keys `sk-`/`ghp_`/`AKIA`, Bearer JWTs) with **redacted-only** audit evidence.
     - **Gate 6:** Prompt-injection & policy-override firewall (instruction override, spend-cap bypass, hidden claim exfiltration, privilege escalation, synthetic `<system>` tags).
   - Emits an atomic **Ed25519-Signed Cryptographic Audit Receipt** (`t3n-agent-audit-receipt/v1`) + honest `t3nLedgerSync` metadata (`entry:000000000N`).
4. **Terminal 3 (`T3N`) Enclave Bridge Adapter & Persistent Cloudflare KV Telemetry (`src/t3n-adapter.js`)**
   - Targets `@terminal3/t3n-sdk@^5.47.1` (`T3nClient`, `TenantClient`, `z:<tid>:policy`, `z:<tid>:ledger`, `z:<tid>:revocations` map layouts).
   - Runs in **`t3n-enclave-bridge`** mode when `T3N_NODE_URL` + `T3N_API_KEY` are configured as Worker secrets, and falls back transparently to **`portable-edge-ed25519-t3n-interop`** (`enclaveBacked: false`) on `$0/mo` Cloudflare Workers with **persistent `TELEMETRY_KV`** storage across cold starts (`GET /api/telemetry`, `GET /api/dids`, `GET /api/t3n/status`).
5. **Live Streamable HTTP MCP Server (`POST /mcp`, Official MCP Registry `io.github.webinstudio-plugins/verifiable-agent-guard`)**
   - Exposes **4 real cryptographic read/verify MCP tools** (`t3_verify_agent_vc`, `t3_verify_selective_presentation`, `t3_check_agent_policy`, `t3_inspect_did_document`) + **3 read-only resources** (`t3://guard/policy-schema`, `t3://guard/telemetry`, `t3://guard/t3n-interop`).

---

## Live 1080p Demo Video & Production Screenshots

- **Full 1080p H.264 Walkthrough (66s, MP4):** https://github.com/webinstudio-plugins/verifiable-agent-guard/releases/download/v1.1.0/verifiable-agent-guard-v1.1.0-demo.mp4

### 1. Zero-PII Agent Trust Cockpit, Persistent KV Telemetry & Cryptographic Privacy Diff
![VerifiableAgentGuard Hero, Live Telemetry & Zero-PII Cryptographic Privacy Diff](docs/screenshots/01-hero-identity-merkle.png)

### 2. 6-Gate Deterministic Firewall (`DENY` on Outbound PII/Secret Exfiltration) & Verified Ed25519 Audit Receipt
![VerifiableAgentGuard 6-Gate Firewall DENY & Verified Ed25519 Audit Receipt](docs/screenshots/02-firewall-deny-receipt.png)

### 3. Live Streamable HTTP MCP Inspector (`POST /mcp`), Claude/Cursor Config & Zero-PII Audit Feed
![VerifiableAgentGuard Live Streamable HTTP MCP Inspector & Audit Feed](docs/screenshots/03-mcp-inspector-audit.png)

---

## 30-Second Judge Verification Guide

### Option A — Interactive Browser Walkthrough (Zero Setup)
1. Open the live cockpit at https://verifiable-agent-guard.thenthenthen.workers.dev in any browser.
2. Observe the live persistent KV telemetry, canonical Authority `did:key` & `did:t3n`, Local Vault (`4 Shielded PII Claims · Never Sent`) vs On-Wire W3C VC & VP (`0 Raw PII Bytes`), and `4 / 4 VERIFIED` Merkle inclusion proofs.
3. Click any of the 5 Policy Firewall attack presets (**Authorized SEC Query**, **Over Spend-Cap `$420 > $25`**, **Outbound PII & Secret Exfiltration**, **Prompt Injection Override**, **Revoked Credential Attack**) and verify the Ed25519 Audit Receipt signature.
4. Scroll to **04 MCP Inspector** and run live JSON-RPC 2.0 `POST /mcp` calls.

### Option B — Reproducible CLI Cryptographic & Persistent KV Verification
```bash
# 1. Inspect live v1.1.0 health, KV persistence & stable Authority DID
curl -s https://verifiable-agent-guard.thenthenthen.workers.dev/api/health

# 2. Export persistent DID Directory (Authority + all minted Agent did:key & did:t3n aliases)
curl -s https://verifiable-agent-guard.thenthenthen.workers.dev/api/dids

# 3. Inspect Terminal 3 (T3N) SDK mapping & z:<tid>:policy / z:<tid>:ledger projections
curl -s https://verifiable-agent-guard.thenthenthen.workers.dev/api/t3n/status

# 4. Discover all 4 MCP tools over live Streamable HTTP JSON-RPC 2.0
curl -s -X POST https://verifiable-agent-guard.thenthenthen.workers.dev/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

---

## Connect to Claude Desktop or Cursor via MCP

Official MCP Registry ID: `io.github.webinstudio-plugins/verifiable-agent-guard`

```json
{
  "mcpServers": {
    "VerifiableAgentGuard": {
      "url": "https://verifiable-agent-guard.thenthenthen.workers.dev/mcp"
    }
  }
}
```

### Exposed MCP Tools & Resources (`POST /mcp`)
| Type | Name / URI | Purpose |
| :--- | :--- | :--- |
| Tool | `t3_verify_agent_vc` | Statelessly verifies W3C Ed25519 VC signature, validity window, KV/portable revocation, and zero-PII envelope. |
| Tool | `t3_verify_selective_presentation` | Verifies Issuer VC + Holder Ed25519 VP + challenge nonce + all HKDF-salted Merkle proofs + zero raw PII disclosure. |
| Tool | `t3_check_agent_policy` | Runs the 6-gate deterministic policy, spend-cap, PII/secret leak, and prompt-injection firewall + signed Ed25519 Audit Receipt. |
| Tool | `t3_inspect_did_document` | Resolves any `did:key:z6Mk...` into a W3C DID Core 1.0 Document with Multikey, JWK, and deterministic `did:t3n:agent:...` alias. |
| Resource | `t3://guard/policy-schema` | Disclosable policy keys, shielded PII claim keys, and 6-gate firewall specification. |
| Resource | `t3://guard/telemetry` | Live persistent KV metrics (Unique DIDs, VCs/VPs verified, PII shielded, firewall blocks, MCP calls). |
| Resource | `t3://guard/t3n-interop` | Live Terminal 3 (`T3N`) runtime mode, `@terminal3/t3n-sdk` mapping, and `z:<tid>:*` tenant map projections. |

### REST API Reference
| Method & Endpoint | Description |
| :--- | :--- |
| `GET /` | Live dark institutional Zero-PII Agent Trust Cockpit UI |
| `GET /api/health` | Authority `did:key`, `did:t3n` alias, KV persistence status, T3N mode, crypto primitives |
| `GET /api/telemetry` | Persistent Cloudflare KV metrics + recent redacted cryptographic audit feed |
| `GET /api/dids` | Persistent public directory of Authority + all unique minted Agent `did:key` & `did:t3n` identifiers |
| `GET /api/t3n/status` | Terminal 3 (`T3N`) enclave/portable mode status + `z:<tid>:policy` / `z:<tid>:ledger` map projections |
| `GET /api/did/resolve?did=...` | Stateless W3C DID Core 1.0 Document resolution |
| `GET /api/vc/status` | W3C BitstringStatusList metadata & live KV revocation lookup (`?credentialId=...`) |
| `POST /api/vc/issue` | Issue Ed25519 W3C VC v2.0 + HKDF-salted Merkle commitment tree (zero raw PII on-wire) |
| `POST /api/vc/verify` | Stateless Ed25519 VC verification (with KV + portable revocation check) |
| `POST /api/vc/present` | Generate Holder-signed Zero-PII Selective Disclosure Verifiable Presentation |
| `POST /api/vc/verify-presentation` | Verify Selective Disclosure VP + Merkle inclusion proofs + zero-PII audit |
| `POST /api/vc/revoke` | Revoke credential in Cloudflare KV + emit portable Ed25519-signed `CredentialRevocationReceipt` |
| `POST /api/guard/authorize` | Run 6-gate deterministic firewall + emit Ed25519 Audit Receipt + honest `t3nLedgerSync` |
| `POST /api/receipt/verify` | Stateless Ed25519 signature verification of any Audit Receipt |
| `GET /mcp` & `POST /mcp` | MCP discovery metadata & Streamable HTTP JSON-RPC 2.0 endpoint |

---

## Local Development & Testing

Zero runtime npm dependencies — runs natively on **Node.js 20+** and **Cloudflare Workers**.

```bash
npm run check      # Syntax check all 8 ES modules
npm test           # Run all 68 crypto, VC, firewall, T3N adapter, KV, MCP & HTTP tests
npx wrangler dev   # Run locally on Cloudflare Workers runtime
npx wrangler deploy # Deploy to Cloudflare Workers ($0/mo Free Tier + KV)
```

---

## Attribution & License

Built and maintained by **Webin Studio (`145-65-00656`)**. Released under the [MIT License](LICENSE).
