# VerifiableAgentGuard

**Zero-PII W3C DID/VC Selective-Disclosure Identity, 6-Gate Deterministic Policy Firewall, and Live Streamable HTTP MCP Server for Autonomous AI Agents.**

[![Live Demo](https://img.shields.io/badge/Live_Demo-Cloudflare_Workers-10B981?style=flat-square)](https://verifiable-agent-guard.thenthenthen.workers.dev)
[![MCP Server](https://img.shields.io/badge/MCP-Streamable_HTTP_2025--03--26-38BDF8?style=flat-square)](https://verifiable-agent-guard.thenthenthen.workers.dev/mcp)
[![Tests](https://img.shields.io/badge/Tests-46%2F46_Passing-10B981?style=flat-square)](tests/verifiable-agent-guard.test.js)
[![Crypto](https://img.shields.io/badge/Crypto-Pure_WebCrypto_Ed25519_%2B_HKDF-F59E0B?style=flat-square)](src/crypto.js)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate?style=flat-square)](LICENSE)

> Built by **Webin Studio (`145-65-00656`)** for the **Terminal 3 Build+Scale Agent Micro Grant** on DoraHacks.
> **Live Cockpit:** https://verifiable-agent-guard.thenthenthen.workers.dev · **Live MCP Endpoint:** https://verifiable-agent-guard.thenthenthen.workers.dev/mcp

---

## Why VerifiableAgentGuard?

Autonomous AI agents increasingly query financial filings, execute bounded trades, and call external MCP tools on behalf of human or corporate principals — yet today's agent toolchains rely on **static bearer API keys**, leak **raw user PII** into third-party logs, and lack **cryptographic spend-cap or prompt-injection enforcement**.

**VerifiableAgentGuard** solves this with a zero-dependency, `$0/mo` edge-native trust layer aligned with **Terminal 3's decentralized zero-PII agent identity architecture (`did:key` + `did:t3n` interoperability)**:

1. **Zero-PII W3C DID & Verifiable Credentials (`Ed25519` + `HKDF-SHA256` Salted Merkle Commitments)**
   - Mints real self-certifying W3C `did:key:z6Mk...` (multicodec `0xed01`) agent identities paired with deterministic Terminal 3 interop aliases (`did:t3n:agent:<sha256>`).
   - Signs W3C VC v2.0 `AutonomousAgentDelegationCredential` envelopes (`eddsa-jcs-2022`) containing **ZERO raw PII** — only a domain-separated SHA-256 `claimsMerkleRoot` over HKDF-salted private and policy claims.
   - In the browser cockpit, principal PII (`principal_email`, `principal_tax_id`, `principal_legal_name`, `kyb_registry_ref`) is additionally client-side salted and hashed **before leaving the browser**.
2. **Selective Disclosure Verifiable Presentations (`POST /api/vc/present` & `/api/vc/verify-presentation`)**
   - Agents release **only** the minimal policy predicates required by a verifier (`is_kyb_verified=true`, `spend_limit_usd<=25`, `pii_allowed=false`, `allowed_scopes`) alongside per-claim HKDF-salted Merkle inclusion proofs and a challenge-bound Holder Ed25519 signature.
   - Any single-bit forgery (e.g., mutating `spend_limit_usd` from `25` to `25000`) immediately fails both Holder signature verification and Merkle root reconstruction.
3. **6-Gate Deterministic Policy, Spend-Cap, PII-Leak & Prompt-Injection Firewall (`POST /api/guard/authorize`)**
   - Evaluates every outbound agent action deterministically before execution:
     - **Gate 1:** Issuer Ed25519 VC + Holder Ed25519 VP + Salted Merkle inclusion proofs + Revocation check (including portable signed `CredentialRevocationReceipt`s across stateless edge isolates).
     - **Gate 2:** Zero-PII KYB principal verification (`is_kyb_verified === true`).
     - **Gate 3:** Capability scope allowlist match (`read:sec_filings`, `execute:max_usd_25`, `verify:peer_vc`).
     - **Gate 4:** Hard numeric spend-cap enforcement (`estimatedUsd <= spend_limit_usd`).
     - **Gate 5:** Outbound PII & secret exfiltration scanner (Emails, US SSNs, Korean RRNs, Luhn-validated payment cards, Tax IDs, PEM private keys, API keys `sk-`/`ghp_`/`AKIA`, Bearer JWTs) with **redacted-only** evidence logging.
     - **Gate 6:** Prompt-injection & policy-override firewall (instruction override, spend-cap bypass, hidden claim/vault exfiltration, privilege escalation, synthetic `<system>` tags).
   - Emits an atomic, tamper-evident **Ed25519-Signed Cryptographic Audit Receipt** (`t3n-agent-audit-receipt/v1`) verifiable statelessly via `POST /api/receipt/verify`.
4. **Live Streamable HTTP MCP Server (`POST /mcp`, JSON-RPC 2.0)**
   - Exposes **4 real cryptographic verification tools** (`t3_verify_agent_vc`, `t3_verify_selective_presentation`, `t3_check_agent_policy`, `t3_inspect_did_document`) + **2 read-only resources** so Claude Desktop, Cursor, and peer autonomous agents can verify agent trust natively.

---

## Live Production Screenshots (`1440×900` Headless Chromium Capture)

### 1. Zero-PII Agent Trust Cockpit, Live Telemetry & Cryptographic Privacy Diff
![VerifiableAgentGuard Hero, Live Telemetry & Zero-PII Cryptographic Privacy Diff](docs/screenshots/01-hero-identity-merkle.png)

### 2. 6-Gate Deterministic Firewall (`DENY` on Outbound PII/Secret Exfiltration) & Verified Ed25519 Audit Receipt
![VerifiableAgentGuard 6-Gate Firewall DENY & Verified Ed25519 Audit Receipt](docs/screenshots/02-firewall-deny-receipt.png)

### 3. Live Streamable HTTP MCP Inspector (`POST /mcp`), Claude/Cursor Config & Zero-PII Audit Feed
![VerifiableAgentGuard Live Streamable HTTP MCP Inspector & Audit Feed](docs/screenshots/03-mcp-inspector-audit.png)

---

## 30-Second Judge Verification Guide

### Option A — Interactive Browser Walkthrough (Zero Setup)
1. Open **https://verifiable-agent-guard.thenthenthen.workers.dev**.
2. Within 1 second, the cockpit automatically issues a live Ed25519 `did:key:z6Mk...` agent credential, generates a Zero-PII Selective Disclosure VP (4/4 verified Merkle inclusion proofs, **0 raw PII bytes on-wire**), runs an authorized action (`ALLOW`), and syncs live telemetry.
3. Click any of the 5 Firewall Attack Scenarios (**Over Spend-Cap `$420 > $25`**, **Outbound PII & Secret Exfiltration**, **Prompt Injection Policy Override**, **Revoked Agent Credential Attack**) and click **Verify Receipt Ed25519 Signature** to cryptographically validate the signed audit receipt.
4. Scroll to **04 MCP Inspector** and run live JSON-RPC 2.0 `POST /mcp` calls (`tools/list`, `t3_inspect_did_document`, `t3_verify_agent_vc`, `t3_verify_selective_presentation`, `t3_check_agent_policy`).

### Option B — Reproducible CLI Cryptographic Verification (`curl` / `node`)
```bash
# 1. Inspect live authority DID and cryptographic capabilities
curl -s https://verifiable-agent-guard.thenthenthen.workers.dev/api/health

# 2. Discover all 4 MCP tools over live Streamable HTTP JSON-RPC 2.0
curl -s -X POST https://verifiable-agent-guard.thenthenthen.workers.dev/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

# 3. Issue a real Ed25519 Zero-PII Agent VC
curl -s -X POST https://verifiable-agent-guard.thenthenthen.workers.dev/api/vc/issue \
  -H "Content-Type: application/json" \
  -d '{"agentName":"Judge-Verify-Agent","spendLimitUsd":25,"allowedScopes":["read:sec_filings","execute:max_usd_25"]}'
```

---

## Architecture Overview

```mermaid
flowchart LR
    U["Human Principal / Browser Vault"] -->|"Client-side salted SHA-256 PII commitments (0 raw PII sent)"| I["POST /api/vc/issue\nEd25519 Authority + HKDF-SHA256 Merkle Tree"]
    I -->|"Zero-PII W3C VC v2.0\n(claimsMerkleRoot + eddsa-jcs-2022)"| H["Autonomous Agent Wallet\ndid:key:z6Mk... / did:t3n:agent:..."]
    H -->|"POST /api/vc/present\nSelective Disclosure VP + Merkle Proofs"| G["POST /api/guard/authorize\n6-Gate Deterministic Firewall"]
    G -->|"Gate 1-2: Ed25519 VC/VP + Merkle + Revocation + KYB\nGate 3-4: Scope Allowlist + Spend Cap\nGate 5-6: PII/Secret + Prompt-Injection Scan"| R["Signed Ed25519 Audit Receipt\nALLOW / DENY (0 PII Logged)"]
    M["Claude / Cursor / Peer Agents"] -->|"POST /mcp (JSON-RPC 2.0)"| S["Streamable HTTP MCP Server\n4 Read/Verify Tools + 2 Resources"]
    S --> G
```

---

## Connect to Claude Desktop or Cursor via MCP

Add the live zero-auth Streamable HTTP MCP server directly to your client configuration:

```json
{
  "mcpServers": {
    "VerifiableAgentGuard": {
      "url": "https://verifiable-agent-guard.thenthenthen.workers.dev/mcp"
    }
  }
}
```

### Exposed MCP Tools (`POST /mcp`)
| Tool Name | Purpose |
| :--- | :--- |
| `t3_verify_agent_vc` | Statelessly verifies W3C Ed25519 VC signature, validity window, revocation status, and zero-PII envelope structure. |
| `t3_verify_selective_presentation` | Verifies Issuer VC + Holder Ed25519 VP signature + replay challenge nonce + all HKDF-salted Merkle inclusion proofs + zero raw PII disclosure. |
| `t3_check_agent_policy` | Executes the full 6-gate deterministic policy, spend-cap, PII/secret leak, and prompt-injection firewall and returns a signed Ed25519 Audit Receipt. |
| `t3_inspect_did_document` | Resolves any `did:key:z6Mk...` Ed25519 DID into a W3C DID Core 1.0 Document with Multikey, `publicKeyJwk`, and deterministic `did:t3n:agent:...` interop alias. |

### REST API Reference
| Method & Endpoint | Description |
| :--- | :--- |
| `GET /` | Live dark institutional Zero-PII Agent Trust Cockpit UI |
| `GET /api/health` | Authority `did:key`, `did:t3n` alias, crypto primitives, and endpoint discovery |
| `GET /api/telemetry` | Live adoption & usage metrics (Unique DIDs, VCs/VPs verified, PII fields shielded, Firewall blocks, MCP calls, recent audit feed) |
| `GET /api/did/resolve?did=...` | Stateless W3C DID Core 1.0 Document resolution |
| `POST /api/vc/issue` | Issue Ed25519 W3C VC v2.0 + HKDF-salted Merkle commitment tree (zero raw PII on-wire) |
| `POST /api/vc/verify` | Stateless Ed25519 VC verification |
| `POST /api/vc/present` | Generate Holder-signed Zero-PII Selective Disclosure Verifiable Presentation |
| `POST /api/vc/verify-presentation` | Verify Selective Disclosure VP + Merkle inclusion proofs + zero-PII audit |
| `POST /api/vc/revoke` | Revoke credential + emit portable Ed25519-signed `CredentialRevocationReceipt` |
| `POST /api/guard/authorize` | Run 6-gate deterministic firewall + emit Ed25519-signed Audit Receipt |
| `POST /api/receipt/verify` | Stateless Ed25519 signature verification of any Audit Receipt |
| `GET /mcp` & `POST /mcp` | MCP discovery metadata & Streamable HTTP JSON-RPC 2.0 endpoint |

---

## Local Development & Testing

Zero runtime npm dependencies — runs natively on **Node.js 20+** and **Cloudflare Workers**.

```bash
# Syntax check all ES modules
npm run check

# Run all 46 cryptographic, VC, firewall, MCP, and HTTP contract tests
npm test

# Run locally on Cloudflare Workers runtime
npx wrangler dev

# Deploy to Cloudflare Workers ($0/mo Free Tier)
npx wrangler deploy
```

---

## Repository Structure

```text
├── src/
│   ├── crypto.js      # Web Crypto Ed25519, W3C did:key (0xed01), RFC-8785 canonical JSON, HKDF-SHA256, Merkle proofs
│   ├── vc.js          # W3C VC v2.0 issuance, selective disclosure VPs, portable signed revocation receipts
│   ├── firewall.js    # 6-gate deterministic policy, spend-cap, PII/secret (Luhn/SSN/RRN/keys), prompt-injection firewall
│   ├── mcp.js         # Streamable HTTP MCP JSON-RPC 2.0 server (4 tools + 2 resources)
│   ├── telemetry.js   # Zero-PII adoption & audit receipt telemetry registry
│   ├── ui.js          # Dark institutional zero-knowledge trust cockpit (single-file HTML/CSS/SVG/JS)
│   └── worker.js      # Cloudflare Worker HTTP router, CORS & security headers
├── tests/
│   └── verifiable-agent-guard.test.js   # 46 unit, crypto, firewall, MCP & HTTP contract tests
├── docs/screenshots/                    # 3 live 1440×900 Playwright verification captures
├── .github/workflows/ci.yml             # GitHub Actions CI across Node 20 & 22
├── AGENTS.md                            # AI-agent & contributor architecture reference
├── DORAHACKS_SUBMISSION.md              # Terminal 3 Build+Scale Agent Micro Grant submission dossier
└── wrangler.toml                        # Cloudflare Workers deployment manifest
```

---

## Attribution & License

Built and maintained by **Webin Studio (`145-65-00656`)**. Released under the [MIT License](LICENSE).
