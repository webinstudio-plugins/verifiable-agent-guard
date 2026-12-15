# DoraHacks Submission Dossier — Terminal 3 Build+Scale Agent Micro Grant

- **Hackathon / Grant:** [Terminal 3 Build+Scale Agent Micro Grant](https://dorahacks.io/hackathon/t3-build-scale-grant) (`$1,800 USD` Cash Pool + T3 Scaling Credits + GCP Startup Referral + Curated Agent Directory)
- **Submission Deadline:** `2026-12-24 15:59 UTC` (`2026-12-25 00:59 KST`)
- **Builder Entity:** **Webin Studio (`145-65-00656`)**
- **Live Interactive Web Workbench:** https://verifiable-agent-guard.thenthenthen.workers.dev
- **Live Streamable HTTP MCP Endpoint:** https://verifiable-agent-guard.thenthenthen.workers.dev/mcp
- **Public GitHub Repository:** https://github.com/webinstudio-plugins/verifiable-agent-guard

---

## 1. Copy-Paste DoraHacks Form Fields

### Project Name
`VerifiableAgentGuard`

### Short Tagline (≤ 120 chars)
`Zero-PII W3C DID/VC selective-disclosure identity, 6-gate policy & spend-cap firewall, and Streamable HTTP MCP server.`

### Track / Category Tags
`AI Agents` · `Privacy` · `Decentralized Identity (DID/VC)` · `Zero-PII` · `MCP` · `Agent Security` · `Enterprise Governance`

### Live Demo URL
`https://verifiable-agent-guard.thenthenthen.workers.dev`

### Source Code URL
`https://github.com/webinstudio-plugins/verifiable-agent-guard`

---

## 2. Full DoraHacks Project Description (Ready to Paste)

### Problem
Enterprise and Web3 AI agents increasingly act on behalf of verified human or corporate principals — querying financial filings, executing bounded API payments, and invoking external MCP tools. Yet today's agent authorization relies on **long-lived static API keys** that:
1. Expose raw principal PII (`email`, `tax ID`, `legal entity records`) across downstream tool providers and logs,
2. Cannot cryptographically prove delegated capabilities or hard spend caps (`spend_limit_usd <= $25`) to peer agents or tool servers, and
3. Offer zero deterministic protection against **prompt injection overrides**, **outbound secret/PII exfiltration**, or **revoked agent sessions**.

### Solution — VerifiableAgentGuard
**VerifiableAgentGuard** is a production-ready, zero-dependency, globally deployed (`$0/mo` Cloudflare Workers) **Zero-PII Agent Trust & Policy Enforcement Layer** built for the Terminal 3 agentic privacy ecosystem (`did:key` Ed25519 + deterministic `did:t3n:agent:...` interoperability):

1. **Zero-PII W3C DID & Verifiable Credential Issuance (`POST /api/vc/issue`):**
   - Mints real self-certifying W3C `did:key:z6Mk...` (multicodec `0xed01`) Ed25519 agent identities and deterministic Terminal 3 T3N interop aliases (`did:t3n:agent:<sha256>`).
   - Commits private principal metadata (`principal_email`, `principal_tax_id`, `principal_legal_name`, `kyb_registry_ref`) and enforceable policy attributes (`is_kyb_verified`, `spend_limit_usd`, `pii_allowed`, `allowed_scopes`) into an **HKDF-SHA256 salted, domain-separated binary Merkle tree**.
   - Signs W3C VC v2.0 `AutonomousAgentDelegationCredential` (`eddsa-jcs-2022`) containing **0 raw PII bytes on-wire** (only `claimsMerkleRoot`), with double client-side blinding in the web cockpit so raw principal PII never even leaves the browser.

2. **Zero-PII Selective Disclosure Presentations (`POST /api/vc/present` & `/api/vc/verify-presentation`):**
   - Agents prove **only** minimal policy predicates (`is_kyb_verified = true`, `spend_limit_usd = $25`, `pii_allowed = false`, `allowed_scopes`) using per-claim HKDF-salted Merkle inclusion proofs + a challenge-bound Holder Ed25519 signature — keeping all 4 principal PII claims cryptographically shielded.

3. **6-Gate Deterministic Policy, Spend-Cap, PII-Leak & Prompt-Injection Firewall (`POST /api/guard/authorize`):**
   - Evaluates every autonomous tool call across 6 hard cryptographic & security gates:
     1. Issuer Ed25519 VC + Holder Ed25519 VP + Merkle inclusion proofs + Instant/Portable Revocation (`POST /api/vc/revoke` emits a signed `CredentialRevocationReceipt` verifiable across stateless edge isolates).
     2. Zero-PII KYB principal trust assertion (`is_kyb_verified === true`).
     3. Capability scope allowlist match (`read:sec_filings`, `execute:max_usd_25`, `verify:peer_vc`).
     4. Hard spend-cap enforcement (`estimatedUsd <= spend_limit_usd`).
     5. Outbound PII & secret leak scanner (Emails, US SSNs, Korean RRNs, Luhn-valid payment cards, Tax IDs, PEM keys, API tokens `sk-`/`ghp_`/`AKIA`, Bearer JWTs) with redacted-only telemetry.
     6. Deterministic prompt-injection & policy-override firewall.
   - Emits an atomic **Ed25519-Signed Cryptographic Audit Receipt** (`t3n-agent-audit-receipt/v1`) verifiable statelessly via `POST /api/receipt/verify`.

4. **Live Streamable HTTP MCP Server (`POST /mcp`, JSON-RPC 2.0):**
   - Plugs directly into **Claude Desktop**, **Cursor**, or any autonomous MCP client with 4 real cryptographic read/verify tools:
     - `t3_verify_agent_vc`
     - `t3_verify_selective_presentation`
     - `t3_check_agent_policy`
     - `t3_inspect_did_document`

---

## 3. Alignment with Terminal 3 Evaluation Criteria

| Criterion | Weight | How VerifiableAgentGuard Delivers |
| :--- | :---: | :--- |
| **Traction & Real User Adoption** | **80%** | **Zero-friction live adoption:** Anyone can mint real `did:key`/`did:t3n` agent VCs, test 5 live attack vectors, or plug `https://verifiable-agent-guard.thenthenthen.workers.dev/mcp` directly into Claude Desktop / Cursor in 10 seconds with **$0 signup & $0 API key**. Live `/api/telemetry` tracks Unique Agent DIDs, VCs/VPs Verified, PII Fields Shielded (0 Leaked), Firewall Blocks, and MCP calls in real time. |
| **Public Visibility & Response** | **20%** | Open-source MIT GitHub repo (`webinstudio-plugins/verifiable-agent-guard`) with green GitHub Actions CI (`46/46` tests), 3 crisp `1440×900` live production screenshots, institutional dark zero-knowledge trust cockpit UI, and ready launch kit tagging `@terminal3io`. |

---

## 4. Verified Live Screenshots (Raw GitHub URLs)

1. **Zero-PII Agent Trust Cockpit, Live Telemetry & Cryptographic Privacy Diff:**
   `https://raw.githubusercontent.com/webinstudio-plugins/verifiable-agent-guard/main/docs/screenshots/01-hero-identity-merkle.png`
2. **6-Gate Policy Firewall (`DENY` on Outbound PII/Secret Leak) & Verified Ed25519 Audit Receipt:**
   `https://raw.githubusercontent.com/webinstudio-plugins/verifiable-agent-guard/main/docs/screenshots/02-firewall-deny-receipt.png`
3. **Live Streamable HTTP MCP Inspector (`POST /mcp`) & Zero-PII Cryptographic Audit Feed:**
   `https://raw.githubusercontent.com/webinstudio-plugins/verifiable-agent-guard/main/docs/screenshots/03-mcp-inspector-audit.png`

---

## 5. 90-Second Demo Video Shot-by-Shot Script (For DoraHacks Upload)

| Time | Screen Action | Voiceover / Caption Script |
| :---: | :--- | :--- |
| `0:00–0:15` | Open `https://verifiable-agent-guard.thenthenthen.workers.dev`. Show Hero, live Telemetry KPI strip, and `did:key:z6Mk...` + `did:t3n:agent:...` auto-bootstrapped. | "Meet VerifiableAgentGuard — a zero-PII identity, selective-disclosure, and policy firewall layer for autonomous AI agents, deployed live on Cloudflare Workers with pure Web Crypto Ed25519, SHA-256, and HKDF." |
| `0:15–0:35` | Highlight **Local Vault (4 Shielded PII Claims — Never Sent)** vs **On-Wire W3C VC & VP (0 Raw PII Bytes)** and the **4/4 Verified Merkle Inclusion Proof Table**. | "Principal email, tax ID, and legal entity stay blinded inside the local vault. The on-wire W3C VC carries only a salted Merkle root — proving KYB verification and a $25 spend cap with zero PII exposure." |
| `0:35–0:60` | Scroll to **03 Policy Firewall**. Click **Authorized SEC Filing Query ($12.50)** (`ALLOW`), then **Over Spend-Cap ($420 > $25)** (`DENY`), **Outbound PII & Secret Exfiltration** (`DENY`), **Prompt Injection Override** (`DENY`), and **Revoked Credential Attack** (`DENY`). Click **Verify Receipt Ed25519 Signature**. | "Before any tool executes, 6 deterministic gates enforce Ed25519 signatures, instant revocation, scopes, spend caps, outbound PII/secret scanning, and prompt-injection defense — emitting a statelessly verifiable Ed25519 Audit Receipt." |
| `0:60–0:85` | Scroll to **04 MCP Inspector**. Click `t3_verify_selective_presentation` and `t3_inspect_did_document` showing live `HTTP 200` JSON-RPC 2.0 responses + copyable Claude Desktop / Cursor MCP config. | "Peer agents, Claude Desktop, and Cursor connect directly via our live Streamable HTTP MCP endpoint at `/mcp` to verify agent credentials and enforce policies natively." |
| `0:85–0:90` | Show GitHub repo (`46/46` tests passing, green CI) & live URL card. | "Zero external dependencies, 46/46 passing cryptographic tests, open-source MIT — built by Webin Studio for the Terminal 3 Build+Scale Agent Micro Grant." |

---

## 6. Visibility & Community Launch Copy (20% Criteria — Tag `@terminal3io`)

### X / Twitter Launch Post
> Just shipped **VerifiableAgentGuard** for the @terminal3io Build+Scale Agent Micro Grant on @DoraHacks!
>
> Autonomous agents shouldn't run on static API keys or leak raw user PII.
>
> What it does live at `$0/mo` on Cloudflare Workers (pure Web Crypto Ed25519 + HKDF + SHA-256 Merkle proofs):
> - Mints Zero-PII W3C `did:key` + `did:t3n` agent delegation VCs (0 raw PII bytes on-wire)
> - Generates HKDF-salted Merkle selective-disclosure presentations (`is_kyb_verified=true`, `spend_limit_usd<=25`)
> - Enforces a 6-gate deterministic firewall (spend cap, scope, PII/secret leak, prompt injection, instant revocation) + signed Ed25519 Audit Receipts
> - Live Streamable HTTP MCP server (`/mcp`) for Claude Desktop & Cursor
>
> Try the live 30-second cryptographic workbench (no signup): https://verifiable-agent-guard.thenthenthen.workers.dev
> Code (MIT, 46/46 tests): https://github.com/webinstudio-plugins/verifiable-agent-guard
>
> #Terminal3 #AIAgents #ZeroPII #VerifiableCredentials #MCP #DoraHacks
