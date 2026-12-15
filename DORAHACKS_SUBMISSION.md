# DoraHacks Submission Dossier — Terminal 3 Build+Scale Agent Micro Grant (`v1.1.0`)

- **Hackathon / Grant:** [Terminal 3 Build+Scale Agent Micro Grant](https://dorahacks.io/hackathon/t3-build-scale-grant) (Hackathon ID `2459` · `$1,800 USD` Cash Pool + T3 Scaling Credits + GCP Startup Referral + Curated Agent Directory)
- **Submission Deadline:** `2026-12-24 15:59 UTC` (`2026-12-25 00:59 KST`)
- **Builder Entity:** **Webin Studio (`145-65-00656`)**
- **Live Interactive Web Workbench (Cloudflare Workers + Persistent KV):** https://verifiable-agent-guard.thenthenthen.workers.dev
- **Live Streamable HTTP MCP Endpoint:** https://verifiable-agent-guard.thenthenthen.workers.dev/mcp
- **Official MCP Registry ID:** `io.github.webinstudio-plugins/verifiable-agent-guard`
- **Public GitHub Repository:** https://github.com/webinstudio-plugins/verifiable-agent-guard
- **Mandatory Demo Video URL (1080p H.264 MP4, 66.5s, Verified `HTTP 200`):** https://github.com/webinstudio-plugins/verifiable-agent-guard/releases/download/v1.1.0/verifiable-agent-guard-v1.1.0-demo.mp4
- **Local Archival Copy of Demo Video:** `docs/demo/verifiable-agent-guard-v1.1.0-demo.mp4`

---

## 1. Copy-Paste DoraHacks Basic Form Fields

- **Project Name:** `VerifiableAgentGuard`
- **Short Tagline (≤ 120 chars):** `Zero-PII W3C DID/VC selective-disclosure identity, 6-gate policy firewall, T3N interop adapter & live MCP server.`
- **Demo Video Link (`mandatory_video_link: true`):** `https://github.com/webinstudio-plugins/verifiable-agent-guard/releases/download/v1.1.0/verifiable-agent-guard-v1.1.0-demo.mp4`
- **GitHub Repo Link (`mandatory_git_repo_link: true`):** `https://github.com/webinstudio-plugins/verifiable-agent-guard`
- **Live Website / Demo Link:** `https://verifiable-agent-guard.thenthenthen.workers.dev`
- **Tags:** `AI Agents`, `Privacy`, `DID`, `Verifiable Credentials`, `Zero-PII`, `MCP`, `Agent Security`, `Terminal 3`

---

## 2. Exact Copy-Paste Answers to DoraHacks `submission_form` Questions (`Q1–Q4`)

### Q1 — *"List all the DIDs involved in your build so we can accurately collate the credits and action logs for the Traction milestone."*

> **Canonical Credential Issuer & Policy Authority DID (Persisted in Cloudflare KV `TELEMETRY_KV` across global edge isolates):**
> - **W3C `did:key` (Ed25519 Multicodec `0xed01`):** `did:key:z6MkwLDGgMfBY7kLvUVgpt3U8VBrFLYcxJGZQXeLAEAyMD7k`
> - **Terminal 3 `did:t3n` Interop Alias:** `did:t3n:agent:0736f1509615261303d8abf86caa08b2`
> - **Projected T3N Tenant KV Maps:** `z:0736f15096152613:policy`, `z:0736f15096152613:ledger`, `z:0736f15096152613:revocations`
>
> **Verified Production Autonomous Agent DIDs (Issued & Audited Live on `v1.1.0`):**
> 1. `FinOps-SecFilings-Agent-01` (Demo Walkthrough & Revocation Verification):
>    - `did:key:z6MktMmgnGAnDfgMzZNRhY6Y8Pbd3QhxCAgrdcXhyuxDEaWj`
>    - `did:t3n:agent:8984f1a715d17599c06afa4f9295a6f4`
> 2. `T3N-Production-Verify-Agent` (Active Production Verification):
>    - `did:key:z6MkjLeAs2AhjUXbCa4UoYWBV6Wfk3JHMWNCUHhguLpN8gJX`
>    - `did:t3n:agent:bf3a8b8438442347a7b10abd465183e0`
>
> **Real-Time Self-Updating DID Collation Endpoint (Cloudflare KV-backed):**
> Every new user or autonomous agent that mints a credential via our live cockpit or API is automatically appended to our persistent public DID directory so Terminal 3 judges can collate all unique DIDs & action counts live throughout the grant window:
> - **Live DID Directory:** `https://verifiable-agent-guard.thenthenthen.workers.dev/api/dids`
> - **Live Persistent Telemetry & Audit Feed:** `https://verifiable-agent-guard.thenthenthen.workers.dev/api/telemetry`
> - **Live T3N Interop Status & Tenant Map Projections:** `https://verifiable-agent-guard.thenthenthen.workers.dev/api/t3n/status`

---

### Q2 — *"Describe your project, who uses it, and how you measure real user adoption / traction (80% rubric)."*

> **VerifiableAgentGuard** is an open-source, edge-deployed **Zero-PII Identity, Selective-Disclosure & Policy Firewall** for autonomous AI agents interacting with sensitive financial APIs and Model Context Protocol (MCP) tools.
>
> **Target Users:**
> 1. **AI Agent & MCP Developers (Claude Desktop, Cursor, custom tool-use loops):** Plug `https://verifiable-agent-guard.thenthenthen.workers.dev/mcp` directly into their MCP client (published on the Official MCP Registry as `io.github.webinstudio-plugins/verifiable-agent-guard`) to verify peer agent credentials, inspect W3C DID Documents (`did:key` + `did:t3n`), and enforce 6-gate spend-cap / PII / prompt-injection rules with zero signup and `$0` cost.
> 2. **Enterprise FinOps & Compliance Teams:** Delegate bounded autonomy (e.g., `read:sec_filings`, `execute:max_usd_25`, `pii_allowed: false`, `is_kyb_verified: true`) to AI agents without handing over static API keys or leaking corporate Tax IDs, legal entity names, or principal emails into external vendor logs.
>
> **Measurable Traction & Persistent Analytics:**
> - Backed by persistent **Cloudflare KV (`TELEMETRY_KV`)** so metrics never reset on Worker cold starts.
> - Live dashboard (`https://verifiable-agent-guard.thenthenthen.workers.dev`) and JSON endpoints (`/api/telemetry`, `/api/dids`) expose real-time counts of **Unique Agent DIDs**, **Ed25519 VCs & Selective VPs Verified**, **PII Fields Shielded (`0 Leaked`)**, **Firewall Decisions (`Allow` vs categorized `Block` counts)**, and **Live Streamable HTTP MCP JSON-RPC Calls**.
> - Verified via **56/56 automated tests** (`node --test`) with green GitHub Actions CI across Node 20 & 22 and zero external runtime dependencies.

---

### Q3 — *"Why does your solution need agentic governance and security? How are you using Terminal 3 (T3) for this?"*

> **Why Agentic Governance & Security Is Mandatory:**
> Giving an LLM tool-calling agent a static bearer token or funded wallet creates four catastrophic failure modes that prompt instructions alone cannot prevent:
> 1. **Silent PII & Secret Exfiltration:** A compromised or hallucinating agent can pass principal emails, SSNs, Korean RRNs, payment card PANs, or `sk-` / PEM keys directly into outbound tool arguments.
> 2. **Unbounded Financial Spend:** Without deterministic cryptographic spend caps (`estimatedUsd <= spend_limit_usd`), a single prompt injection or loop bug can drain an entire corporate budget.
> 3. **Over-Disclosure of Principal Identity:** Standard JWT/OAuth tokens expose corporate and human principal metadata to every downstream API rather than proving only minimal eligibility predicates (`is_kyb_verified=true`, `spend_limit_usd<=25`).
> 4. **Irrevocable Compromised Sessions:** Static keys require manual rotation and service redeploys when an agent session goes rogue.
>
> **How We Integrate & Align with Terminal 3 (`T3N`):**
> VerifiableAgentGuard mirrors Terminal 3's **ADK (`@terminal3/t3n-sdk@^5.47.1`), `did:t3n`, `TenantClient`, and `Terminal-3/agent-gateway`** architecture end-to-end:
> 1. **Zero-PII Selective Disclosure Credentials (`src/crypto.js` & `src/vc.js`):** Every agent receives a W3C `did:key` Ed25519 identity paired with a deterministic `did:t3n:agent:<sha256>` alias. Sensitive principal fields are client-side salted before leaving the browser and committed into an HKDF-SHA256 salted binary Merkle tree inside the W3C VC v2.0 envelope (**0 raw PII bytes on-wire**). Agents disclose only minimal policy predicates via holder-signed Merkle inclusion proofs.
> 2. **Policy-Authority Pattern & `z:<tid>:*` Tenant Maps (`src/t3n-adapter.js` & `src/firewall.js`):** Matching Terminal 3's `z:guarded-commerce` policy-authority architecture, every outbound tool call fails closed across 6 deterministic gates (Ed25519 VC/VP + Merkle proofs + KV/portable revocation, KYB proof, capability scope match, numeric spend cap, outbound PII/secret scanner, prompt-injection firewall) before emitting an append-only tamper-evident **Ed25519 Audit Receipt** indexed under `z:<tid>:ledger` (`entry:0000000001...`).
> 3. **Honest Dual-Mode Enclave Bridge (`src/t3n-adapter.js`):** When `T3N_NODE_URL` and `T3N_API_KEY` / `T3N_TENANT_DID` Worker secrets are configured, VerifiableAgentGuard automatically activates `t3n-enclave-bridge` mode to dispatch zero-PII signed audit receipts directly to a live Terminal 3 Trinity TEE node. On our public `$0/mo` Cloudflare Workers demo without private enclave keys, it transparently reports `mode: "portable-edge-ed25519-t3n-interop"` (`enclaveBacked: false`) — guaranteeing 100% cryptographic honesty with zero fabricated TEE attestations.
> 4. **Agent Gateway MCP Interoperability (`src/mcp.js`):** Exposes 4 live Streamable HTTP JSON-RPC 2.0 verification tools (`t3_verify_agent_vc`, `t3_verify_selective_presentation`, `t3_check_agent_policy`, `t3_inspect_did_document`) directly consumable by `Terminal-3/agent-gateway`, Claude Desktop, and Cursor.

---

### Q4 — *"What is your scaling roadmap, visibility plan (20% rubric), and how will you use the grant & T3 credits?"*

> **Post-Grant Scaling Roadmap:**
> 1. **Trinity TEE Contract Deployment (`z:verifiable-agent-guard`):** Compile our 6-gate deterministic policy & spend-cap authority into a Rust-to-WASM tenant contract deployed directly inside Terminal 3's hardware-attested Trinity TEE (`Intel TDX` / `AMD SEV-SNP`) using `@terminal3/t3n-sdk` `TenantClient.contracts` and sealed `z:<tid>:secrets` maps so downstream API credentials never touch the agent host.
> 2. **BBS+ Unlinkable Predicates & Metered x402 Settlement:** Pair Terminal 3's BBS+ zero-knowledge selective disclosure (`Terminal-3/bbs-signatures`) with Circle x402 bounded micro-payments so agents settle per-call USDC expenses strictly inside verified session budgets.
> 3. **Organic Distribution & Visibility (20% Rubric):**
>    - Published on the **Official MCP Registry (`io.github.webinstudio-plugins/verifiable-agent-guard`)** for instant discovery by Claude Desktop & Cursor builders.
>    - Open-source MIT repository (`56/56` tests, green CI) with a 66-second 1080p walkthrough video and public launch announcement tagging `@terminal3io` across X/Twitter and developer communities.
>    - Grant funds + T3 scaling credits will sponsor free public DID/VC verification capacity and developer onboarding templates in Terminal 3's curated Agent Directory.

---

## 3. Verified Live Media & Screenshot Links (All `HTTP 200`)

- **1080p H.264 Demo Video MP4 (66.5s, 4.83 MB):**
  `https://github.com/webinstudio-plugins/verifiable-agent-guard/releases/download/v1.1.0/verifiable-agent-guard-v1.1.0-demo.mp4`
- **Screenshot 1 — Zero-PII Cockpit, Live Telemetry & Privacy Diff:**
  `https://raw.githubusercontent.com/webinstudio-plugins/verifiable-agent-guard/main/docs/screenshots/01-hero-identity-merkle.png`
- **Screenshot 2 — 6-Gate Policy Firewall (`DENY` on Outbound PII/Secret Leak) & Verified Ed25519 Receipt:**
  `https://raw.githubusercontent.com/webinstudio-plugins/verifiable-agent-guard/main/docs/screenshots/02-firewall-deny-receipt.png`
- **Screenshot 3 — Live Streamable HTTP MCP Inspector (`POST /mcp`) & Zero-PII Audit Feed:**
  `https://raw.githubusercontent.com/webinstudio-plugins/verifiable-agent-guard/main/docs/screenshots/03-mcp-inspector-audit.png`

---

## 4. Ready-to-Post X / Twitter Launch Copy (Tag `@terminal3io`)

> Just shipped **VerifiableAgentGuard v1.1** for the @terminal3io Build+Scale Agent Micro Grant on @DoraHacks!
>
> Autonomous agents shouldn't run on static API keys or leak raw user PII.
>
> Live at `$0/mo` on Cloudflare Workers + Persistent KV (pure Web Crypto Ed25519 + HKDF + SHA-256 Merkle proofs):
> - Mints Zero-PII W3C `did:key` + `did:t3n` agent VCs (client-side blinded, 0 raw PII bytes on-wire)
> - Proves KYB & `$25` spend caps via HKDF-salted Merkle selective disclosure
> - Enforces a 6-gate deterministic firewall (spend cap, scope, PII/secret leak, prompt injection, KV-persisted revocation) + Ed25519 Audit Receipts
> - Terminal 3 `T3N` Enclave Bridge + `z:<tid>:*` tenant map interop (`/api/t3n/status`, `/api/dids`)
> - Live Streamable HTTP MCP server (`/mcp`) on the Official MCP Registry (`io.github.webinstudio-plugins/verifiable-agent-guard`)
>
> Live Cockpit (zero signup): https://verifiable-agent-guard.thenthenthen.workers.dev
> 1080p Demo Video: https://github.com/webinstudio-plugins/verifiable-agent-guard/releases/download/v1.1.0/verifiable-agent-guard-v1.1.0-demo.mp4
> GitHub (MIT, 56/56 tests): https://github.com/webinstudio-plugins/verifiable-agent-guard
>
> #Terminal3 #AIAgents #ZeroPII #VerifiableCredentials #MCP #DoraHacks
