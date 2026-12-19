# DoraHacks Submission Dossier: Terminal 3 Build+Scale Agent Micro Grant (`v1.1.0`)

- Hackathon / Grant: [Terminal 3 Build+Scale Agent Micro Grant](https://dorahacks.io/hackathon/t3-build-scale-grant) (Hackathon ID `2459`, $1,800 USD Cash Pool + T3 Scaling Credits + GCP Startup Referral + Curated Agent Directory)
- Submission Deadline: `2026-12-24 15:59 UTC` (`2026-12-25 00:59 KST`)
- Builder Entity: Webin Studio (`145-65-00656`)
- Live Interactive Web Workbench (Cloudflare Workers + Persistent KV): https://verifiable-agent-guard.thenthenthen.workers.dev
- Live Streamable HTTP MCP Endpoint: https://verifiable-agent-guard.thenthenthen.workers.dev/mcp
- Official MCP Registry ID: `io.github.webinstudio-plugins/verifiable-agent-guard`
- Public GitHub Repository: https://github.com/webinstudio-plugins/verifiable-agent-guard
- Mandatory Demo Video URL (1080p H.264 MP4, 66.5s, Verified `HTTP 200`): https://github.com/webinstudio-plugins/verifiable-agent-guard/releases/download/v1.1.0/verifiable-agent-guard-v1.1.0-demo.mp4
- Local Archival Copy of Demo Video: `docs/demo/verifiable-agent-guard-v1.1.0-demo.mp4`

## 1. Copy-paste DoraHacks basic form fields

- Project Name: `VerifiableAgentGuard`
- Short Tagline (<= 120 chars): `Zero-PII W3C DID/VC selective-disclosure identity, 6-gate policy firewall, T3N interop adapter & live MCP server.`
- Demo Video Link (`mandatory_video_link: true`): `https://github.com/webinstudio-plugins/verifiable-agent-guard/releases/download/v1.1.0/verifiable-agent-guard-v1.1.0-demo.mp4`
- GitHub Repo Link (`mandatory_git_repo_link: true`): `https://github.com/webinstudio-plugins/verifiable-agent-guard`
- Live Website / Demo Link: `https://verifiable-agent-guard.thenthenthen.workers.dev`
- Tags: `AI Agents`, `Privacy`, `DID`, `Verifiable Credentials`, `Zero-PII`, `MCP`, `Agent Security`, `Terminal 3`

## 2. Exact copy-paste answers to DoraHacks `submission_form` questions (`Q1-Q4`)

### Q1. "List all the DIDs involved in your build so we can accurately collate the credits and action logs for the Traction milestone."

> Canonical Credential Issuer and Policy Authority DID (persisted in Cloudflare KV `TELEMETRY_KV` across global edge isolates):
> - W3C `did:key` (Ed25519 Multicodec `0xed01`): `did:key:z6MkwLDGgMfBY7kLvUVgpt3U8VBrFLYcxJGZQXeLAEAyMD7k`
> - Terminal 3 `did:t3n` Interop Alias: `did:t3n:agent:0736f1509615261303d8abf86caa08b2`
> - Projected T3N Tenant KV Maps: `z:0736f15096152613:policy`, `z:0736f15096152613:ledger`, `z:0736f15096152613:revocations`
>
> Live Production Autonomous Agent DIDs (12 unique agent DIDs, 13 total including Authority, audited live on `v1.1.0` as of `2026-12-18`):
> 1. `FinOps-SecFilings-Agent-01` (Demo Walkthrough & Revocation Verification, Revoked):
>    - `did:key:z6MktMmgnGAnDfgMzZNRhY6Y8Pbd3QhxCAgrdcXhyuxDEaWj`
>    - `did:t3n:agent:8984f1a715d17599c06afa4f9295a6f4`
> 2. `T3N-Production-Verify-Agent` (Active Production Verification):
>    - `did:key:z6MkjLeAs2AhjUXbCa4UoYWBV6Wfk3JHMWNCUHhguLpN8gJX`
>    - `did:t3n:agent:bf3a8b8438442347a7b10abd465183e0`
> 3. Plus 10 additional minted autonomous agent DIDs (`did:key:z6MkrZa1...`, `did:key:z6MkphYB...`, `did:key:z6Mkur6n...`, `did:key:z6Mkg5nv...`, `did:key:z6MkhTJA...`, `did:key:z6MkukB7...`, `did:key:z6MkjjuJ...`, `did:key:z6MkpxUo...`, `did:key:z6Mkura8...`, `did:key:z6MkvEYq...`), all exported live in full via `/api/dids`.
>
> Real-time self-updating DID collation endpoints (Cloudflare KV-backed):
> Every new user or autonomous agent that mints a credential through the live cockpit or API is appended automatically to our public DID directory so Terminal 3 judges can collate all unique DIDs and action counts live throughout the grant window:
> - Live DID Directory: https://verifiable-agent-guard.thenthenthen.workers.dev/api/dids
> - Live Persistent Telemetry & Audit Feed: https://verifiable-agent-guard.thenthenthen.workers.dev/api/telemetry
> - Live T3N Interop Status & Tenant Map Projections: https://verifiable-agent-guard.thenthenthen.workers.dev/api/t3n/status
> - Live W3C Revocation Status List: https://verifiable-agent-guard.thenthenthen.workers.dev/api/vc/status

### Q2. "Describe your project, who uses it, and how you measure real user adoption / traction (80% rubric)."

> VerifiableAgentGuard is an open-source, edge-deployed zero-PII identity, selective-disclosure, and policy firewall for autonomous AI agents calling financial APIs and Model Context Protocol (MCP) tools.
>
> Target users:
> 1. AI agent and MCP developers (Claude Desktop, Cursor, custom tool-use loops): connect https://verifiable-agent-guard.thenthenthen.workers.dev/mcp directly to their MCP client (published on the Official MCP Registry as `io.github.webinstudio-plugins/verifiable-agent-guard`) to verify peer agent credentials, resolve W3C DID Documents (`did:key` + `did:t3n`), and enforce 6-gate spend-cap, PII, and prompt-injection rules with zero signup and $0 cost.
> 2. Enterprise FinOps and compliance teams: delegate bounded autonomy (`read:sec_filings`, `execute:max_usd_25`, `pii_allowed: false`, `is_kyb_verified: true`) to AI agents without handing over static API keys or sending corporate tax IDs, legal entity names, or principal emails into third-party vendor logs.
>
> Measurable traction and persistent analytics:
> - Backed by Cloudflare KV (`TELEMETRY_KV`), so metrics persist across Worker cold starts.
> - The live dashboard at https://verifiable-agent-guard.thenthenthen.workers.dev and JSON endpoints (`/api/telemetry`, `/api/dids`, `/api/vc/status`) report real-time counts of unique Agent DIDs (12 minted, 13 total with Authority as of `2026-12-19`), Ed25519 VCs and selective VPs verified (17), PII fields shielded (96 with 0 leaked), firewall decisions (12 evaluations: 4 Allow, 8 Block), and live Streamable HTTP MCP JSON-RPC calls (3,812+).
> - Verified by 68/68 automated tests (`node --test`) with green GitHub Actions CI across Node 20 and 22 and zero external runtime dependencies.

### Q3. "Why does your solution need agentic governance and security? How are you using Terminal 3 (T3) for this?"

> Giving an LLM tool-calling agent a static bearer token or funded wallet creates four concrete failure modes that prompt instructions alone cannot stop:
> 1. Silent PII and secret exfiltration: a compromised or hallucinating agent can pass principal emails, US SSNs, Korean RRNs, payment card PANs, or `sk-` / PEM keys directly into outbound tool arguments or rationales.
> 2. Unbounded financial spend: without deterministic numeric spend-cap checks (`estimatedUsd <= spend_limit_usd`), a prompt injection or retry loop can drain a corporate budget.
> 3. Over-disclosure of principal identity: standard JWT and OAuth tokens expose corporate and human principal metadata to every downstream API instead of proving minimal eligibility predicates (`is_kyb_verified=true`, `spend_limit_usd<=25`).
> 4. Irrevocable compromised sessions: static keys require manual rotation and service redeploys when an agent session goes rogue.
>
> How VerifiableAgentGuard integrates with Terminal 3 (`T3N`):
> The codebase mirrors Terminal 3's ADK (`@terminal3/t3n-sdk@^5.47.1`), `did:t3n`, `TenantClient`, and `Terminal-3/agent-gateway` architecture end to end:
> 1. Zero-PII selective disclosure credentials (`src/crypto.js` and `src/vc.js`): every agent gets a W3C `did:key` Ed25519 identity paired with a deterministic `did:t3n:agent:<sha256>` alias. Sensitive principal fields are client-side salted before leaving the browser and committed into an HKDF-SHA256 salted binary Merkle tree inside the W3C VC v2.0 envelope (0 raw PII bytes on-wire). Agents disclose only policy predicates via holder-signed Merkle inclusion proofs, and revocations are issuer-bound so third parties cannot spoof revocations.
> 2. Policy-authority pattern and `z:<tid>:*` tenant maps (`src/t3n-adapter.js` and `src/firewall.js`): matching Terminal 3's `z:guarded-commerce` policy-authority pattern, every outbound tool call fails closed across 6 deterministic gates (Ed25519 VC/VP + Merkle proofs + KV/issuer-bound revocation, KYB proof, capability scope match, strict numeric spend cap, outbound PII/secret scanner across tool arguments and rationale, and prompt-injection firewall) before emitting an append-only Ed25519 Audit Receipt indexed under `z:<tid>:ledger` (`entry:0000000001...`).
> 3. Dual-mode enclave bridge (`src/t3n-adapter.js`): when `T3N_NODE_URL` and `T3N_API_KEY` or `T3N_TENANT_DID` Worker secrets are configured, VerifiableAgentGuard activates `t3n-enclave-bridge` mode to dispatch zero-PII signed audit receipts directly to a live Terminal 3 Trinity TEE node. On our public $0/mo Cloudflare Workers deployment without private enclave keys, it reports `mode: "portable-edge-ed25519-t3n-interop"` (`enclaveBacked: false`) with zero fabricated TEE attestations.
> 4. Agent Gateway MCP interoperability (`src/mcp.js`): exposes 4 live Streamable HTTP JSON-RPC 2.0 verification tools (`t3_verify_agent_vc`, `t3_verify_selective_presentation`, `t3_check_agent_policy`, `t3_inspect_did_document`) consumable by `Terminal-3/agent-gateway`, Claude Desktop, and Cursor.

### Q4. "What is your scaling roadmap, visibility plan (20% rubric), and how will you use the grant & T3 credits?"

> Post-grant scaling roadmap:
> 1. Trinity TEE contract deployment (`z:verifiable-agent-guard`): compile the 6-gate policy and spend-cap authority into a Rust-to-WASM tenant contract deployed inside Terminal 3's hardware-attested Trinity TEE (`Intel TDX` / `AMD SEV-SNP`) using `@terminal3/t3n-sdk` `TenantClient.contracts` and sealed `z:<tid>:secrets` maps so downstream API credentials never touch the agent host.
> 2. BBS+ unlinkable predicates and metered x402 settlement: pair Terminal 3's BBS+ zero-knowledge selective disclosure (`Terminal-3/bbs-signatures`) with Circle x402 bounded micro-payments so agents settle per-call USDC expenses strictly inside verified session budgets.
> 3. Distribution and visibility (20% rubric):
>    - Published on the Official MCP Registry (`io.github.webinstudio-plugins/verifiable-agent-guard`) for discovery by Claude Desktop and Cursor builders (3,812+ live MCP calls recorded in KV).
>    - Open-source MIT repository (68/68 automated tests, green CI) with a 66-second 1080p walkthrough video and public launch post tagging `@terminal3io` on X/Twitter and developer communities.
>    - Grant funds and T3 scaling credits will cover public DID/VC verification capacity and developer onboarding templates in Terminal 3's curated Agent Directory.

## 3. Verified live media and screenshot links (all `HTTP 200`)

- 1080p H.264 Demo Video MP4 (66.5s, 4.83 MB):
  https://github.com/webinstudio-plugins/verifiable-agent-guard/releases/download/v1.1.0/verifiable-agent-guard-v1.1.0-demo.mp4
- Screenshot 1 (Zero-PII Cockpit, Live Telemetry & Privacy Diff):
  https://raw.githubusercontent.com/webinstudio-plugins/verifiable-agent-guard/main/docs/screenshots/01-hero-identity-merkle.png
- Screenshot 2 (6-Gate Policy Firewall DENY on Outbound PII/Secret Leak & Verified Ed25519 Receipt):
  https://raw.githubusercontent.com/webinstudio-plugins/verifiable-agent-guard/main/docs/screenshots/02-firewall-deny-receipt.png
- Screenshot 3 (Live Streamable HTTP MCP Inspector & Zero-PII Audit Feed):
  https://raw.githubusercontent.com/webinstudio-plugins/verifiable-agent-guard/main/docs/screenshots/03-mcp-inspector-audit.png

## 4. Ready-to-post X / Twitter launch copy (tag `@terminal3io`)

> Shipped VerifiableAgentGuard v1.1 for the @terminal3io Build+Scale Agent Micro Grant on @DoraHacks.
>
> Autonomous agents should not run on static API keys or leak raw user PII into vendor logs.
>
> Live at $0/mo on Cloudflare Workers + Persistent KV (pure Web Crypto Ed25519, HKDF, and SHA-256 Merkle proofs):
> - Mints zero-PII W3C `did:key` + `did:t3n` agent VCs (client-side blinded, 0 raw PII bytes on-wire)
> - Proves KYB and $25 spend caps via HKDF-salted Merkle selective disclosure
> - Enforces a 6-gate deterministic firewall (spend cap, scope, PII/secret leak, prompt injection, issuer-bound KV revocation) with Ed25519 Audit Receipts
> - Terminal 3 `T3N` Enclave Bridge + `z:<tid>:*` tenant map interop (`/api/t3n/status`, `/api/dids`, `/api/vc/status`)
> - Live Streamable HTTP MCP server (`/mcp`) on the Official MCP Registry (`io.github.webinstudio-plugins/verifiable-agent-guard`)
>
> Live Cockpit (no signup): https://verifiable-agent-guard.thenthenthen.workers.dev
> 1080p Demo Video: https://github.com/webinstudio-plugins/verifiable-agent-guard/releases/download/v1.1.0/verifiable-agent-guard-v1.1.0-demo.mp4
> GitHub (MIT, 68/68 tests): https://github.com/webinstudio-plugins/verifiable-agent-guard
>
> #Terminal3 #AIAgents #ZeroPII #VerifiableCredentials #MCP #DoraHacks
