# Emberwatch Cyber Defense

See the [discovery marketplace and data flow](DISCOVERY.md), [failover architecture](HA.md) and [alerting and backup operations](HOST_HEALTH.md). The customer distribution keeps enforcement disabled.

**Install the single-node observation service** with the [deployment guide](DEPLOYMENT.md). The local development workflows below are for isolated testing.

Emberwatch includes a read-only GCP Fleet exposure workflow, a policy-controlled defence sandbox, and the legacy local host and synthetic mission workflows. See the [approved strategy](AUTONOMOUS_DEFENCE_STRATEGY.md) for pilot scope and release criteria.

The home route shows the scoped **Defence command**, with observation freshness, risk, activity, system health and an interactive environment twin. Use **Mission lab** to run the legacy synthetic scenarios, or **Diagnostics** for the earlier dashboard. The [autonomous-first product review](AUTONOMOUS_DEFENCE_REVIEW.md) records the board's decisions and release boundaries.

## Defence workspace

The **Defence** page at `/defence` runs against one explicitly enabled synthetic resource. A requester proposes a correction, an approver authorizes the exact target revision, and an operator can stop or resume execution. The worker records durable operation states and verifies public access and private health through fresh readback from the sandbox provider. A failed correction holds the scope for operator review. A failed recovery can restore the previous private-route setting while keeping public access closed.

Set `DEFENCE_SANDBOX=1` before starting the backend, and configure separate randomly generated bearer tokens via `DEFENCE_REQUESTER_TOKEN`, `DEFENCE_APPROVER_TOKEN`, and `DEFENCE_OPERATOR_TOKEN`. An optional `DEFENCE_VIEWER_TOKEN` provides read-only access. Each token must be distinct and at least 32 printable ASCII characters, with no whitespace. In PowerShell, this example sets fresh process-scoped tokens without writing them to the repository.

```powershell
$env:DEFENCE_SANDBOX = '1'
$env:DEFENCE_REQUESTER_TOKEN = python -c 'import secrets; print(secrets.token_urlsafe(32))'
$env:DEFENCE_APPROVER_TOKEN = python -c 'import secrets; print(secrets.token_urlsafe(32))'
$env:DEFENCE_OPERATOR_TOKEN = python -c 'import secrets; print(secrets.token_urlsafe(32))'
```

- The default `DEFENCE_SANDBOX_PROFILE=exposure` starts with an exposed, healthy resource. `DEFENCE_SANDBOX_PROFILE=recovery` starts with a closed public path and an unavailable private route. Profiles seed a fresh `DEFENCE_DIR`; use a new directory to run a different profile.
- `DEFENCE_PREAUTHORIZED_ACTIONS=close_public_access,recover_private_service` explicitly arms the selected sandbox classes. An eligible action then runs and verifies automatically. Without preauthorization, actions require a separate approver. When the new setting is absent, `DEFENCE_AUTO_SANDBOX=1` continues to authorize exposure correction only.
- The authenticated sandbox console and overview report worker health separately from execution state. After connecting to the sandbox console, return to the overview through the navigation to see its policy and latest readback.
- The default ledger uses SQLite. `DEFENCE_LEDGER_DSN` can point at an isolated PostgreSQL database for the same sandbox execution protocol. Keep its ledger and the `DEFENCE_DIR` provider state together. The ledger rejects a different provider identity on startup. The application's browser tokens are sandbox credentials.
- The audit trail is accessible through `GET /api/defence/audit` with a role token. Use the returned `next` value as `before` for the next page.
- Fleet's **Exposure evidence** view works independently with enrolled read-only infrastructure. Its findings report candidate observations, stale data and recurrence. See the [Fleet setup](backend/GCP_FLEET.md) for optional authenticated Cloud Asset Inventory event hints.

## Live host mode (default, `DATA_SOURCE=live`)

Live host mode defaults to observation. The legacy local write demo requires explicit `ENABLE_LEGACY_HOST_WRITES=1` and loopback hosts and browser origins. Live missions can report specialist capability gaps. Promotion of live specialist and tuning changes stays outside the legacy workflow.

| Piece | What is real |
|---|---|
| Telemetry | CPU, memory, network, disk and TCP state sampled every second, streamed over WebSocket into smooth 60 fps charts |
| Discovery | this host, listening services (public vs loopback), remote endpoints, default gateway, ARP neighbours, autoruns, Defender, firewall profiles, installed updates, local accounts |
| Posture | real findings, such as RDP/SMB/WinRM listening on all interfaces, Defender tamper protection off, or update age |
| Protected workload | *Operations Portal*: a real web app process on `127.0.0.1:8088` with a golden, hash-verified baseline |
| Detection | 10 behavioural rules (HD-001..HD-010): user-writable executables with network activity, C2-port listeners, beaconing, Run-key persistence, web-root integrity, web shells, password spraying, compromise via a valid account, outage, learned IOCs |
| Autonomy | the host monitor observes changes continuously and can launch a local demo mission when legacy host writes and automatic response are enabled |
| Response | the opt-in local demo can contain processes and persistence, quarantine files, harden the demo credential, restore the verified baseline and check workload health |
| Safety | policies HP-001..HP-011: never touch OS-critical or platform processes, **process termination needs human approval**, evidence threshold, scoped quarantine, firewall/HKLM actions become recommendations when not elevated |
| Assurance | an independent re-scan (processes, C2 traffic, listeners, persistence, file hashes, HTTP health, credential test, quarantine hashes, policy fingerprint) |
| Evolution | live missions identify capability gaps and record outcomes for review |

### Attack lab (adversary emulation)

*Host Overview → Attack lab → Launch attack emulation* runs a **benign, reversible** attack chain on this
machine as the current user: password spraying against the portal, an "implant" script in `%TEMP%` that listens
on `127.0.0.1:4444` and sends SYNs to `203.0.113.66:8443`, an HKCU Run key, portal defacement plus a web-shell
marker file, then it kills the portal. `203.0.113.66` is in TEST-NET-3, a reserved documentation range that is
never routed. The implant exits by itself after 30 minutes, and **Clean up** removes every artifact.

Measured on this host: time to detect **6.3 s**, time to recover **94 s** (including one human approval), 9/9 assurance checks PASS.

Run `DATA_SOURCE=synthetic` for the original fictional-enterprise demo (used by the pytest scenario suite).

---

## Quick start

```bash
# one-time
scripts/setup.sh            # or: powershell scripts/setup.ps1
# run
scripts/start.sh            # or: powershell scripts/start.ps1
```

| What | URL |
|---|---|
| UI | http://127.0.0.1:5173 |
| API + OpenAPI docs | http://127.0.0.1:8000/docs |
| WebSocket stream | ws://127.0.0.1:8000/ws |
| Sandbox services | http://127.0.0.1:8711-8715 (identity, app, db, portal, standby) |

For legacy synthetic scenarios, start with `DATA_SOURCE=synthetic`. Open **Mission lab**, choose a scenario and click **Start Demo**. The lab contains pause, resume, reset and speed controls.
At 1× a full mission takes about 4 minutes (measured: 247 s with auto-approval); use 4–8× for quick runs.

Reset from the CLI: `scripts/reset-demo.sh` (environment only) or `scripts/reset-demo.sh --full` (also wipes history).

**Requirements:** Python 3.12 (3.13+ is too new for some agent libraries), Node 20+.

---

## Architecture

```
React 19 + Vite + Tailwind 4 + Radix/shadcn-style UI, React Flow (workflow), Cytoscape (graph), Recharts
        │  REST /api/*  +  WebSocket /ws (live stage/tool/evidence/decision events)
FastAPI ── MissionManager ── LangGraph StateGraph (16 nodes, SqliteSaver checkpoints, interrupt() approvals, RetryPolicy)
   │            │
   │            ├─ Specialist agents (backend/app/agents/*): inventory, analysis, containment,
   │            │   patching, recovery, restart, factory; Deep Agents reasoning (advisory only)
   │            ├─ Deterministic policy engine POL-001..011 (fingerprinted; agents cannot modify)
   │            ├─ Independent assurance (re-derives every check from sandbox, files and SQLite)
   │            └─ NetworkX dependency graph, business-impact and recovery ordering
   ├─ SQLAlchemy / SQLite (assets, telemetry, alerts, vulns, patches, backups, missions, evidence, audit, approvals, agent registry)
   ├─ SandboxManager → 5 stdlib microservices (local processes | synthetic in-process | external/compose)
   └─ Connectors: GCP Compute (read-only GET allow-list)
```

### Workflow stages
Orchestrator → Asset Discovery → Threat Detection → Business Dependencies → Policy & Authorization →
Approval Gate → Threat Containment → Vulnerability Patching → Trusted Cyber Recovery → Authorized Restart →
Independent Assurance → Recursive Agent Factory → Activation Approval → Agent Registration →
Continuous Improvement → Mission Report. Blocked stages route straight to assurance/report.

### Scenarios
| Scenario | Expected outcome (verified) |
|---|---|
| `success` | completed; all 7 assurance checks PASS; simulated RTO 15.0 min |
| `critical_approval` | waits for human approval to isolate a critical asset; reject means restart is refused |
| `patch_failure` | patch verification fails → automatic rollback → assurance FAIL → closure blocked |
| `ot_safety` | PLC shutdown **denied** (POL-003); HMI isolation recommend-only (POL-002) |
| `recovery_failure` | identity signing key and every backup fail integrity → recovery blocked at T+5 min, no restart |
| `agent_validation_failure` | generated parser fails sandbox tests → not activated → completed with warnings |

### Synthetic data
30 assets (28 known + 2 discovered at runtime), 44 dependencies, exactly 500 telemetry events (including
36 unparsed proprietary OT frames that trigger the Agent Factory), 25 vulnerabilities, 15 SIEM alerts,
20 patches, 10 backups (one post-compromise/tainted), 5 business services, 11 policies.

---

## Google Cloud discovery (real, read-only)

The Asset Discovery agent can inventory your GCP projects and merge them into the dependency graph.

* **Credentials (auto):** your own `gcloud auth login` session (short-lived token via
  `gcloud auth print-access-token`); otherwise the service-account key in `GOOGLE_APPLICATION_CREDENTIALS`
  (scope `compute.readonly`). Tokens never reach the browser.
* **Read-only by construction:** every request passes through one function that only issues HTTP **GET**
  to `https://compute.googleapis.com/compute/v1/`; anything else raises.
* **Discovered:** VMs, VPC networks, subnets and firewall rules. These become assets in the *Google Cloud* graph zone, with
  edges VM → subnet → VPC, `Internet → VM` for ingress rules open to `0.0.0.0/0`, and
  tag-based east-west `can_reach` edges. Criticality comes from labels (`criticality`, `env`); internet exposure raises it to high.
* **When:** on every mission's discovery stage, plus the **Sync GCP** button on *Asset Inventory*
  (`POST /api/discovery/gcp/sync`). An environment reset removes cloud assets until the next sync.
* **Permissions needed:** `roles/compute.viewer` on each project. Missing permissions are reported per
  resource with the fix; the mission continues with the remaining sources.
* Config: `GCP_DISCOVERY=auto|1|0`, `GCP_AUTH=auto|gcloud|service_account`, `GCP_PROJECT_IDS=a,b`,
  `GCP_MAX_PROJECTS=25`.

Verified on this host: 1 project, **63 VMs, 15 subnets, 2 VPCs, 171 relationships, 1 internet-exposed VM**, synced in 12 s.

---

## Safety model

* The LLM is **advisory only**. The deterministic policy engine decides `allow | require_approval | recommend_only | deny`,
  and its policy set is fingerprinted. Locked policies return **403** on any runtime change.
* No Docker socket, shell or arbitrary command execution is exposed to agents. Sandbox control uses a
  token-protected `/mgmt` API on an allow-list of 5 project-owned services.
* OT: passive/synthetic only. Automated PLC/SIS shutdown is prohibited (POL-003); OT actions are recommend-only.
* Generated agents: AST static validation, which rejects network, filesystem, subprocess and permission escalation. Then 18 tests in an isolated
  harness (`python -I -S`, restricted builtins, PEP 578 audit hook blocking egress/filesystem, timeout,
  memory limit, no secrets in env), then **human activation approval** (POL-010). Generated agents cannot modify policies.
* Synthetic attack indicators only; no malware or exploits are executed.
* Every action is labelled with how it executed: **Sandbox** (real operation on a sandbox service),
  **Simulated**, **Synthetic data**, **LLM**, or **Cloud (read-only)**.

---

## Configuration (`backend/.env`, see `.env.example`)

| Variable | Default | Meaning |
|---|---|---|
| `LLM_MODE` | `auto` | `auto` → Claude if `ANTHROPIC_API_KEY`, else Ollama if reachable, else deterministic offline reasoner |
| `ANTHROPIC_MODEL` | `claude-sonnet-5-5` | Claude model for specialist reasoning |
| `SANDBOX_MODE` | `local` | `local` processes or `synthetic` in-process; `SANDBOX_EXTERNAL=1` for compose |
| `DEMO_PACING` | `5.0` | presentation pacing multiplier (1× ≈ 4 min) |
| `GCP_*` | see above | read-only cloud discovery |

---

## Tests

```bash
cd backend && .venv/Scripts/python -m pytest -q        # (bin/python on Linux/macOS)
cd frontend && npx playwright test                     # real browser against the real stack
backend/.venv/Scripts/python scripts/verify_external_mode.py   # legacy test topology without Docker
node frontend/scripts/inspect.mjs                      # drives a mission and screenshots all screens
```

* **pytest (21):** policy engine, detection, graph, factory harness (escape, memory, unsafe code), sandbox
  isolation, all 6 scenarios end to end, pause/resume/cancel, policy API routing, GCP normalisation and read-only guard.
* **Playwright (7):** all 12 screens load without console errors, the policy simulator, success with an independent PASS,
  critical-approval rejection, patch-failure rollback, recovery failure, pause/resume.

## Docker Compose

The [deployment guide](DEPLOYMENT.md) covers secure bootstrap, named users, deployment, encrypted backups and recovery. The default Compose stack runs an authenticated observation API and nginx.

## Known limitations

* The development host Docker engine was unavailable. Validate the container stack on the destination host before release.
* No Anthropic key or Ollama was available, so missions ran on the deterministic offline reasoner; the Claude/Ollama path is implemented but was not exercised live.
* Sandbox isolation is enforced at the application layer (403 + token checks), not at the kernel/network layer, in local mode.
* On Windows the factory memory limit is enforced by monitoring the process tree, not by kernel rlimits.
* One active mission at a time. Vulnerability scanning uses the synthetic catalogue; Trivy is not integrated.
* GCP discovery covers Compute (VMs, VPCs, subnets, firewalls); GKE, Cloud SQL, load balancers and IAM graphs are not yet mapped.
