# Aegis: Self-Evolving Autonomous Cyber Defense Platform

An agentic cyber defense platform that **defends the machine it runs on**. One LangGraph workflow drives
plan → host discovery → behavioural detection → impact → policy → human approval → containment → hardening →
trusted recovery → authorised restart → independent assurance → learn & evolve. Every number on screen
comes from this machine: psutil, the Windows registry, CIM/PowerShell, the routing/ARP tables and the
protected workload's own logs. Nothing is pre-scripted or synthetic.

## Live host mode (default, `DATA_SOURCE=live`)

| Piece | What is real |
|---|---|
| Telemetry | CPU, memory, network, disk and TCP state sampled every second, streamed over WebSocket into smooth 60 fps charts |
| Discovery | this host, listening services (public vs loopback), remote endpoints, default gateway, ARP neighbours, autoruns, Defender, firewall profiles, installed updates, local accounts |
| Posture | real findings, such as RDP/SMB/WinRM listening on all interfaces, Defender tamper protection off, or update age |
| Protected workload | *Operations Portal*: a real web app process on `127.0.0.1:8088` with a golden, hash-verified baseline |
| Detection | 10 behavioural rules (HD-001..HD-010): user-writable executables with network activity, C2-port listeners, beaconing, Run-key persistence, web-root integrity, web shells, password spraying, compromise via a valid account, outage, learned IOCs |
| Autonomy | a host monitor scans every 3 s, correlates findings over a quiet window and **launches a mission by itself** |
| Response | kill the process tree, remove the HKCU autorun, quarantine files (moved and hashed, never deleted), rotate the credential and enable lockout, restore from the verified baseline, restart and health-check the workload |
| Safety | policies HP-001..HP-011: never touch OS-critical or platform processes, **process termination needs human approval**, evidence threshold, scoped quarantine, firewall/HKLM actions become recommendations when not elevated |
| Assurance | an independent re-scan (processes, C2 traffic, listeners, persistence, file hashes, HTTP health, credential test, quarantine hashes, policy fingerprint) |
| Evolution | confirmed IOCs become a new version of `learned-ioc-detector`; a repeat attack is flagged immediately (HD-010) |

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

Then, in the UI top bar, pick a scenario, then click **Start Demo**. Use **Pause/Resume**, **Reset** and the **speed** selector as needed.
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
backend/.venv/Scripts/python scripts/verify_external_mode.py   # compose topology without Docker
node frontend/scripts/inspect.mjs                      # drives a mission and screenshots all screens
```

* **pytest (21):** policy engine, detection, graph, factory harness (escape, memory, unsafe code), sandbox
  isolation, all 6 scenarios end to end, pause/resume/cancel, policy API routing, GCP normalisation and read-only guard.
* **Playwright (7):** all 12 screens load without console errors, the policy simulator, success with an independent PASS,
  critical-approval rejection, patch-failure rollback, recovery failure, pause/resume.

## Docker Compose (optional, not executed here)

`docker-compose.yml` runs the backend, the UI (nginx) and the 5 sandbox services on an `internal` network
(no egress), as non-root with dropped capabilities and CPU/memory limits, sharing a state volume. The same topology
is verified without Docker by `scripts/verify_external_mode.py`.

## Known limitations

* Docker was not installed on the development host, so compose files are written but not executed (topology verified via external mode).
* No Anthropic key or Ollama was available, so missions ran on the deterministic offline reasoner; the Claude/Ollama path is implemented but was not exercised live.
* Sandbox isolation is enforced at the application layer (403 + token checks), not at the kernel/network layer, in local mode.
* On Windows the factory memory limit is enforced by monitoring the process tree, not by kernel rlimits.
* One active mission at a time. Vulnerability scanning uses the synthetic catalogue; Trivy is not integrated.
* GCP discovery covers Compute (VMs, VPCs, subnets, firewalls); GKE, Cloud SQL, load balancers and IAM graphs are not yet mapped.
