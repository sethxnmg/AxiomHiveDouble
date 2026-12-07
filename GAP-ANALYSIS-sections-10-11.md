# Gap Analysis — Sections 10 & 11 (Production Deployment, Scalability, Resilience)

- Project: `axiom-hive` (Axiom Hive Technology)
- Scope reviewed: `src/` (all modules), `package.json`, `tsconfig.json`, `.eslintrc.json`, `deployment-artifacts/`
- Review type: static code + artifact inspection (no build/execution performed)
- Classification of what exists: **single-node, in-memory/SQLite synthetic MCP tabletop lab** (`src/tabletop/`) plus an **in-memory demo swarm harness** (`src/index.ts`). No production runtime, network deployment, identity provider, or persistence tier is present.
- Overall verdict: **NOT production-ready and NOT authorized.** The codebase is a defensive-concept demonstration. The generated artifacts already state this (`deployment-artifacts/README.md`, `section-10-traceability.md`). This document records *why* per requirement, with code evidence.

> Note on evidence standard (per spec §10 preamble and §11 closing): existence of the generated artifact templates is **not** evidence that controls are effective. Effectiveness is only partially demonstrated by the tabletop injects, and only for the synthetic lab.

---

## 10.1 Architecture and deployment topology — GAP (not implemented)

| Requirement | Status | Evidence |
|---|---|---|
| Deployment zones, trust boundaries, security domains, approved interconnections | GAP | Only a textual diagram in a template (`src/tabletop/artifacts.ts:66-84`). No real zones/networks. Runtime binds no sockets (`src/tabletop/server.ts` is a class, not a listener). |
| Service roles / separation of duties across clients, servers, PEP, identity, data stores, audit, admin | PARTIAL (lab) | Roles exist only as synthetic principals (`config/approved_profile.json:34-50`); PEP is `Policy.authorize` (`src/tabletop/policy.ts:24`). No identity service, no admin interface isolation. |
| Data-flow paths (ingress/egress/cache/replication/backup/deletion) | GAP | In-memory store per inject (`src/tabletop/injects.ts:21` `new Store(":memory:")`). No replication/backup/deletion paths. |
| HA / recovery topology, failure domains | GAP | Single process; `runner.ts` limitations admit "not production-ready" (`src/tabletop/runner.ts:91-95`). |
| Tenant / mission / classification / user separation | GAP | Single synthetic domain only (`artifacts.ts:34`). |
| Approved external services, deps, name resolution, time sources, mgmt channels | GAP | No such inventory; deps are dev-only (`package.json`). |
| Deny-by-default network policy; least-privilege service identity; isolated admin | GAP | No network layer at all. Least privilege is modeled only at tool level (`policy.ts:36-43`). |

## 10.2 Capacity and performance engineering — GAP (lab token only)

| Requirement | Status | Evidence |
|---|---|---|
| Documented workload profiles, capacity assumptions, SLOs approved by owner | GAP | Only a fixed `rateLimit`/`thresholds` blob (`config/approved_profile.json:74-83`); no profiles, no owner approval. |
| Load/stress testing with representative non-operational data measuring throughput/latency/queue/CPU/mem/db/etc. | GAP | Only a bounded synthetic burst (`src/tabletop/injects.ts:262-294`). No load harness, no resource metrics. |
| SLOs, capacity/alert thresholds derived from mission + validated | GAP | Thresholds are static literals, not derived/validated (`artifacts.ts:32`). |
| Reject/defer/shed by priority without bypassing authz/audit | PARTIAL (lab) | Rate limiter returns 429 and logs (`src/tabletop/server.ts:89-114`); no priority model. |

## 10.3 Availability, fault isolation, and recovery — GAP (lab stubs only)

| Requirement | Status | Evidence |
|---|---|---|
| Critical services/dependencies + failure behavior defined | GAP | Not defined; single node. |
| Redundancy across failure domains | GAP | None. |
| Health checks / dependency monitoring | GAP | None (heartbeat exists only for demons, `src/demonManager.ts:78-87`, not services). |
| Bounded retries, circuit breakers, backpressure, idempotency | PARTIAL (lab) | Retries in `MessageBus` (`src/messageBus.ts:44-66`); idempotency via duplicate-request reject (`server.ts:153-168`). No circuit breaker/backpressure. |
| Durable queueing / loss control | GAP | `MessageBus` is in-memory with a dead-letter array (`messageBus.ts:13,47`); not durable. |
| Backup/restore/integrity verification | GAP | None. |
| Recovery objectives defined by authority | GAP | None. |
| Failover/failback with approval gates; no silent route to weaker config | GAP | No failover. Approval gate pattern exists only for the recovery *step* in the lab (`src/tabletop/response.ts:49-60`). |
| Safe partial-completion/duplicate/stale handling | PARTIAL (lab) | Duplicate reject demonstrated (`inject5Replay`, `injects.ts:229-260`). |
| Recovery testing verifies data integrity, recorded/reviewed | GAP | After-action review is a console summary (`runner.ts:31-46`); no integrity verification. |

## 10.4 Multi-tenant and domain separation — GAP

| Requirement | Status | Evidence |
|---|---|---|
| Explicit separation of identities/policy/data/tools/logs/caches/queues/backups/admin | GAP | Single domain; no tenant construct anywhere in `types.ts`. |
| Separation model + assurance basis documented | GAP | Absent. |
| Cross-tenant access denied unless authorized/auditable | N/A (no tenants) | — |
| Negative cross-tenant tests (tool/search/cache/error/timing/logs/backup/failover) | GAP | `artifacts.ts:34,201` explicitly mark tenant separation NOT tested. |
| Tenant context bound to authn identity, validated server-side; client tenant IDs untrusted | GAP | No tenant context. `principalId` is client-supplied in `McpRequest` (`types.ts:141-151`) and trusted by `server.handle` — see also 10.6. |

## 10.5 Data protection and lifecycle — GAP (lab redaction only)

| Requirement | Status | Evidence |
|---|---|---|
| Approved data inventory + handling model per type | GAP | Only synthetic categories listed in a template (`artifacts.ts:130-143`). |
| Encryption in transit/at rest (approved configs) | GAP | None; SQLite `:memory:`. |
| Key/secrets access controls; separation of key vs data admin | GAP | None. |
| Key lifecycle/rotation/revocation/backup/recovery | GAP | None. |
| Data minimization / purpose limitation | GAP | Not enforced. |
| Controlled export / inter-domain transfer | GAP | None. |
| Verified deletion / retention enforcement | GAP | `retentionDays` is a number in config (`approved_profile.json:26`) with no enforcement code. |
| Protection against sensitive exposure via prompts/outputs/telemetry/errors | PARTIAL (lab) | Redaction + marker scan (`src/tabletop/telemetry.ts:29-54`, `detection.ts:86-93`, `inject4`). Error messages currently echo reasons (`server.ts:187`) — no sanitization. |
| Crypto controls approved under authority | GAP | Out of scope by design. |

## 10.6 Identity, policy, and administrative assurance — PARTIAL (lab), critical production GAPs

| Requirement | Status | Evidence |
|---|---|---|
| Approved identity sources, role/attr model, service identities, revocation, privileged access | GAP | Hard-coded synthetic principals (`approved_profile.json:34-50`); no IdP, no revocation. |
| Authenticate users/services with approved mechanisms | GAP | **No authentication.** `principalId`/`clientId` are taken from the request body and trusted (`server.ts:98-116`, `types.ts:141-151`). |
| Enforce authz at PEP for every protected action | PARTIAL (lab) | `Policy.authorize` on tool calls (`server.ts:170`); `resources/read` is **not** authorized (`server.ts:211-228`). |
| Record decision/version/principal/action/resource/context | PARTIAL (lab) | Logged to `authz_decisions` (`policy.ts:58-68`, `db.ts:155-171`). |
| Separation of duties (policy admin / sysadmin / audit / ops) | GAP | Roles are labels only; no enforced SoD. |
| Review/approval for privileged/consequential changes | PARTIAL (lab) | `approvalGranted` flag for `approvalRequired` tools (`policy.ts:44-52`); self-asserted by client, not a real workflow. |
| Timely disablement of compromised identities | GAP | `containSuspendSession` only logs (`response.ts:72-74`); no identity store to disable. |
| Fail closed when authz state cannot be established | PARTIAL | Unknown principal/tool → deny (`policy.ts:26-34`); but unauthenticated requests are never rejected (no authn). |
| Policy changes versioned/reviewed/tested/approved/recoverable; emergency changes attributable+reviewed | PARTIAL (lab) | `policyVersion` + `config_versions` log (`server.ts:49-87`, `db.ts:198-211`); no review/approval workflow. |

## 10.7 Software supply chain and configuration integrity — GAP (lab config log only)

| Requirement | Status | Evidence |
|---|---|---|
| Software/hardware inventory (components, versions, suppliers, owners) | GAP | Only dev deps in `package.json`; no SBOM/owners. |
| Verified source/build provenance | GAP | None. |
| Dependency/vulnerability records | GAP | None; no scanning. |
| Signed artifacts, controlled promotion | GAP | None. |
| Config baselines + drift detection | PARTIAL (lab) | `config_versions` + R1 drift detection (`server.ts:49-87`, `detection.ts:28-55`). In-lab only. |
| Change approvals + rollback records | PARTIAL (lab) | `changed_by`/`reason` logged; rollback = disableTool (`response.ts:67-70`). No approval gate. |
| Security review for new tools/plugins/models/libs | GAP | None. |
| Response for compromised/unsupported deps | GAP | None. |
| Provenance ≠ proof of safety | Acknowledged | `runner.ts:91-95`, artifact headers. |

## 10.8 Security monitoring and operational visibility — PARTIAL (lab)

| Requirement | Status | Evidence |
|---|---|---|
| Monitoring at boundary + deps, no unrelated collection | PARTIAL (lab) | Events table (`db.ts:9-28`); single boundary only. |
| Telemetry protected from alteration; retention/review controls | GAP | SQLite lab store, no tamper protection; retention not enforced. |
| Correlation across identity/client/server/policy/tool/data/net/admin | PARTIAL (lab) | `correlationId` present (`types.ts:14-31`); no network/admin correlation. |
| Detection rules version-controlled, tested, linked to response | PARTIAL (lab) | Rules R1–R6 (`detection.ts`), exercised by injects; not version-controlled artifacts. |
| Operator can identify principal/client/server/tool/policy/resource, decision+version, outcome, config/software version, control health | PARTIAL (lab) | Most fields logged (`db.ts`, `telemetry.ts`); software version/health absent. |
| Monitoring must not expose secrets/payloads; alerting distinguishes observation vs interpretation + uncertainty | PARTIAL (lab) | Redaction (`telemetry.ts`), evidence labels observation/inference/uncertainty (`governance.ts:58-62`). |

## 10.9 Operational acceptance and sustainment — GAP

| Requirement | Status | Evidence |
|---|---|---|
| Authorization process before operational use (ATO) | GAP | Artifacts mark owner/authority "to be designated" (`artifacts.ts:220-234`). |
| Sustainment: access review, vuln mgmt, change control, capacity reassessment, exercises, audit review, retirement | GAP | None. |
| Acceptance conditional on closure/disposition of findings; residual risk owner/date | GAP | Findings left OPEN (`artifacts.ts:202-204`). |

---

## 11. Required deployment artifacts — PARTIAL (templates generated, not authoritative)

`npm run artifacts` (generator: `src/tabletop/artifacts.ts`) emits all 11 required records into `deployment-artifacts/`. Assessment:

| Artifact | Present | Effective? |
|---|---|---|
| 11.1 System boundary & data-flow | Yes (`01-...md`) | Template only; single-node. |
| 11.2 Asset & identity inventory | Yes (`02-...md`) | Synthetic only; owners TBD. |
| 11.3 Authorization package | Yes (`03-...md`) | Partial (lab). |
| 11.4 Threat & risk assessment | Yes (`04-...md`) | Skeleton; likelihood/impact TBD by assessor. |
| 11.5 Data protection package | Yes (`05-...md`) | Template; crypto/key mgmt absent. |
| 11.6 Operations & resilience | Yes (`06-...md`) | Template; no capacity/recovery evidence. |
| 11.7 Monitoring & incident | Yes (`07-...md`) | Partial (lab). |
| 11.8 Config & change records | Yes (`08-...md`) | Partial (lab). |
| 11.9 Verification & assurance evidence | Yes (`09-...md`) | Tabletop results only; tenant/recovery gaps OPEN. |
| 11.10 Supply-chain records | Yes (`10-...md`) | Skeleton; no provenance/SBOM. |
| 11.11 Authorization & accountability | Yes (`11-...md`) | Owner/authority/date TBD. |

All artifacts are correctly marked as non-evidence of effectiveness (`artifacts.ts:19,24,61-62`). They are **not yet version-controlled** in the repo (generated output) and contain unfilled accountable-owner/authority/date fields.

---

## Cross-cutting findings (highest priority)

1. **No authentication of principals or clients.** `principalId`/`clientId` are request-supplied and trusted (`src/tabletop/server.ts:98-116`, `src/tabletop/types.ts:141-151`). This violates 10.6 (authenticate users/services) and 10.4 (bind tenant/identity server-side). Any "authorization" result is only as trustworthy as an unauthenticated self-claim.
2. **`resources/read` bypasses authorization.** `handleResourceRead` (`server.ts:211-228`) performs no `Policy.authorize` call, unlike tool calls. Protected resource access is not access-controlled (10.6).
3. **No persistence/HA/recovery substrate.** In-memory bus + `:memory:` SQLite per inject (`injects.ts:21`, `messageBus.ts`) means no durability, backup, failover, or integrity verification (10.3, 10.5).
4. **No multi-tenant / classification separation** anywhere (10.4).
5. **No capacity/performance engineering or load evidence** (10.2).
6. **No supply-chain or config-integrity production controls** (10.7).
7. **Artifacts are templates with TBD owners/authorities/dates** and are generated, not committed (10.9, 11).
8. **Minor:** `src/tools/runner.ts` shells out to `nmap` via `execFile` with only `;`/`&` filtering (`runner.ts:12-17`) — an operational/supply-chain risk if ever wired to real targets (relevant to 10.7/10.1). Not currently invoked by `index.ts`.

## What the lab DOES demonstrate (partial, synthetic)

- Server-side tool authorization with policy-version logging (10.6 partial).
- Config/tool-inventory drift detection (10.7 partial).
- Duplicate/replay fail-closed idempotency (10.3 partial).
- Rate limiting / graceful 429 (10.2 partial).
- Redaction + credential-marker scanning (10.5 partial).
- Evidence labeling (observation/inference/uncertainty) and after-action scoring (10.8/10.9 partial).
- Generation of all Section 11 artifact templates (11 partial).

## Recommended remediation order (to reach production suitability)

1. Add real authentication (approved IdP) and bind principal/tenant server-side; stop trusting request-supplied identity (10.6/10.4).
2. Authorize **all** protected operations, including `resources/read` (10.6).
3. Introduce durable storage, backup/restore with integrity verification, and documented RTO/RPO (10.3/10.5).
4. Define zones/trust boundaries, deny-by-default network policy, admin isolation (10.1).
5. Build a load/stress harness with representative data; derive and validate SLOs/thresholds (10.2).
6. Implement tenant/classification separation + negative cross-tenant tests (10.4).
7. Add encryption in transit/at rest and key management with SoD (10.5).
8. Establish supply-chain provenance/SBOM/signing and config approval/rollback workflow (10.7).
9. Convert generated artifact templates into committed, owner-assigned, version-controlled records; complete threat/risk and residual-risk acceptance (10.9/11).
10. Undergo formal authorization (ATO) with closure/disposition of the OPEN findings above.

---

*Generated by gap-analysis review. This is an assessment record, not an authorization. Production deployment requires separate engineering, testing, authorization, and risk acceptance per Sections 10 and 11.*