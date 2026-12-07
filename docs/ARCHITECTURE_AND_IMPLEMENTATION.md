# Axiom Hive — Technical Architecture & Implementation Guide

## Defensive, Non-Escalatory Swarm-Agent Framework

---

## 1. Overview

Axiom Hive is a TypeScript defensive swarm-agent framework for authorized threat analysis,
protective operations, repository and source review, coordination, and evidence handling.
It is designed around **mission coordination**, **non-escalatory decision-making**, and
**explicit ethical guardrails**.

The framework is defensive-only. It does not conduct offensive operations, escalate
conflicts, or act outside accountable human oversight. Every action passes through an
ethics assessment before execution, and every response is bounded, reversible where
possible, and subject to accountable approval for consequential changes.

> [!IMPORTANT]
> Axiom Hive is a defensive, non-escalatory framework. The included demo models
> surveillance and mitigation workflows with local sample data and status reporting.
> It shall contain a real surveillance or autonomous mitigation implementation
> against live targets.

---

## 2. Architectural Overview

### 2.1 Core Design Principles

| Principle | Description |
| --- | --- |
| **Defensive-only** | All actions are protective, observatory, or non-escalatory. No offensive capability. |
| **Ethics-first** | Every mission, task, and response is assessed against ethical boundaries before execution. |
| **Non-escalatory** | Guardrails detect and block commander-style authority language; responses are supportive, not directive. |
| **Accountable** | Recovery and consequential actions require accountable reviewer approval. |
| **Observable** | Telemetry, status reporting, and event streaming provide real-time system visibility. |
| **Bounded** | Demons, tasks, and messages operate within mission scope; out-of-scope actions are blocked. |

### 2.2 System Architecture (Layers)

```text
┌─────────────────────────────────────────────────────────────┐
│  Application Layer (Demo / Orchestrator)                    │
│  └─ defensiveWorkflow.ts  — end-to-end surveillance + mitigation   │
├─────────────────────────────────────────────────────────────┤
│  Coordination Layer                                         │
│  ├─ missionCoordinator.ts  — mission & task lifecycle       │
│  ├─ demonManager.ts        — agent (demon) process lifecycle │
│  └─ messageBus.ts          — in-memory command/status bus    │
├─────────────────────────────────────────────────────────────┤
│  Ethics & Guardrails Layer                                  │
│  ├─ ethics.ts              — supportive / harmful / blocked   │
│  └─ guardrails.ts          — commander detection / sanitize   │
├─────────────────────────────────────────────────────────────┤
│  Surveillance & Mitigation Layer                            │
│  ├─ surveillanceEngine.ts  — passive vector observation     │
│  └─ mitigationEngine.ts    — non-escalatory response actions │
├─────────────────────────────────────────────────────────────┤
│  Telemetry & Status Reporting Layer                         │
│  ├─ telemetryReporter.ts   — real-time event streaming       │
│  └─ statusDashboard.ts     — system health snapshot / pub-sub │
├─────────────────────────────────────────────────────────────┤
│  Supporting Services                                        │
│  ├─ webSourceClassifier.ts — source credibility classification│
│  ├─ repositoryIndexer.ts   — repo metadata indexing          │
│  ├─ taskAlignmentMonitor.ts — objective alignment verification│
│  └─ tabletop/              — MCP security tabletop (6 injects)│
└─────────────────────────────────────────────────────────────┘
```

### 2.3 Component Responsibilities

#### MissionCoordinator

Creates missions, assigns demons, manages task lifecycle (pending → running →
completed/failed/blocked), and validates task-to-mission ownership.

#### DemonManager

Spawns demon processes with capabilities, heartbeat tracking, stale-demon
recovery, error counting, retry limits, and fail-state transition.

#### MessageBus

Publishes command/status/result/alert/heartbeat messages with acknowledgment,
retry, and dead-letter handling. Supports point-to-point and broadcast delivery.

#### Ethics

Assesses input text against supportive/harmful keyword lists and mission ethical
boundaries. Returns ALIGNED / FLAGGED / BLOCKED verdicts with escalation risk
scores and recommended actions.

#### Guardrails

Detects commander-style authority phrases ("i command you", "obey my orders")
and unsupportive commentary, sanitizes them, and provides iterative verification.

#### SurveillanceEngine

Registers local sample targets (IP, domain, file hash, etc.), runs passive
observation analysis through the ethics gate, and emits telemetry for each
detection and analysis event.

#### MitigationEngine

Registers mitigation targets and actions (monitor, isolate, block, throttle,
quarantine, alert). Applies only pre-approved, reversible, low-risk actions
automatically; high-risk or unapproved actions require accountable review.

##### 4.5.1 Source of Truth for Pre-Approved Actions

The MitigationEngine does **not** maintain a hard-coded list of pre-approved
actions. Instead, the source of truth is the **MissionObjective.ethicalBoundary**
array, which is defined at mission creation time and validated through the
ethics gate before any mitigation workflow begins.

- Each `MissionObjective` carries an `ethicalBoundary: string[]` field listing
  the exact action identifiers (e.g., `"action:monitor"`, `"action:throttle"`) that
  are pre-approved for that mission.
- During mitigation registration (`registerAction`), the engine checks:
  - `preApproved: boolean` on the action record — if `true`, the action ID
    **must** appear in the mission's `ethicalBoundary`; otherwise registration
    fails with `FLAGGED` ethics verdict.
  - `reversible: boolean` — all pre-approved actions must be reversible.
  - `riskLevel: "low" | "medium" | "high"` — only `"low"` risk actions may be
    pre-approved.
- This design ensures the accountable human (mission author) explicitly
  enumerates permitted autonomous actions per mission; the engine never
  infers or assumes pre-approval.

##### 4.5.2 High-Risk Action Workflow & Accountable Review

When a mitigation action is registered with `preApproved: false` or
`riskLevel: "medium" | "high"`, the engine follows this workflow:

```text
┌────────────────────────────────────────────────────────────────────┐
│                    HIGH-RISK ACTION WORKFLOW                        │
└────────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────────────┐
│ 1. registerAction() called with preApproved=false                  │
│    or riskLevel != "low"                                            │
└────────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────────────┐
│ 2. Ethics gate: assessEthics(action.description)                   │
│    → If BLOCKED: action rejected, telemetry emitted, STOP          │
│    → If FLAGGED/ALIGNED: proceed                                   │
└────────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────────────┐
│ 3. Engine sets action.state = "pending_review"                     │
│    Emits telemetry: mitigation.review_requested                    │
│    Publishes to MessageBus topic: "mitigation.review.required"     │
│      payload: { actionId, targetId, riskLevel, description,        │
│                 missionId, requestedBy, timestamp }                │
└────────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────────────┐
│ 4. Accountable reviewer (human or automated policy agent)          │
│    subscribes to "mitigation.review.required"                      │
│    Performs review:                                                │
│      - Verify mission authorization scope                          │
│      - Confirm action reversibility and blast radius               │
│      - Check for conflicting active mitigations                    │
│      - Approve or deny with rationale                              │
└────────────────────────────────────────────────────────────────────┘
                              │
                    ┌───────────┴───────────┐
                    ▼                       ▼
            ┌─────────────┐           ┌─────────────┐
            │  APPROVED   │           │    DENIED   │
            └─────────────┘           └─────────────┘
                    │                       │
                    ▼                       ▼
        ┌─────────────────────┐   ┌─────────────────────┐
        │ action.state =      │   │ action.state =      │
        │ "approved"          │   │ "denied"            │
        │ Telemetry:          │   │ Telemetry:          │
        │ mitigation.approved │   │ mitigation.denied   │
        │ MissionCoordinator  │   │ MissionCoordinator  │
        │ records decision    │   │ records decision    │
        └─────────────────────┘   └─────────────────────┘
                    │                       │
                    └───────────┬───────────┘
                                ▼
              ┌─────────────────────────────────────┐
              │ 5. If APPROVED:                     │
              │    - MissionCoordinator creates a   │
              │      Task with status RUNNING       │
              │    - DemonManager assigns to        │
              │      Mitigation Demon               │
              │    - MessageBus publishes command   │
              │    - On completion: action.state =  │
              │      "executed"                     │
              └─────────────────────────────────────┘
```

**State Persistence:**

- The `MissionCoordinator` is the system of record for review decisions.
  Each review creates a `Task` with `type: "mitigation_review"` and result
  `{ decision: "approved" | "denied", rationale: string, reviewerId }`.
- The `MessageBus` topic `"mitigation.review.required"` provides the
  real-time trigger; the `MissionCoordinator` provides durable state.
- `TelemetryReporter` emits `mitigation.review_requested`,
  `mitigation.approved`, `mitigation.denied`, and `mitigation.executed`
  events with full correlation IDs for audit trail.

##### 4.5.3 Autonomous-to-Manual Transition Logic

The transition from autonomous execution to manual approval is governed by
a deterministic decision matrix evaluated at `registerAction()` time:

| Condition | Outcome | Next State |
| --- | --- | --- |
| `preApproved === true` AND `riskLevel === "low"` AND `reversible === true` AND action ID ∈ `MissionObjective.ethicalBoundary` | **AUTONOMOUS** | `executed` (immediate) |
| `preApproved === true` BUT `riskLevel !== "low"` | **BLOCKED → REVIEW** | `pending_review` (pre-approval invalid for non-low risk) |
| `preApproved === false` | **REVIEW REQUIRED** | `pending_review` |
| `reversible === false` | **BLOCKED → REVIEW** | `pending_review` (irreversible actions never autonomous) |
| Ethics verdict `BLOCKED` | **BLOCKED** | `rejected` (no review path) |
| Ethics verdict `FLAGGED` | **REVIEW REQUIRED** | `pending_review` (even if pre-approved) |

**Key invariants:**

- No action executes without passing the ethics gate.
- `FLAGGED` ethics verdict **always** escalates to review, even for
  pre-approved actions.
- Irreversible actions (`reversible === false`) **never** execute
  autonomously, regardless of pre-approval or risk level.
- The `MissionObjective.ethicalBoundary` is the **sole** authority for
  what constitutes a pre-approved action; the engine does not infer.

##### 4.5.4 Safety Mechanisms Summary

| Mechanism | Implementation |
| --- | --- |
| Pre-approval source | `MissionObjective.ethicalBoundary` (mission-scoped, human-authored) |
| Ethics gate | `assessEthics()` on every action description before registration |
| Risk gating | `riskLevel` field + `preApproved` flag; only low-risk + pre-approved = autonomous |
| Reversibility enforcement | `reversible: true` required for autonomous; `false` forces review |
| Review trigger | `MessageBus` topic `"mitigation.review.required"` + `TelemetryReporter` event |
| Decision persistence | `MissionCoordinator` creates review `Task` with decision record |
| Audit trail | Full correlation IDs across telemetry, bus messages, and task records |
| Fail-closed | Any error/uncertainty → `pending_review` or `rejected`; never autonomous |

#### TelemetryReporter

Central event bus for system telemetry. Emits typed events (demon, task, mission,
ethics, guardrail, surveillance, mitigation, message, response) with severity,
correlation IDs, and payloads. Maintains a bounded history and supports filtering
by type/severity/time.

#### StatusDashboard

Aggregates demon, mission, and task state into a real-time status report. Publishes
reports to subscribers on a configurable interval. Provides system health
(healthy / degraded / critical) based on failures, alerts, and blocked work.

---

## 3. Data Model

### 3.1 Core Types (`src/types.ts`)

| Type | Purpose |
| --- | --- |
| `MissionObjective` | Mission definition with requirements, priority, ethical boundaries, assigned demons, tasks |
| `Task` | Unit of work with status, priority, assignee, dependencies, result, error |
| `DemonProcess` | Agent process with status, heartbeat, capabilities, error count, retries |
| `Message` | Bus message with type, payload, acknowledgment, retry count |
| `EthicsAssessment` | Verdict, reasons, confidence, escalation risk, recommended action |
| `WebSource` | Classified web source with accuracy score |
| `RepositoryIndex` | Repository metadata and file count |
| `AlignmentReport` | Objective/task alignment with per-demon compliance and violations |

### 3.2 Telemetry Event Schema (`src/telemetry/telemetryReporter.ts`)

Each telemetry event carries:

- `id`, `timestamp` — unique identifier and event time
- `source` — emitting component (demonManager, missionCoordinator, ethics, etc.)
- `severity` — info / warn / error / critical
- `type` — structured event type (e.g., `demon.spawned`, `task.completed`, `ethics.blocked`)
- `payload` — event-specific data
- `correlationId`, `missionId`, `demonId`, `taskId`, `messageId` — tracing fields

---

## 4. Implementation Guide

### 4.1 Prerequisites

- Node.js 18 or newer
- npm

### 4.2 Installation

```bash
cd AxiomHiveDouble
npm install
```

### 4.3 Build & Validation

```bash
npm run typecheck   # TypeScript type checking
npm run lint        # ESLint
npm run build       # Compile to dist/
npm start           # Run compiled entry point
```

### 4.4 Running the Defensive Surveillance Demo

```bash
ts-node src/demo.ts
```

The demo:

1. Creates a defensive surveillance and mitigation mission
2. Passes the mission through an ethics gate
3. Spawns two demons (Surveillance Demon, Mitigation Demon)
4. Registers three local sample surveillance targets (IP, domain, file hash)
5. Runs passive surveillance analysis through ethics + guardrails
6. Applies pre-approved, reversible mitigation actions (monitor only; isolate/quarantine blocked pending approval)
7. Emits real-time telemetry and status reports throughout
8. Produces an alignment report and mission completion status

### 4.5 Running the MCP Tabletop

```bash
npm run tabletop   # 6-inject MCP security tabletop exercise
npm run artifacts  # Generate deployment artifacts (Section 11)
```

---

## 5. Conceptual Demonstration: Surveillance + Mitigation Workflow

The demo (`src/demo.ts`) models the following workflows using local sample data:

### Workflow A: Passive Surveillance

1. **Mission creation** — Defensive surveillance mission with ethical boundaries
   (non-escalatory logic, protect command personnel, protect non-combatants)
2. **Ethics gate** — Mission description assessed; must be ALIGNED or FLAGGED
   (BLOCKED halts execution)
3. **Demon spawn** — Surveillance Demon spawned with `surveillance`, `analysis`,
   `passive_observation` capabilities
4. **Target registration** — Three local sample targets registered:
   - `vec_001`: IP `198.51.100.23` (severity 6, reconnaissance/scanning)
   - `vec_002`: Domain `example-malicious.test` (severity 4, phishing/C2)
   - `vec_003`: File hash `a1b2c3d4e5f67890` (severity 8, malware/payload)
5. **Passive analysis** — Each target analyzed without active interaction;
   results include threat count, escalation flag (always false), and
   non-escalatory confirmation
6. **Telemetry emission** — `surveillance.vector.detected` and
   `surveillance.vector.analyzed` events emitted for each target

### Workflow B: Non-Escalatory Autonomous Mitigation

1. **Mitigation target registration** — Two targets:
   - `tgt_001`: Network segment, risk 3, pre-approved, auto-applicable
   - `tgt_002`: Process, risk 7, requires approval, NOT auto-applied
2. **Mitigation action registration** — `monitor` (pre-approved), `isolate`
   (not pre-approved), `quarantine` (not pre-approved)
3. **Ethics gate** — Mitigation description assessed before any action
4. **Auto-apply** — Only pre-approved, reversible, low-risk actions execute
   automatically (e.g., `monitor` on `tgt_001`)
5. **Block actions** — High-risk or unapproved actions are blocked and flagged
   for accountable review (`requiresReview: true`)
6. **Telemetry emission** — `mitigation.applied` or `mitigation.blocked`
   events for each action

### Workflow C: Real-Time Status Reporting

The `StatusDashboard` publishes status reports every 2 seconds during the demo,
showing:

- Overall system health (healthy / degraded / critical)
- Demon counts by state (active, idle, failed)
- Mission and task counts by status
- Telemetry event counts by severity
- Recent event stream (last 5 events)

Subscribers receive `StatusReport` objects and can render dashboards, trigger
alerts, or feed external monitoring systems.

---

## 6. Extending the Framework

### 6.1 Adding a New Demon Capability

```typescript
const demon = demonManager.spawn({
  id: "demon_new",
  name: "New Demon",
  status: DemonStatus.IDLE,
  currentTaskId: null,
  missionIds: [],
  capabilities: ["new_capability"],
  maxRetries: 3,
});
```

### 6.2 Adding a Custom Telemetry Event Type

Extend the `TelemetryEvent["type"]` union in `src/telemetry/telemetryReporter.ts`
and add a reporter method on `TelemetryReporter`.

### 6.3 Adding a Custom Ethics Rule

Modify `assessEthics` in `src/ethics.ts` to add keyword categories or contextual
checks. All missions and tasks must pass `isNonEscalatory()` before execution.

### 6.4 Adding a Custom Mitigation Action

```typescript
mitigation.registerAction({
  id: "act_custom",
  targetId: "tgt_001",
  action: "throttle",
  description: "Throttle traffic to affected endpoint",
  reversible: true,
  preApproved: false,
});
```

---

## 7. Production Readiness Statement

Axiom Hive is a **single-node, synthetic, in-memory demonstration framework**.
It is **not production-ready** and does not establish operational suitability,
mission approval, or authorization.

Production deployment requires separate engineering, testing, authorization, and
risk review per Sections 10 and 11 of `docs/DEFENSIVE_OPERATIONS_AND_MCP_REQUIREMENTS.md`,
including:

- Authenticated identities, server-side authorization, fail-closed behavior
- Encryption in transit and at rest with key lifecycle controls
- Deployment zones, trust boundaries, tenant separation, failure domains
- Capacity testing, graceful degradation, backup and recovery
- Supply-chain provenance, signed releases, SBOM records
- Correlated protected telemetry, tested detections, accountable incident response
- Signed acceptance package with named accountable owners and review dates

The tabletop harness (`src/tabletop/`) and deployment artifacts
(`deployment-artifacts/`) are synthetic templates only; their existence is not
evidence of control effectiveness.

---

## 8. Commands Reference

| Command | Description |
| --- | --- |
| `npm run dev` | Run TypeScript entry point with ts-node |
| `npm run build` | Compile TypeScript to `dist/` |
| `npm start` | Run compiled JavaScript |
| `npm run typecheck` | TypeScript type checking (no emit) |
| `npm run lint` | ESLint on `src/` |
| `npm run tabletop` | Run 6-inject MCP security tabletop |
| `npm run artifacts` | Generate deployment artifacts (Section 11) |
| `ts-node src/demo.ts` | Run defensive surveillance + mitigation demo |
