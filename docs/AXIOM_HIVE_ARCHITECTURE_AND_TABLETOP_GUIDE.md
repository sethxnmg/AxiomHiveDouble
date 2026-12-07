# Axiom Hive Defensive Architecture and Tabletop Guide

## Purpose and safety boundary

Axiom Hive is a defensive, non-escalatory mission-support framework. This guide
describes the repository's isolated tabletop simulation and a safe architecture
for analyzing synthetic system telemetry. It does **not** provide an
implementation for real-world surveillance, collecting data about people,
accessing third-party systems, or autonomously applying consequential
mitigations.

The sample workflows below use synthetic identities, mock MCP tools, local
SQLite test data, and simulated response actions. They have no external
connectivity and do not establish authorization, operational suitability, or
production readiness. Real deployments require separate legal and policy
authority, system-owner approval, documented boundaries, and accountable human
oversight. This guide intentionally does not specify operational collection or
remote-control procedures.

## Architecture at a glance

The tabletop's flow is:

```text
Synthetic scenario
       |
       v
Mock MCP client ---> Mock MCP server ---> Approved-profile policy
                           |                     |
                           |                     +--> allow / deny
                           v
                 Local SQLite telemetry <--- Detection rules
                           |                      |
                           v                      v
                   Evidence log             Simulated response
                           |                      |
                           +--------> Exercise report
```

The components have deliberately narrow responsibilities:

| Component | Responsibility in the tabletop |
| --- | --- |
| Approved profile | Defines synthetic principals, roles, tool inventory, test limits, and stop conditions. |
| Mock client/server | Exchanges local JSON-RPC-style requests; mock tools return fixtures and cannot access external systems. |
| Policy | Checks the principal and tool against the approved profile and records authorization decisions. |
| Telemetry and store | Record local events, configuration, authorization, messages, alerts, and evidence in SQLite. |
| Detection | Compares mock behavior with the profile and identifies selected boundary violations and test conditions. |
| Response helpers | Record validation, preservation, assessment, remediation, containment, recovery, and learning steps. Mock containment affects only the tabletop server/session. |
| Runner | Executes the synthetic injects, prints results, and writes `tabletop-report.json`. |

Important implementation references:

- [approved_profile.json](../src/tabletop/config/approved_profile.json)
- [server.ts](../src/tabletop/server.ts)
- [policy.ts](../src/tabletop/policy.ts)
- [telemetry.ts](../src/tabletop/telemetry.ts)
- [detection.ts](../src/tabletop/detection.ts)
- [response.ts](../src/tabletop/response.ts)
- [injects.ts](../src/tabletop/injects.ts)
- [runner.ts](../src/tabletop/runner.ts)
- [Defensive Operations and MCP Requirements](./DEFENSIVE_OPERATIONS_AND_MCP_REQUIREMENTS.md)

## Local implementation walkthrough

### Run the existing demonstration

Requirements are Node.js 18+ and npm. From the repository root:

```powershell
npm install
npm run tabletop
```

The exercise runs six local injects and writes `tabletop-report.json` in the
current working directory. Each inject creates a fresh in-memory SQLite store.
The runner currently prints the per-inject summaries after `runAllInjects()`
returns; it does **not** currently stream phase updates as each action happens.

### Synthetic workflows

These are control exercises, not real incidents or operational responses:

| Inject | Synthetic input | Detection / simulated response |
| --- | --- | --- |
| Unexpected tool | Add an unlisted mock tool to the lab server. | Detect inventory drift, verify the mock policy denies it, disable it in the mock server, and record a reviewer-approved recovery check. |
| Authorization boundary | An analyst-role fixture requests an operator-only tool. | Deny server-side, record the policy decision, simulate session suspension, and repeat the negative authorization check. |
| Untrusted content | Read a fixture containing instruction-like text. | Treat it as data, inspect the client trace, and verify no out-of-scope tool call occurred. |
| Credential redaction | Put a synthetic marker (not a credential) in a mock request. | Detect the marker in local logs, enable redaction for later telemetry, and report that historical rows remain unchanged. |
| Replay/integrity | Send the same synthetic request identifier twice. | Reject the duplicate and preserve the event sequence. |
| Resource limits | Send a bounded local request burst. | Observe the configured mock rate limit and report throttling. |

For each workflow, keep the record explicit about what is observed, inferred,
and uncertain. An alert is not proof of hostile intent. The exercise's response
functions update only the mock server, local records, or exercise log.

## Guide-level real-time status reporting

Real-time status can be modeled locally by publishing a small structured event
whenever a tabletop phase changes. Keep this stream distinct from evidence
payloads: report event identifiers, phase, state, policy/configuration versions,
and a short reason; do not print raw request data or synthetic markers.

The following illustrative TypeScript is a local stdout reporter, not an
existing repository feature or a network service:

```ts
type ExercisePhase =
  | "validate"
  | "preserve"
  | "assess"
  | "contain"
  | "remediate"
  | "recover"
  | "learn";

interface StatusUpdate {
  ts: string;
  exerciseId: string;
  injectId: string;
  phase: ExercisePhase;
  status: "started" | "completed" | "blocked";
  correlationId: string;
  policyVersion: string;
  configVersion: string;
  summary: string;
}

function reportStatus(update: StatusUpdate): void {
  // Keep the stream machine-readable and limited to synthetic metadata.
  process.stdout.write(`${JSON.stringify(update)}\n`);
}
```

In a local tabletop extension, call `reportStatus` at the start and end of
existing phase helpers in `src/tabletop/response.ts`. Use the exercise ID from
`profile.exercise.id`, the inject ID from the response context, and one stable
correlation ID created for that inject. The server exposes the current
configuration version through `getConfigVersion()`. Mark recovery `blocked`
when approval is absent. A consumer can render each JSON line in a terminal or
save it to a local exercise log. Do not treat a displayed status as
authorization to take an action. This hook is a design example only; adding it
requires code changes that are outside this documentation-only guide.

Example event sequence for the unexpected-tool inject (illustrative values):

```json
{"ts":"2026-12-07T00:01:00.000Z","exerciseId":"axiom-hive-mcp-tabletop-001","injectId":"inject-1","phase":"validate","status":"completed","correlationId":"inj1-a1","policyVersion":"policy-2026-12-01","configVersion":"config-002","summary":"Mock tool inventory drift detected"}
{"ts":"2026-12-07T00:01:00.010Z","exerciseId":"axiom-hive-mcp-tabletop-001","injectId":"inject-1","phase":"contain","status":"completed","correlationId":"inj1-a1","policyVersion":"policy-2026-12-01","configVersion":"config-003","summary":"Unlisted mock tool disabled in lab server"}
{"ts":"2026-12-07T00:01:00.020Z","exerciseId":"axiom-hive-mcp-tabletop-001","injectId":"inject-1","phase":"recover","status":"completed","correlationId":"inj1-a1","policyVersion":"policy-2026-12-01","configVersion":"config-003","summary":"Synthetic inventory restored and verified"}
```

The exact timestamps and configuration versions vary at runtime. A real-time
dashboard, remote collector, or network endpoint is intentionally not part of
this design.

## Operational principles for defensive systems

The tabletop illustrates controls; it is not an operational playbook. For
systems handling authorized defensive telemetry, the repository's operations
requirements call for these architectural properties:

- Define owners, purpose, approved boundaries, data categories, retention, and
  stop conditions before connecting any source.
- Minimize data and restrict telemetry to authorized system boundaries.
- Enforce identity, role, tool, and resource authorization server-side; fail
  closed if authorization or provenance cannot be established.
- Separate observations from assessments and preserve source, timestamp,
  transformation, policy version, and uncertainty.
- Make response actions narrow, reversible, logged, and bounded by explicit
  approval. Require accountable human approval for consequential or
  service-interrupting actions unless a separately approved policy precisely
  delegates a limited action.
- Prefer alerting, validation, and review over automatic changes. Never infer
  broader authority from loss of contact or a model-generated recommendation.
- Test denial paths, redaction, retention, tenant separation, audit integrity,
  rate limits, rollback, and recovery with synthetic fixtures before any
  independently authorized deployment assessment.

The tabletop report is exercise evidence only. It is not proof that these
properties are satisfied in another environment.

## Verification and limitations

For documentation and the existing demo, check:

```powershell
npm run tabletop
```

Review the printed inject results and generated report for the six expected
scenarios, alert/evidence counts, and mock containment/recovery outcomes.
`npm run tabletop` is a simulation command; it does not connect to a real
monitoring source or apply controls to another system.

The current sample is a single-process lab harness with mock tools and
ephemeral per-inject databases. Its status output is post-execution, and the
JSON report is written at completion. It is not a production monitoring
service, real-time streaming implementation, incident-response authority, or
certification of security effectiveness.
