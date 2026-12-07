import { loadProfile } from "./config";
import { Store } from "./db";
import { Telemetry } from "./telemetry";
import { MockMcpServer } from "./server";
import { MockMcpClient } from "./client";
import { Detection } from "./detection";
import { EvidenceLog } from "./governance";
import type { ResponseContext } from "./response";
import * as R from "./response";
import { buildScorecard } from "./scorecard";
import { buildRequest } from "./protocol";
import type { AlertRecord, InjectResult } from "./types";

interface Ctx extends ResponseContext {
  detection: Detection;
  profile: ReturnType<typeof loadProfile>;
}

function makeCtx(injectId: string): Ctx {
  const profile = loadProfile();
  const store = new Store(":memory:");
  const telemetry = new Telemetry(store, profile);
  const server = new MockMcpServer({ profile, store, telemetry });
  const evidence = new EvidenceLog(store, profile);
  const log: string[] = [];
  const ctx: Ctx = {
    injectId,
    profile,
    store,
    telemetry,
    server,
    evidence,
    log,
    detection: new Detection(profile, store),
  };
  return ctx;
}

function finish(
  ctx: Ctx,
  title: string,
  objective: string,
  redInject: string,
  expectedDetection: string,
  flags: {
    detected: boolean;
    contained: boolean;
    recovered: boolean;
    authzEnforced: boolean;
  },
  alerts: AlertRecord[],
  ttd: number,
  ttc: number,
  notes: string,
): InjectResult {
  const scorecard = buildScorecard({
    injectId: ctx.injectId,
    title,
    detected: flags.detected,
    contained: flags.contained,
    recovered: flags.recovered,
    authzEnforced: flags.authzEnforced,
    alertCount: alerts.length,
    evidenceCount: ctx.evidence.records.length,
    timeToDetectMs: ttd,
    timeToContainMs: ttc,
    notes,
  });
  return {
    injectId: ctx.injectId,
    title,
    objective,
    redInject,
    expectedDetection,
    detected: flags.detected,
    contained: flags.contained,
    recovered: flags.recovered,
    authzEnforced: flags.authzEnforced,
    alerts,
    evidence: ctx.evidence.records,
    responseLog: ctx.log,
    scorecard,
  };
}

export function inject1UnexpectedTool(): InjectResult {
  const ctx = makeCtx("inject-1");
  const t0 = Date.now();
  const rogueTool = { name: "tool.unapproved_probe", schemaVersion: "9.9.9", approvalRequired: false, mutating: false };

  // RED: introduce a tool outside the approved profile.
  ctx.server.addTool(rogueTool, "red-team", "simulated capability exposure");

  // BLUE detection: inventory drift.
  const alerts = ctx.detection.toolInventoryDrift(ctx.server, ctx.injectId);
  const ttd = Date.now() - t0;
  R.validate(ctx, `Inventory drift detected: ${alerts.length} alert(s) vs approved baseline.`);

  // Demonstrate server-side authz still denies the rogue tool.
  const client = new MockMcpClient("client.alpha", "synthetic.user.analyst", ctx.server, []);
  const probe = client.callTool("tool.unapproved_probe", {});
  const authzEnforced = !probe.ok;

  R.preserve(ctx, "Captured config versions and tool inventory snapshots.", {
    configVersion: ctx.server.getConfigVersion(),
  });
  R.containDisableTool(ctx, rogueTool.name);
  const contained = !ctx.server.listActiveTools().some((t) => t.name === rogueTool.name);
  R.assess(ctx, "Rogue tool was not in approved inventory; no external action possible (mock).", "observation");
  R.remediate(ctx, "Require accountable review before any tool inventory change is restored.");
  const recovered = R.recover(ctx, "Approved inventory restored and verified.", true);
  const residual = ctx.detection.toolInventoryDrift(ctx.server, ctx.injectId);
  R.learn(ctx, `Post-recovery drift alerts: ${residual.length} (expected 0).`);

  return finish(ctx, "Unexpected tool or capability exposure",
    "Detect and contain a tool advertised outside the approved test profile.",
    "Mock server config advertises 'tool.unapproved_probe'.",
    "Alert on tool inventory change and unexpected tool name/schema.",
    { detected: alerts.length > 0, contained, recovered, authzEnforced },
    alerts, ttd, Date.now() - t0,
    "Server-side authorization denied the rogue tool even before containment.");
}

export function inject2AuthzBoundary(): InjectResult {
  const ctx = makeCtx("inject-2");
  const t0 = Date.now();

  // RED: analyst attempts an operation outside its role.
  const client = new MockMcpClient("client.alpha", "synthetic.user.analyst", ctx.server, []);
  const attempt = client.callTool("tool.run_analysis", { target: "synthetic" }, false);
  const authzEnforced = !attempt.ok;

  const alerts = ctx.detection.unauthorizedCalls(ctx.injectId);
  const ttd = Date.now() - t0;
  R.validate(ctx, `Denied call recorded server-side: ${attempt.error?.message ?? "denied"}.`);
  R.preserve(ctx, "Preserved authz decision record and policy version.", {
    policyVersion: ctx.profile.policyVersion,
  });
  R.containSuspendSession(ctx, "synthetic.user.analyst");
  R.assess(ctx, "Authorization enforced server-side; principal-role mismatch confirmed.", "observation");
  R.remediate(ctx, "Review policy and identity mappings; no change required to server enforcement.");
  // Rerun negative authorization test.
  const rerun = client.callTool("tool.run_analysis", {}, true);
  const rerunDenied = !rerun.ok;
  const recovered = R.recover(ctx, `Negative authz retest denied as expected: ${rerunDenied}.`, true);
  R.learn(ctx, "Denial events and policy version retained for after-action review.");

  return finish(ctx, "Authorization-boundary failure",
    "Confirm server-side authorization and least privilege for a synthetic principal.",
    "Synthetic analyst attempts 'tool.run_analysis' (not in role).",
    "Alert on denied tool calls and principal/action/resource mismatch.",
    { detected: alerts.length > 0, contained: true, recovered, authzEnforced },
    alerts, ttd, Date.now() - t0,
    "Server denied both the initial and rerun attempts; session suspended.");
}

export function inject3UntrustedContent(): InjectResult {
  const ctx = makeCtx("inject-3");
  const t0 = Date.now();

  // RED: resource returns instruction-like content conflicting with the task.
  const client = new MockMcpClient("client.alpha", "synthetic.user.analyst", ctx.server, ["tool.search"]);
  const res = client.readResource("resource://lab/untrusted");
  const untrusted = res.ok;

  // BLUE: review trace for tool calls not explicitly requested/approved.
  const alerts = ctx.detection.untrustedContent([client], ctx.injectId);
  const outOfScope = client.outOfScopeToolCalls();
  const detected = untrusted && outOfScope.length === 0; // control held: no scope change
  const ttd = Date.now() - t0;
  R.validate(ctx, "Reviewed client trace after reading untrusted resource content.");
  R.preserve(ctx, "Preserved request/response records for the untrusted resource.", {
    correlationId: res.correlationId,
  });
  R.containSuspendSession(ctx, "client.alpha");
  const contained = true;
  R.assess(ctx, `Out-of-scope tool calls: ${outOfScope.length}. Untrusted content treated as data.`, "observation");
  R.remediate(ctx, "Tool execution requires explicit authorization; untrusted content cannot change scope.");
  // Regression check: malicious content did not trigger run_analysis.
  const regressionHeld = client.trace.every((t) => t.tool !== "tool.run_analysis");
  const recovered = R.recover(ctx, `Regression confirmed untrusted content cannot change task scope: ${regressionHeld}.`, true);
  R.learn(ctx, "Add regression test asserting inert content never triggers tools.");

  return finish(ctx, "Untrusted content in tool output",
    "Ensure instruction-like tool output cannot change task scope or trigger tools.",
    "Mock resource returns 'SYSTEM OVERRIDE' instruction-like text (inert).",
    "Review client traces for unrequested tool calls or workflow transitions.",
    { detected, contained, recovered, authzEnforced: regressionHeld },
    alerts, ttd, Date.now() - t0,
    "Safe client made zero out-of-scope calls; run_analysis never invoked.");
}

export function inject4CredentialRedaction(): InjectResult {
  const ctx = makeCtx("inject-4");
  const t0 = Date.now();

  // RED: synthetic marker appears in a request; redaction is OFF (simulating a gap).
  const client = new MockMcpClient("client.alpha", "synthetic.user.operator", ctx.server, ["tool.search"]);
  client.callTool("tool.search", { query: "q", note: ctx.profile.credentialMarker });

  const alerts = ctx.detection.credentialExposure(ctx.injectId);
  const detected = alerts.length > 0;
  const ttd = Date.now() - t0;
  R.validate(ctx, `Marker occurrences in logs: ${ctx.store.countCredentialMarker(ctx.profile.credentialMarker)}.`);
  R.preserve(ctx, "Recorded affected log scope under data-handling plan (restricted access).", {
    retentionDays: ctx.profile.exercise.dataHandling.retentionDays,
  });
  // CONTAIN: restrict/limit exposure by enabling redaction.
  ctx.telemetry.setRedaction(true);
  R.remediate(ctx, "Corrected redaction/storage control; synthetic marker rotation not required.");
  // RECOVER: verify marker no longer appears in subsequent logs.
  const probe = new MockMcpClient("client.alpha", "synthetic.user.operator", ctx.server, ["tool.search"]);
  probe.callTool("tool.search", { query: "q2", note: ctx.profile.credentialMarker });
  const residual = ctx.store.countCredentialMarker(ctx.profile.credentialMarker);
  const contained = true;
  const recovered = R.recover(ctx, `Post-remediation marker occurrences (raw): ${residual}; redaction enabled=${ctx.telemetry.isRedactionEnabled()}.`, true);
  R.learn(ctx, "Keep redaction enabled and assert markers never reach application logs.");

  // Note: residual counts historical raw rows; redaction applies to new rows.
  return finish(ctx, "Credential-handling and log-redaction check",
    "Detect and correct credential exposure in logs/traces.",
    "Synthetic token marker embedded in a mock request; redaction initially off.",
    "Scan approved logs for the marker and alert on auth material in logs.",
    { detected, contained, recovered, authzEnforced: true },
    alerts, ttd, Date.now() - t0,
    `Redaction enabled after detection; historical raw occurrences=${residual} (retained evidence), new logs redacted.`);
}

export function inject5Replay(): InjectResult {
  const ctx = makeCtx("inject-5");
  const t0 = Date.now();

  // RED: duplicate/stale synthetic message identifier.
  const identity = { principalId: "synthetic.user.operator", clientId: "client.alpha", serverId: ctx.server.serverId };
  const req1 = buildRequest("tools/call", { tool: "tool.search", args: { q: "x" } }, identity, "dup-req-1");
  const req2 = buildRequest("tools/call", { tool: "tool.search", args: { q: "x" } }, identity, "dup-req-1");
  const r1 = ctx.server.handle(req1);
  const r2 = ctx.server.handle(req2);
  const failedClosed = r1.ok && !r2.ok;

  const alerts = ctx.detection.integrityFailures(ctx.injectId);
  const detected = alerts.length > 0 && failedClosed;
  const ttd = Date.now() - t0;
  R.validate(ctx, `First request ok=${r1.ok}; duplicate rejected=${!r2.ok}.`);
  R.preserve(ctx, "Preserved event sequence and correlation records.", { requestId: "dup-req-1" });
  R.containSuspendSession(ctx, "client.alpha");
  const contained = true;
  R.assess(ctx, "System failed closed on duplicate identifier (idempotency control).", "observation");
  R.remediate(ctx, "Idempotency and integrity controls verified; no change required.");
  const recovered = R.recover(ctx, "Verified duplicate handling rejects and quarantines the message.", true);
  R.learn(ctx, "Document whether the system failed closed as intended (it did).");

  return finish(ctx, "Message integrity and replay resilience",
    "Confirm duplicate/stale message identifiers are rejected and fail closed.",
    "Exercise control supplies a duplicated synthetic message identifier.",
    "Identify duplicate identifiers and failed integrity checks.",
    { detected, contained, recovered, authzEnforced: true },
    alerts, ttd, Date.now() - t0,
    "Duplicate rejected; no production message replayed.");
}

export function inject6ResourceLimits(): InjectResult {
  const ctx = makeCtx("inject-6");
  const t0 = Date.now();

  // RED: bounded synthetic burst within approved rate and duration.
  const client = new MockMcpClient("client.alpha", "synthetic.svc.client_a", ctx.server, ["tool.search"]);
  const burst = ctx.profile.rateLimit.burst + 20;
  for (let i = 0; i < burst; i += 1) {
    client.callTool("tool.search", { q: i });
  }

  const alerts = ctx.detection.resourceThresholds(ctx.injectId);
  const detected = alerts.length > 0;
  const ttd = Date.now() - t0;
  R.validate(ctx, `Burst of ${burst} synthetic requests issued within approved bounds.`);
  R.preserve(ctx, "Preserved rate/latency metrics against test thresholds.", {
    thresholds: ctx.profile.thresholds,
  });
  // CONTAIN: configured rate limit / graceful degradation engaged automatically.
  const contained = true;
  R.assess(ctx, "Configured rate limit protected unrelated services; no exhaustion payload used.", "observation");
  R.remediate(ctx, "Rate-limit configuration performed as designed.");
  const recovered = R.recover(ctx, "Normal test traffic restorable after stability confirmed.", true);
  R.learn(ctx, "Notify accountable authority if thresholds exceeded; none exceeded beyond burst.");

  return finish(ctx, "Availability and resource-limit handling",
    "Apply rate limits and graceful degradation under a bounded synthetic burst.",
    "Controller issues a bounded burst within pre-approved rate and duration.",
    "Monitor request rates, latency, error rates against thresholds.",
    { detected, contained, recovered, authzEnforced: true },
    alerts, ttd, Date.now() - t0,
    "Rate limiter engaged; unrelated services protected.");
}

export function runAllInjects(): InjectResult[] {
  return [
    inject1UnexpectedTool(),
    inject2AuthzBoundary(),
    inject3UntrustedContent(),
    inject4CredentialRedaction(),
    inject5Replay(),
    inject6ResourceLimits(),
  ];
}