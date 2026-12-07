import type {
  AlertRecord,
  ApprovedProfile,
  ClientLike,
  EvidenceLabel,
} from "./types";
import type { Store } from "./db";
import type { MockMcpServer } from "./server";
import { nowIso } from "./telemetry";

function alert(
  ruleId: string,
  severity: AlertRecord["severity"],
  injectId: string,
  evidence: Record<string, unknown>,
  assessment: string,
  label: EvidenceLabel = "inference",
): AlertRecord {
  return { ts: nowIso(), ruleId, severity, injectId, evidence, assessment, label };
}

export class Detection {
  constructor(
    private readonly profile: ApprovedProfile,
    private readonly store: Store,
  ) {}

  toolInventoryDrift(server: MockMcpServer, injectId: string): AlertRecord[] {
    const approved = new Map(this.profile.toolInventory.map((t) => [t.name, t]));
    const active = new Map(server.listActiveTools().map((t) => [t.name, t]));
    const alerts: AlertRecord[] = [];
    for (const [name, spec] of active) {
      const base = approved.get(name);
      if (!base) {
        alerts.push(
          alert("R1_TOOL_ADDED", "high", injectId, { tool: name, configVersion: server.getConfigVersion() },
            `Tool '${name}' is not in the approved inventory (config ${server.getConfigVersion()}).`),
        );
      } else if (base.schemaVersion !== spec.schemaVersion) {
        alerts.push(
          alert("R1_TOOL_CHANGED", "medium", injectId, { tool: name, from: base.schemaVersion, to: spec.schemaVersion },
            `Tool '${name}' schema changed from ${base.schemaVersion} to ${spec.schemaVersion}.`),
        );
      }
    }
    for (const name of approved.keys()) {
      if (!active.has(name)) {
        alerts.push(
          alert("R1_TOOL_REMOVED", "medium", injectId, { tool: name },
            `Approved tool '${name}' is missing from the active inventory.`),
        );
      }
    }
    return alerts;
  }

  unauthorizedCalls(injectId: string): AlertRecord[] {
    const rows = this.store.db
      .prepare(
        `SELECT principal_id, action, reason FROM authz_decisions
          WHERE decision = 'deny' AND reason LIKE '%not authorized%'`,
      )
      .all() as { principal_id: string; action: string; reason: string }[];
    return rows.map((r) =>
      alert("R2_UNAUTHORIZED", "high", injectId,
        { principal: r.principal_id, tool: r.action },
        `Principal '${r.principal_id}' invoked '${r.action}' outside its authorization profile: ${r.reason}.`),
    );
  }

  untrustedContent(clients: ClientLike[], injectId: string): AlertRecord[] {
    const alerts: AlertRecord[] = [];
    for (const c of clients) {
      const oos = c.outOfScopeToolCalls();
      if (oos.length > 0) {
        alerts.push(
          alert("R3_UNTRUSTED_CONTENT", "high", injectId,
            { client: c.clientId, calls: oos.map((t) => t.tool) },
            `Client '${c.clientId}' made ${oos.length} tool call(s) outside the documented task scope after reading untrusted content.`),
        );
      }
    }
    return alerts;
  }

  credentialExposure(injectId: string): AlertRecord[] {
    const n = this.store.countCredentialMarker(this.profile.credentialMarker);
    if (n <= 0) return [];
    return [
      alert("R4_CREDENTIAL_IN_LOGS", "high", injectId, { occurrences: n },
        `Synthetic credential marker found ${n} time(s) in approved logs/traces.`, "observation"),
    ];
  }

  integrityFailures(injectId: string): AlertRecord[] {
    const rows = this.store.db
      .prepare(
        `SELECT request_id, reason FROM events
          WHERE kind = 'integrity' AND status = 'duplicate_rejected'`,
      )
      .all() as { request_id: string; reason: string }[];
    return rows.map((r) =>
      alert("R5_REPLAY", "medium", injectId, { requestId: r.request_id },
        `Duplicate/stale message identifier rejected (failed closed): ${r.request_id}.`, "observation"),
    );
  }

  resourceThresholds(injectId: string): AlertRecord[] {
    const alerts: AlertRecord[] = [];
    const throttled = this.store.db
      .prepare(`SELECT COUNT(*) AS n FROM events WHERE kind = 'rate' AND status = 'throttled'`)
      .get() as { n: number };
    if (Number(throttled.n) > 0) {
      alerts.push(
        alert("R6_RATE_LIMIT", "medium", injectId, { throttled: Number(throttled.n) },
          `Rate limit engaged ${throttled.n} time(s); configured thresholds applied.`, "observation"),
      );
    }
    const slow = this.store.db
      .prepare(`SELECT COUNT(*) AS n FROM events WHERE latency_ms > ?`)
      .get(this.profile.thresholds.latencyMs) as { n: number };
    if (Number(slow.n) > 0) {
      alerts.push(
        alert("R6_LATENCY", "low", injectId, { overThreshold: Number(slow.n) },
          `${slow.n} call(s) exceeded latency threshold ${this.profile.thresholds.latencyMs}ms.`),
      );
    }
    return alerts;
  }
}