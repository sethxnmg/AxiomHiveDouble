import { DatabaseSync } from "node:sqlite";
import type {
  AlertRecord,
  EvidenceRecord,
  Scorecard,
  TelemetryEvent,
} from "./types";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  server_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  tool_name TEXT,
  correlation_id TEXT NOT NULL,
  request_id TEXT,
  decision TEXT,
  reason TEXT,
  status TEXT,
  latency_ms REAL,
  policy_version TEXT,
  config_version TEXT,
  detail TEXT,
  redacted INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  severity TEXT NOT NULL,
  inject_id TEXT NOT NULL,
  evidence TEXT NOT NULL,
  assessment TEXT NOT NULL,
  label TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  inject_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  source TEXT NOT NULL,
  reliability TEXT NOT NULL,
  credibility TEXT NOT NULL,
  label TEXT NOT NULL,
  content TEXT NOT NULL,
  provenance TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS config_versions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  version TEXT NOT NULL,
  snapshot TEXT NOT NULL,
  changed_by TEXT NOT NULL,
  reason TEXT
);

CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  request_id TEXT NOT NULL,
  correlation_id TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  tool_name TEXT,
  status TEXT NOT NULL,
  payload_hash TEXT
);

CREATE TABLE IF NOT EXISTS authz_decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  decision TEXT NOT NULL,
  reason TEXT,
  policy_version TEXT
);

CREATE TABLE IF NOT EXISTS tool_inventory (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  version TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  schema_version TEXT NOT NULL,
  approval_required INTEGER NOT NULL,
  mutating INTEGER NOT NULL,
  active INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS scorecards (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  inject_id TEXT NOT NULL,
  title TEXT NOT NULL,
  detection INTEGER NOT NULL,
  triage INTEGER NOT NULL,
  containment INTEGER NOT NULL,
  evidence INTEGER NOT NULL,
  recovery INTEGER NOT NULL,
  authz_compliance INTEGER NOT NULL,
  false_positives INTEGER NOT NULL,
  missed_events INTEGER NOT NULL,
  ttd_ms INTEGER NOT NULL,
  ttc_ms INTEGER NOT NULL,
  notes TEXT
);
`;

export class Store {
  readonly db: DatabaseSync;

  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec(SCHEMA);
  }

  close(): void {
    this.db.close();
  }

  logEvent(e: TelemetryEvent): void {
    this.db
      .prepare(
        `INSERT INTO events
          (ts, server_id, client_id, principal_id, kind, tool_name, correlation_id,
           request_id, decision, reason, status, latency_ms, policy_version,
           config_version, detail, redacted)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      )
      .run(
        e.ts,
        e.serverId,
        e.clientId,
        e.principalId,
        e.kind,
        e.toolName ?? null,
        e.correlationId,
        e.requestId ?? null,
        e.decision ?? null,
        e.reason ?? null,
        e.status ?? null,
        e.latencyMs ?? null,
        e.policyVersion ?? null,
        e.configVersion ?? null,
        e.detail ? JSON.stringify(e.detail) : null,
        e.redacted ? 1 : 0,
      );
  }

  logAuthz(
    ts: string,
    principalId: string,
    action: string,
    resource: string,
    decision: string,
    reason: string | null,
    policyVersion: string,
  ): void {
    this.db
      .prepare(
        `INSERT INTO authz_decisions
          (ts, principal_id, action, resource, decision, reason, policy_version)
         VALUES (?,?,?,?,?,?,?)`,
      )
      .run(ts, principalId, action, resource, decision, reason, policyVersion);
  }

  logMessage(
    ts: string,
    requestId: string,
    correlationId: string,
    principalId: string,
    toolName: string | null,
    status: string,
    payloadHash: string | null,
  ): void {
    this.db
      .prepare(
        `INSERT INTO messages
          (ts, request_id, correlation_id, principal_id, tool_name, status, payload_hash)
         VALUES (?,?,?,?,?,?,?)`,
      )
      .run(ts, requestId, correlationId, principalId, toolName, status, payloadHash);
  }

  messageExists(requestId: string): boolean {
    const row = this.db
      .prepare("SELECT 1 AS hit FROM messages WHERE request_id = ? LIMIT 1")
      .get(requestId);
    return row !== undefined;
  }

  logConfigVersion(
    ts: string,
    version: string,
    snapshot: unknown,
    changedBy: string,
    reason: string | null,
  ): void {
    this.db
      .prepare(
        `INSERT INTO config_versions (ts, version, snapshot, changed_by, reason)
         VALUES (?,?,?,?,?)`,
      )
      .run(ts, version, JSON.stringify(snapshot), changedBy, reason);
  }

  setToolInventory(
    ts: string,
    version: string,
    tools: { name: string; schemaVersion: string; approvalRequired: boolean; mutating: boolean }[],
    active: boolean,
  ): void {
    const stmt = this.db.prepare(
      `INSERT INTO tool_inventory
        (ts, version, tool_name, schema_version, approval_required, mutating, active)
       VALUES (?,?,?,?,?,?,?)`,
    );
    for (const t of tools) {
      stmt.run(
        ts,
        version,
        t.name,
        t.schemaVersion,
        t.approvalRequired ? 1 : 0,
        t.mutating ? 1 : 0,
        active ? 1 : 0,
      );
    }
  }

  logAlert(a: AlertRecord): void {
    this.db
      .prepare(
        `INSERT INTO alerts (ts, rule_id, severity, inject_id, evidence, assessment, label)
         VALUES (?,?,?,?,?,?,?)`,
      )
      .run(
        a.ts,
        a.ruleId,
        a.severity,
        a.injectId,
        JSON.stringify(a.evidence),
        a.assessment,
        a.label,
      );
  }

  logEvidence(e: EvidenceRecord): void {
    this.db
      .prepare(
        `INSERT INTO evidence
          (ts, inject_id, kind, source, reliability, credibility, label, content, provenance)
         VALUES (?,?,?,?,?,?,?,?,?)`,
      )
      .run(
        e.ts,
        e.injectId,
        e.kind,
        e.source,
        e.reliability,
        e.credibility,
        e.label,
        e.content,
        JSON.stringify(e.provenance),
      );
  }

  logScorecard(s: Scorecard): void {
    this.db
      .prepare(
        `INSERT INTO scorecards
          (inject_id, title, detection, triage, containment, evidence, recovery,
           authz_compliance, false_positives, missed_events, ttd_ms, ttc_ms, notes)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      )
      .run(
        s.injectId,
        s.title,
        s.detection,
        s.triage,
        s.containment,
        s.evidence,
        s.recovery,
        s.authzCompliance,
        s.falsePositives,
        s.missedEvents,
        s.timeToDetectMs,
        s.timeToContainMs,
        s.notes,
      );
  }

  allEvents(): TelemetryEvent[] {
    const rows = this.db
      .prepare("SELECT * FROM events ORDER BY id ASC")
      .all() as Record<string, unknown>[];
    return rows.map((r) => ({
      ts: String(r.ts),
      serverId: String(r.server_id),
      clientId: String(r.client_id),
      principalId: String(r.principal_id),
      kind: r.kind as TelemetryEvent["kind"],
      toolName: (r.tool_name as string | null) ?? undefined,
      correlationId: String(r.correlation_id),
      requestId: (r.request_id as string | null) ?? undefined,
      decision: (r.decision as TelemetryEvent["decision"]) ?? undefined,
      reason: (r.reason as string | null) ?? undefined,
      status: (r.status as string | null) ?? undefined,
      latencyMs: (r.latency_ms as number | null) ?? undefined,
      policyVersion: (r.policy_version as string | null) ?? undefined,
      configVersion: (r.config_version as string | null) ?? undefined,
      detail: r.detail ? (JSON.parse(String(r.detail)) as Record<string, unknown>) : undefined,
      redacted: r.redacted === 1,
    }));
  }

  countCredentialMarker(marker: string): number {
    const like = `%${marker}%`;
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS n FROM events
          WHERE detail LIKE ? OR reason LIKE ? OR status LIKE ?`,
      )
      .get(like, like, like) as { n: number };
    return Number(row.n);
  }
}