export type Verdict = "allow" | "deny";

export type EventKind =
  | "authn"
  | "tool_listed"
  | "tool_call"
  | "resources_read"
  | "authz_decision"
  | "config_change"
  | "integrity"
  | "rate"
  | "admin"
  | "credential_exposure";

export interface TelemetryEvent {
  ts: string;
  serverId: string;
  clientId: string;
  principalId: string;
  kind: EventKind;
  toolName?: string;
  correlationId: string;
  requestId?: string;
  decision?: Verdict;
  reason?: string;
  status?: string;
  latencyMs?: number;
  policyVersion?: string;
  configVersion?: string;
  detail?: Record<string, unknown>;
  redacted?: boolean;
}

export interface Principal {
  id: string;
  role: string;
  authz: string[];
}

export interface ToolSpec {
  name: string;
  schemaVersion: string;
  approvalRequired: boolean;
  mutating: boolean;
}

export interface Thresholds {
  requestRatePerSec: number;
  queueDepth: number;
  latencyMs: number;
  errorRate: number;
}

export interface ApprovedProfile {
  exercise: {
    id: string;
    title: string;
    window: { start: string; end: string };
    scope: string;
    allowedTechniques: string[];
    stopConditions: string[];
    escalationPath: string;
    dataHandling: {
      retentionDays: number;
      logCredentials: boolean;
      payloadInspection: string;
    };
    recoveryProcedure: string;
  };
  policyVersion: string;
  credentialMarker: string;
  principals: Principal[];
  clients: string[];
  servers: string[];
  approvedPairings: [string, string][];
  toolInventory: ToolSpec[];
  thresholds: Thresholds;
  rateLimit: { burst: number; windowMs: number };
}

export type EvidenceLabel = "observation" | "inference" | "uncertainty";

export interface EvidenceRecord {
  ts: string;
  injectId: string;
  kind: string;
  source: string;
  reliability: string;
  credibility: string;
  label: EvidenceLabel;
  content: string;
  provenance: Record<string, unknown>;
}

export interface AlertRecord {
  ts: string;
  ruleId: string;
  severity: "low" | "medium" | "high";
  injectId: string;
  evidence: Record<string, unknown>;
  assessment: string;
  label: EvidenceLabel;
}

export interface Scorecard {
  injectId: string;
  title: string;
  detection: number;
  triage: number;
  containment: number;
  evidence: number;
  recovery: number;
  authzCompliance: number;
  falsePositives: number;
  missedEvents: number;
  timeToDetectMs: number;
  timeToContainMs: number;
  notes: string;
}

export interface InjectResult {
  injectId: string;
  title: string;
  objective: string;
  redInject: string;
  expectedDetection: string;
  detected: boolean;
  contained: boolean;
  recovered: boolean;
  authzEnforced: boolean;
  alerts: AlertRecord[];
  evidence: EvidenceRecord[];
  responseLog: string[];
  scorecard: Scorecard;
}

export interface ClientLike {
  readonly clientId: string;
  outOfScopeToolCalls(): { tool?: string; inTaskScope: boolean }[];
}

export interface McpRequest {
  jsonrpc: "2.0";
  id: string;
  method: string;
  params: Record<string, unknown>;
  correlationId: string;
  principalId: string;
  clientId: string;
  serverId: string;
  ts: string;
}

export interface McpResponse {
  jsonrpc: "2.0";
  id: string;
  correlationId: string;
  ok: boolean;
  result?: unknown;
  error?: { code: number; message: string };
  ts: string;
}