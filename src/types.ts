export type MissionId = string;
export type DemonId = string;
export type TaskId = string;
export type MessageId = string;
export type SourceId = string;
export type RepositoryId = string;

export enum Priority {
  LOW = 1,
  MEDIUM = 2,
  HIGH = 3,
  CRITICAL = 4,
}

export enum TaskStatus {
  PENDING = "pending",
  RUNNING = "running",
  COMPLETED = "completed",
  FAILED = "failed",
  BLOCKED = "blocked",
}

export enum DemonStatus {
  IDLE = "idle",
  ACTIVE = "active",
  PAUSED = "paused",
  FAILED = "failed",
}

export interface MissionObjective {
  id: MissionId;
  title: string;
  description: string;
  requirements: string[];
  priority: Priority;
  status: TaskStatus;
  createdAt: Date;
  updatedAt: Date;
  demonIds: DemonId[];
  taskIds: TaskId[];
  ethicalBoundary: string[];
}

export interface Task {
  id: TaskId;
  missionId: MissionId;
  title: string;
  description: string;
  status: TaskStatus;
  priority: Priority;
  assignedDemonId: DemonId | null;
  dependencies: TaskId[];
  result: unknown | null;
  error: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface DemonProcess {
  id: DemonId;
  name: string;
  status: DemonStatus;
  currentTaskId: TaskId | null;
  missionIds: MissionId[];
  capabilities: string[];
  heartbeatAt: Date;
  errorCount: number;
  maxRetries: number;
}

export interface Message {
  id: MessageId;
  from: DemonId | "system";
  to: DemonId | "broadcast";
  type: "command" | "status" | "result" | "alert" | "heartbeat";
  payload: unknown;
  timestamp: Date;
  acknowledged: boolean;
  retryCount: number;
}

export enum EthicsVerdict {
  ALIGNED = "aligned",
  FLAGGED = "flagged",
  BLOCKED = "blocked",
}

export interface EthicsAssessment {
  verdict: EthicsVerdict;
  reasons: string[];
  confidence: number;
  escalationRisk: number;
  recommendedAction: string;
}

export interface WebSource {
  id: SourceId;
  url: string;
  title: string;
  content: string;
  fetchedAt: Date;
  classification: "technical-accurate" | "technical-inaccurate" | "unverified";
  accuracyScore: number;
  reviewed: boolean;
}

export interface RepositoryIndex {
  id: RepositoryId;
  path: string;
  name: string;
  indexedAt: Date;
  fileCount: number;
  lastCommit: string | null;
}

export interface AlignmentReport {
  missionId: MissionId;
  objectiveAligned: boolean;
  tasksAligned: number;
  tasksDrifted: number;
  demonCompliance: Record<DemonId, boolean>;
  violations: string[];
  timestamp: Date;
}

/** Request for mitigation accountable review */
export interface MitigationApprovalRequest {
  id: string;
  missionId: MissionId;
  targetId: string;
  actionId: string;
  reason: string;
  requestedAt: Date;
  status: "pending" | "approved" | "rejected";
}

/** Verdict for mitigation review */
export enum MitigationReviewVerdict {
  APPROVED = "approved",
  REJECTED = "rejected",
}
