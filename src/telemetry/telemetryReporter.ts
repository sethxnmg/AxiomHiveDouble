import {
  DemonId,
  MessageId,
  MissionId,
  TaskId,
} from "../types";

export type TelemetrySeverity = "info" | "warn" | "error" | "critical";

export interface TelemetryEvent {
  id: string;
  timestamp: Date;
  source: string;
  severity: TelemetrySeverity;
  type:
    | "demon.spawned"
    | "demon.heartbeat"
    | "demon.failed"
    | "demon.recovered"
    | "task.created"
    | "task.started"
    | "task.completed"
    | "task.failed"
    | "task.blocked"
    | "mission.created"
    | "mission.started"
    | "mission.completed"
    | "mission.blocked"
    | "ethics.assessed"
    | "ethics.blocked"
    | "ethics.flagged"
    | "guardrail.violation"
    | "guardrail.sanitized"
    | "surveillance.vector.detected"
    | "surveillance.vector.analyzed"
    | "mitigation.applied"
    | "mitigation.blocked"
    | "mitigation.approved"
    | "mitigation.review.requested"
    | "mitigation.review.approved"
    | "mitigation.review.rejected"
    | "mitigation.review.outcome"
    | "message.published"
    | "message.acknowledged"
    | "message.deadlettered"
    | "response.contained"
    | "response.recovered"
    | "response.remediated";
  payload: Record<string, unknown>;
  correlationId?: string;
  missionId?: MissionId;
  demonId?: DemonId;
  taskId?: TaskId;
  messageId?: MessageId;
}

export interface TelemetrySubscriber {
  (event: TelemetryEvent): void | Promise<void>;
}

export class TelemetryReporter {
  private subscribers: Set<TelemetrySubscriber> = new Set();
  private eventHistory: TelemetryEvent[] = [];
  private maxHistory = 1000;
  private enabled = true;
  private counter = 0;

  subscribe(handler: TelemetrySubscriber): () => void {
    this.subscribers.add(handler);
    return () => {
      this.subscribers.delete(handler);
    };
  }

  unsubscribe(handler: TelemetrySubscriber): void {
    this.subscribers.delete(handler);
  }

  setEnabled(enabled: boolean): void {
    this.enabled = enabled;
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  setMaxHistory(n: number): void {
    this.maxHistory = n;
  }

  getHistory(): TelemetryEvent[] {
    return [...this.eventHistory];
  }

  getHistorySince(since: Date): TelemetryEvent[] {
    return this.eventHistory.filter((e) => e.timestamp >= since);
  }

  getEventsBySeverity(severity: TelemetrySeverity): TelemetryEvent[] {
    return this.eventHistory.filter((e) => e.severity === severity);
  }

  getEventsByType(type: TelemetryEvent["type"]): TelemetryEvent[] {
    return this.eventHistory.filter((e) => e.type === type);
  }

  private emit(event: Omit<TelemetryEvent, "id" | "timestamp">): TelemetryEvent {
    const fullEvent: TelemetryEvent = {
      ...event,
      id: `tel_${++this.counter}`,
      timestamp: new Date(),
    };

    if (!this.enabled) return fullEvent;

    this.eventHistory.push(fullEvent);
    if (this.eventHistory.length > this.maxHistory) {
      this.eventHistory = this.eventHistory.slice(-this.maxHistory);
    }

    for (const handler of this.subscribers) {
      try {
        handler(fullEvent);
      } catch {
        // Subscriber errors must not break telemetry delivery
      }
    }

    return fullEvent;
  }

  reportDemonSpawned(
    demonId: DemonId,
    name: string,
    capabilities: string[],
    missionId?: MissionId,
  ): TelemetryEvent {
    return this.emit({
      source: "demonManager",
      severity: "info",
      type: "demon.spawned",
      payload: { demonId, name, capabilities },
      demonId,
      missionId,
    });
  }

  reportDemonHeartbeat(demonId: DemonId, latencyMs?: number): TelemetryEvent {
    return this.emit({
      source: "demonManager",
      severity: "info",
      type: "demon.heartbeat",
      payload: { demonId, latencyMs },
      demonId,
    });
  }

  reportDemonFailed(
    demonId: DemonId,
    errorCount: number,
    maxRetries: number,
  ): TelemetryEvent {
    return this.emit({
      source: "demonManager",
      severity: "error",
      type: "demon.failed",
      payload: { demonId, errorCount, maxRetries },
      demonId,
    });
  }

  reportDemonRecovered(demonId: DemonId): TelemetryEvent {
    return this.emit({
      source: "demonManager",
      severity: "info",
      type: "demon.recovered",
      payload: { demonId },
      demonId,
    });
  }

  reportTaskCreated(
    taskId: TaskId,
    missionId: MissionId,
    title: string,
    assignedDemonId?: DemonId,
  ): TelemetryEvent {
    return this.emit({
      source: "missionCoordinator",
      severity: "info",
      type: "task.created",
      payload: { taskId, missionId, title, assignedDemonId },
      missionId,
      taskId,
      demonId: assignedDemonId,
    });
  }

  reportTaskStarted(taskId: TaskId, missionId: MissionId, demonId: DemonId): TelemetryEvent {
    return this.emit({
      source: "demonManager",
      severity: "info",
      type: "task.started",
      payload: { taskId, missionId, demonId },
      missionId,
      taskId,
      demonId,
    });
  }

  reportTaskCompleted(
    taskId: TaskId,
    missionId: MissionId,
    demonId: DemonId,
    result?: unknown,
  ): TelemetryEvent {
    return this.emit({
      source: "demonManager",
      severity: "info",
      type: "task.completed",
      payload: { taskId, missionId, demonId, result },
      missionId,
      taskId,
      demonId,
    });
  }

  reportTaskFailed(
    taskId: TaskId,
    missionId: MissionId,
    demonId: DemonId,
    error: string,
  ): TelemetryEvent {
    return this.emit({
      source: "demonManager",
      severity: "error",
      type: "task.failed",
      payload: { taskId, missionId, demonId, error },
      missionId,
      taskId,
      demonId,
    });
  }

  reportTaskBlocked(
    taskId: TaskId,
    missionId: MissionId,
    reason: string,
  ): TelemetryEvent {
    return this.emit({
      source: "missionCoordinator",
      severity: "warn",
      type: "task.blocked",
      payload: { taskId, missionId, reason },
      missionId,
      taskId,
    });
  }

  reportMissionCreated(missionId: MissionId, title: string): TelemetryEvent {
    return this.emit({
      source: "missionCoordinator",
      severity: "info",
      type: "mission.created",
      payload: { missionId, title },
      missionId,
    });
  }

  reportMissionStarted(missionId: MissionId): TelemetryEvent {
    return this.emit({
      source: "missionCoordinator",
      severity: "info",
      type: "mission.started",
      payload: { missionId },
      missionId,
    });
  }

  reportMissionCompleted(missionId: MissionId): TelemetryEvent {
    return this.emit({
      source: "missionCoordinator",
      severity: "info",
      type: "mission.completed",
      payload: { missionId },
      missionId,
    });
  }

  reportMissionBlocked(missionId: MissionId, reason: string): TelemetryEvent {
    return this.emit({
      source: "missionCoordinator",
      severity: "warn",
      type: "mission.blocked",
      payload: { missionId, reason },
      missionId,
    });
  }

  reportEthicsAssessed(
    missionId: MissionId,
    taskId: TaskId | undefined,
    verdict: string,
    escalationRisk: number,
    reasons: string[],
  ): TelemetryEvent {
    return this.emit({
      source: "ethics",
      severity: verdict === "blocked" ? "error" : verdict === "flagged" ? "warn" : "info",
      type: "ethics.assessed",
      payload: { verdict, escalationRisk, reasons },
      missionId,
      taskId,
    });
  }

  reportEthicsBlocked(
    missionId: MissionId,
    taskId: TaskId | undefined,
    reasons: string[],
  ): TelemetryEvent {
    return this.emit({
      source: "ethics",
      severity: "error",
      type: "ethics.blocked",
      payload: { reasons },
      missionId,
      taskId,
    });
  }

  reportEthicsFlagged(
    missionId: MissionId,
    taskId: TaskId | undefined,
    reasons: string[],
  ): TelemetryEvent {
    return this.emit({
      source: "ethics",
      severity: "warn",
      type: "ethics.flagged",
      payload: { reasons },
      missionId,
      taskId,
    });
  }

  reportGuardrailViolation(
    text: string,
    issues: string[],
    demonId?: DemonId,
  ): TelemetryEvent {
    return this.emit({
      source: "guardrails",
      severity: "warn",
      type: "guardrail.violation",
      payload: { text, issues },
      demonId,
    });
  }

  reportGuardrailSanitized(
    original: string,
    sanitized: string,
    demonId?: DemonId,
  ): TelemetryEvent {
    return this.emit({
      source: "guardrails",
      severity: "info",
      type: "guardrail.sanitized",
      payload: { original, sanitized },
      demonId,
    });
  }

  reportSurveillanceVectorDetected(
    vectorId: string,
    type: string,
    severity: number,
    missionId?: MissionId,
  ): TelemetryEvent {
    return this.emit({
      source: "surveillanceEngine",
      severity: severity >= 7 ? "critical" : severity >= 4 ? "warn" : "info",
      type: "surveillance.vector.detected",
      payload: { vectorId, type, severity },
      missionId,
    });
  }

  reportSurveillanceVectorAnalyzed(
    vectorId: string,
    result: unknown,
    missionId?: MissionId,
  ): TelemetryEvent {
    return this.emit({
      source: "surveillanceEngine",
      severity: "info",
      type: "surveillance.vector.analyzed",
      payload: { vectorId, result },
      missionId,
    });
  }

  reportMitigationApplied(
    targetId: string,
    action: string,
    result: unknown,
    missionId?: MissionId,
  ): TelemetryEvent {
    return this.emit({
      source: "mitigationEngine",
      severity: "info",
      type: "mitigation.applied",
      payload: { targetId, action, result },
      missionId,
    });
  }

  reportMitigationBlocked(
    targetId: string,
    action: string,
    reason: string,
    missionId?: MissionId,
  ): TelemetryEvent {
    return this.emit({
      source: "mitigationEngine",
      severity: "warn",
      type: "mitigation.blocked",
      payload: { targetId, action, reason },
      missionId,
    });
  }

  reportMitigationApproved(
    targetId: string,
    action: string,
    approved: boolean,
    missionId?: MissionId,
  ): TelemetryEvent {
    return this.emit({
      source: "mitigationEngine",
      severity: approved ? "info" : "warn",
      type: approved ? "mitigation.review.approved" : "mitigation.review.rejected",
      payload: { targetId, action, approved },
      missionId,
    });
  }

  reportMitigationReviewOutcome(
    targetId: string,
    action: string,
    verdict: string,
    missionId?: MissionId,
  ): TelemetryEvent {
    return this.emit({
      source: "mitigationEngine",
      severity: verdict === "approved" ? "info" : "warn",
      type: "mitigation.review.outcome",
      payload: { targetId, action, verdict },
      missionId,
    });
  }

  reportMessagePublished(
    messageId: MessageId,
    from: string,
    to: string,
    type: string,
  ): TelemetryEvent {
    return this.emit({
      source: "messageBus",
      severity: "info",
      type: "message.published",
      payload: { messageId, from, to, type },
      messageId,
    });
  }

  reportMessageAcknowledged(messageId: MessageId): TelemetryEvent {
    return this.emit({
      source: "messageBus",
      severity: "info",
      type: "message.acknowledged",
      payload: { messageId },
      messageId,
    });
  }

  reportMessageDeadLettered(messageId: MessageId, reason: string): TelemetryEvent {
    return this.emit({
      source: "messageBus",
      severity: "error",
      type: "message.deadlettered",
      payload: { messageId, reason },
      messageId,
    });
  }

  reportResponseContained(
    targetId: string,
    action: string,
    missionId?: MissionId,
  ): TelemetryEvent {
    return this.emit({
      source: "responseCoordinator",
      severity: "warn",
      type: "response.contained",
      payload: { targetId, action },
      missionId,
    });
  }

  reportResponseRemediated(
    targetId: string,
    action: string,
    missionId?: MissionId,
  ): TelemetryEvent {
    return this.emit({
      source: "responseCoordinator",
      severity: "info",
      type: "response.remediated",
      payload: { targetId, action },
      missionId,
    });
  }

  reportResponseRecovered(
    targetId: string,
    action: string,
    approved: boolean,
    missionId?: MissionId,
  ): TelemetryEvent {
    return this.emit({
      source: "responseCoordinator",
      severity: approved ? "info" : "error",
      type: "response.recovered",
      payload: { targetId, action, approved },
      missionId,
    });
  }

  getSummary(): {
    totalEvents: number;
    bySeverity: Record<TelemetrySeverity, number>;
    byType: Record<string, number>;
    recent: TelemetryEvent[];
  } {
    const bySeverity: Record<TelemetrySeverity, number> = {
      info: 0,
      warn: 0,
      error: 0,
      critical: 0,
    };
    const byType: Record<string, number> = {};

    for (const e of this.eventHistory) {
      bySeverity[e.severity]++;
      byType[e.type] = (byType[e.type] ?? 0) + 1;
    }

    const recent = this.eventHistory.slice(-10);

    return {
      totalEvents: this.eventHistory.length,
      bySeverity,
      byType,
      recent,
    };
  }
}

export const telemetry = new TelemetryReporter();
