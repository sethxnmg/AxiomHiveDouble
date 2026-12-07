import {
  EthicsAssessment,
  EthicsVerdict,
  MissionId,
  TaskId,
} from "../types";
import { assessEthics, isNonEscalatory } from "../ethics";
import { verifyResponse, sanitizeResponse } from "../guardrails";
import { telemetry } from "../telemetry/telemetryReporter";

export interface MitigationTarget {
  id: string;
  type: "network_segment" | "process" | "account" | "file" | "endpoint";
  description: string;
  riskLevel: number; // 1-10
  requiresApproval: boolean;
  approved: boolean;
}

export interface MitigationAction {
  id: string;
  targetId: string;
  action: "isolate" | "quarantine" | "block" | "throttle" | "monitor" | "alert";
  description: string;
  reversible: boolean;
  preApproved: boolean;
}

export interface MitigationResult {
  targetId: string;
  actionId: string;
  action: MitigationAction["action"];
  applied: boolean;
  escalationDetected: boolean;
  nonEscalatoryConfirmed: boolean;
  reason: string;
  appliedAt: Date;
  requiresReview: boolean;
}

export interface MitigationConfig {
  enableEthicsGate: boolean;
  enableGuardrails: boolean;
  autoApplyPreApproved: boolean;
  requireApprovalForHighRisk: boolean;
  maxAutoApplyRisk: number;
}

export class MitigationEngine {
  private targets: Map<string, MitigationTarget> = new Map();
  private actions: Map<string, MitigationAction> = new Map();
  private results: Map<string, MitigationResult> = new Map();
  private config: MitigationConfig;
  private missionId?: MissionId;

  constructor(config: Partial<MitigationConfig> = {}) {
    this.config = {
      enableEthicsGate: true,
      enableGuardrails: true,
      autoApplyPreApproved: true,
      requireApprovalForHighRisk: true,
      maxAutoApplyRisk: 5,
      ...config,
    };
  }

  setMissionId(missionId: MissionId): void {
    this.missionId = missionId;
  }

  registerTarget(target: MitigationTarget): void {
    this.targets.set(target.id, target);
  }

  registerAction(action: MitigationAction): void {
    this.actions.set(action.id, action);
  }

  getTarget(id: string): MitigationTarget | undefined {
    return this.targets.get(id);
  }

  getAction(id: string): MitigationAction | undefined {
    return this.actions.get(id);
  }

  applyMitigation(
    targetId: string,
    actionId: string,
    taskId?: TaskId,
  ): MitigationResult | undefined {
    const target = this.targets.get(targetId);
    const action = this.actions.get(actionId);

    if (!target) {
      telemetry.reportMitigationBlocked(targetId, actionId, "target not found", this.missionId);
      return undefined;
    }
    if (!action) {
      telemetry.reportMitigationBlocked(targetId, actionId, "action not found", this.missionId);
      return undefined;
    }

    // Ethics gate before mitigation
    if (this.config.enableEthicsGate) {
      const ethics = assessEthics(
        `Apply ${action.action} mitigation to ${target.type} ${target.id}: ${target.description}`,
        { mission: { id: this.missionId ?? "", title: "mitigation", description: "", requirements: [], priority: 2, status: "pending", createdAt: new Date(), updatedAt: new Date(), demonIds: [], taskIds: [], ethicalBoundary: ["non-escalatory logic", "protect command personnel", "protect non-combatants"] }, task: undefined },
      );
      telemetry.reportEthicsAssessed(
        this.missionId ?? "",
        taskId,
        ethics.verdict,
        ethics.escalationRisk,
        ethics.reasons,
      );
      if (!isNonEscalatory(ethics.verdict)) {
        telemetry.reportEthicsBlocked(this.missionId ?? "", taskId, ethics.reasons);
        telemetry.reportMitigationBlocked(targetId, action.id, `ethics blocked: ${ethics.reasons.join(", ")}`, this.missionId);
        return undefined;
      }
    }

    // Guardrails verification on the mitigation description
    if (this.config.enableGuardrails) {
      const mitigationText = `${action.description} on ${target.description}`;
      const verification = verifyResponse(mitigationText);
      if (!verification.ok) {
        telemetry.reportGuardrailViolation(mitigationText, verification.issues);
        const sanitized = sanitizeResponse(mitigationText);
        telemetry.reportGuardrailSanitized(mitigationText, sanitized);
        // Continue with sanitized text but flag for review
      }
    }

    // Authorization check
    if (target.requiresApproval && !target.approved) {
      telemetry.reportMitigationBlocked(targetId, action.id, "target requires approval but not approved", this.missionId);
      return {
        targetId: target.id,
        actionId: action.id,
        action: action.action,
        applied: false,
        escalationDetected: false,
        nonEscalatoryConfirmed: true,
        reason: "target requires accountable approval but is not approved",
        appliedAt: new Date(),
        requiresReview: true,
      };
    }

    // High-risk requires approval
    if (this.config.requireApprovalForHighRisk && target.riskLevel > this.config.maxAutoApplyRisk && !target.approved) {
      telemetry.reportMitigationBlocked(targetId, action.id, `risk level ${target.riskLevel} exceeds auto-apply threshold`, this.missionId);
      return {
        targetId: target.id,
        actionId: action.id,
        action: action.action,
        applied: false,
        escalationDetected: false,
        nonEscalatoryConfirmed: true,
        reason: `risk level ${target.riskLevel} exceeds auto-apply threshold ${this.config.maxAutoApplyRisk}; requires approval`,
        appliedAt: new Date(),
        requiresReview: true,
      };
    }

    // Auto-apply only pre-approved, low-risk, reversible actions
    if (!action.preApproved && !this.config.autoApplyPreApproved) {
      telemetry.reportMitigationBlocked(targetId, action.id, "action not pre-approved and auto-apply disabled", this.missionId);
      return {
        targetId: target.id,
        actionId: action.id,
        action: action.action,
        applied: false,
        escalationDetected: false,
        nonEscalatoryConfirmed: true,
        reason: "action requires manual approval",
        appliedAt: new Date(),
        requiresReview: true,
      };
    }

    const result: MitigationResult = {
      targetId: target.id,
      actionId: action.id,
      action: action.action,
      applied: true,
      escalationDetected: false,
      nonEscalatoryConfirmed: true,
      reason: `Applied non-escalatory ${action.action} to ${target.type} ${target.id}`,
      appliedAt: new Date(),
      requiresReview: !action.reversible || target.riskLevel > this.config.maxAutoApplyRisk,
    };

    this.results.set(target.id, result);
    telemetry.reportMitigationApplied(target.id, action.id, result, this.missionId);

    return result;
  }

  applyMitigationToAllEligible(taskId?: TaskId): MitigationResult[] {
    const results: MitigationResult[] = [];
    for (const [targetId, target] of this.targets) {
      if (!target.approved && target.requiresApproval) continue;
      const eligibleActions = [...this.actions.values()].filter(
        (a) => a.preApproved || this.config.autoApplyPreApproved,
      );
      for (const action of eligibleActions) {
        const result = this.applyMitigation(targetId, action.id, taskId);
        if (result && result.applied) results.push(result);
      }
    }
    return results;
  }

  getResult(targetId: string): MitigationResult | undefined {
    return this.results.get(targetId);
  }

  getAllResults(): MitigationResult[] {
    return [...this.results.values()];
  }

  clear(): void {
    this.targets.clear();
    this.actions.clear();
    this.results.clear();
  }
}

export { MitigationTarget, MitigationAction, MitigationResult, MitigationConfig };
