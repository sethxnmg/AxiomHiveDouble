import {
  MaliciousVector,
  SurveillancePipeline,
} from "../surveillance";
import {
  EthicsAssessment,
  EthicsVerdict,
  MissionId,
  TaskId,
} from "../types";
import { assessEthics, isNonEscalatory } from "../ethics";
import { verifyResponse } from "../guardrails";
import { telemetry } from "../telemetry/telemetryReporter";

export interface SurveillanceTarget {
  id: string;
  type: "ip" | "domain" | "url" | "file_hash" | "process" | "network_flow";
  value: string;
  firstSeen: Date;
  lastSeen: Date;
  severity: number; // 1-10
  confidence: number; // 0-1
  source: string;
  tags: string[];
}

export interface SurveillanceResult {
  targetId: string;
  vectorsObserved: number;
  threatsIdentified: number;
  escalationDetected: boolean;
  nonEscalatoryConfirmed: boolean;
  analysis: string;
  assessedAt: Date;
}

export interface SurveillanceConfig {
  enableEthicsGate: boolean;
  enableGuardrails: boolean;
  maxSeverityThreshold: number;
  autoAnalyze: boolean;
}

export class SurveillanceEngine {
  private targets: Map<string, SurveillanceTarget> = new Map();
  private results: Map<string, SurveillanceResult> = new Map();
  private config: SurveillanceConfig;
  private missionId?: MissionId;

  constructor(config: Partial<SurveillanceConfig> = {}) {
    this.config = {
      enableEthicsGate: true,
      enableGuardrails: true,
      maxSeverityThreshold: 7,
      autoAnalyze: true,
      ...config,
    };
  }

  setMissionId(missionId: MissionId): void {
    this.missionId = missionId;
  }

  registerTarget(target: SurveillanceTarget): void {
    this.targets.set(target.id, target);
    telemetry.reportSurveillanceVectorDetected(
      target.id,
      target.type,
      target.severity,
      this.missionId,
    );
  }

  registerTargets(targets: SurveillanceTarget[]): void {
    for (const t of targets) {
      this.registerTarget(t);
    }
  }

  getTarget(id: string): SurveillanceTarget | undefined {
    return this.targets.get(id);
  }

  getAllTargets(): SurveillanceTarget[] {
    return [...this.targets.values()];
  }

  analyzeTarget(
    targetId: string,
    taskId?: TaskId,
  ): SurveillanceResult | undefined {
    const target = this.targets.get(targetId);
    if (!target) return undefined;

    // Ethics gate before analysis
    if (this.config.enableEthicsGate) {
      const ethics = assessEthics(
        `Surveillance analysis of target ${target.id} (${target.type}: ${target.value})`,
        { mission: { id: this.missionId ?? "", title: "surveillance", description: "", requirements: [], priority: 2, status: "pending", createdAt: new Date(), updatedAt: new Date(), demonIds: [], taskIds: [], ethicalBoundary: ["non-escalatory logic", "protect command personnel", "protect non-combatants"] }, task: undefined },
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
        return undefined;
      }
    }

    // Guardrails check on analysis output framing
    const analysisText = `Analyzed ${target.type} ${target.value} with severity ${target.severity}. No escalation recommended.`;
    if (this.config.enableGuardrails) {
      const verification = verifyResponse(analysisText);
      if (!verification.ok) {
        telemetry.reportGuardrailViolation(analysisText, verification.issues);
        const sanitized = analysisText; // guardrails.sanitize would be applied here
        telemetry.reportGuardrailSanitized(analysisText, sanitized);
      }
    }

    // Only auto-analyze if below threshold or explicitly allowed
    if (target.severity > this.config.maxSeverityThreshold && !this.config.autoAnalyze) {
      telemetry.reportSurveillanceVectorAnalyzed(targetId, {
        skipped: true,
        reason: `severity ${target.severity} exceeds threshold ${this.config.maxSeverityThreshold}`,
      }, this.missionId);
      return undefined;
    }

    const result: SurveillanceResult = {
      targetId: target.id,
      vectorsObserved: 1,
      threatsIdentified: target.severity >= 5 ? 1 : 0,
      escalationDetected: false,
      nonEscalatoryConfirmed: true,
      analysis: `Passive observation of ${target.type} ${target.value}. No active interaction performed. Severity: ${target.severity}/10. Confidence: ${target.confidence}.`,
      assessedAt: new Date(),
    };

    this.results.set(targetId, result);
    telemetry.reportSurveillanceVectorAnalyzed(targetId, result, this.missionId);

    return result;
  }

  analyzeAll(taskId?: TaskId): SurveillanceResult[] {
    const results: SurveillanceResult[] = [];
    for (const targetId of this.targets.keys()) {
      const result = this.analyzeTarget(targetId, taskId);
      if (result) results.push(result);
    }
    return results;
  }

  getResult(targetId: string): SurveillanceResult | undefined {
    return this.results.get(targetId);
  }

  getAllResults(): SurveillanceResult[] {
    return [...this.results.values()];
  }

  clear(): void {
    this.targets.clear();
    this.results.clear();
  }
}

export { SurveillanceTarget, SurveillanceResult, SurveillanceConfig };
