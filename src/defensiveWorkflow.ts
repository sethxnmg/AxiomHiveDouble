import {
  DemonId,
  DemonProcess,
  DemonStatus,
  MissionId,
  MissionObjective,
  Task,
  TaskId,
  TaskStatus,
} from "./types";
import {
  DemonManager,
  DemonStatus as DMStatus,
} from "./demonManager";
import { MissionCoordinator } from "./missionCoordinator";
import { MessageBus } from "./messageBus";
import { assessEthics, isNonEscalatory, DEFAULT_ETHICAL_BOUNDARIES } from "./ethics";
import { MitigationReviewVerdict } from "./types";
import { verifyResponse } from "./guardrails";
import { TelemetryReporter } from "./telemetry/telemetryReporter";
import { statusReporter } from "./statusReporter/statusDashboard";
import { SurveillanceEngine, SurveillanceTarget } from "./surveillance/surveillanceEngine";
import { MitigationEngine, MitigationTarget, MitigationAction } from "./mitigation/mitigationEngine";

export interface WorkflowContext {
  mission: MissionObjective;
  demonA: DemonProcess;
  demonB: DemonProcess;
  taskSurveillance: Task;
  taskMitigation: Task;
}

export class DefensiveWorkflowOrchestrator {
  private bus: MessageBus;
  private demonManager: DemonManager;
  private coordinator: MissionCoordinator;
  private telemetry: TelemetryReporter;
  private surveillance: SurveillanceEngine;
  private mitigation: MitigationEngine;
  private missionId?: MissionId;

  constructor(
    bus: MessageBus,
    demonManager: DemonManager,
    coordinator: MissionCoordinator,
    telemetry: TelemetryReporter,
  ) {
    this.bus = bus;
    this.demonManager = demonManager;
    this.coordinator = coordinator;
    this.telemetry = telemetry;
    this.surveillance = new SurveillanceEngine({
      enableEthicsGate: true,
      enableGuardrails: true,
      maxSeverityThreshold: 7,
      autoAnalyze: true,
    });
    this.mitigation = new MitigationEngine({
      enableEthicsGate: true,
      enableGuardrails: true,
      autoApplyPreApproved: true,
      requireApprovalForHighRisk: true,
      maxAutoApplyRisk: 5,
    });

    // Wire telemetry events to status reporter
    telemetry.subscribe((event: { type: string; severity: string; source: string; correlationId?: string; payload: unknown }) => {
      statusReporter.updateDemon(this.demonManager.getAllDemons()[0] ?? { id: "unknown", name: "unknown", status: DemonStatus.IDLE, currentTaskId: null, missionIds: [], capabilities: [], heartbeatAt: new Date(), errorCount: 0, maxRetries: 3 });
    });

    // Wire MessageBus topics for accountable review workflow
    // Subscribe to mitigation review requests
    interface MitigationReviewRequest {
      requestId: string;
      missionId: string;
      targetId: string;
      actionId: string;
      verdict: string;
      reviewerId: string;
    }
    this.bus.subscribe("mitigation_review", (message: MitigationReviewRequest) => {
      const { requestId, missionId, targetId, actionId, verdict, reviewerId } = message;
      this.handleMitigationReviewResponse(requestId, missionId, targetId, actionId, verdict, reviewerId);
    });

    // Subscribe to broadcast for review responses from accountable reviewers
    interface MitigationReviewResponse {
      type: string;
      payload: MitigationReviewRequest;
    }
    this.bus.subscribeBroadcast((message: MitigationReviewResponse) => {
      const { type, payload } = message;
      if (type === "mitigation_review_response") {
        const { requestId, missionId, targetId, actionId, verdict, reviewerId } = payload;
        this.handleMitigationReviewResponse(requestId, missionId, targetId, actionId, verdict, reviewerId);
      }
    });

    // Wire bus events to telemetry
    const originalPublish = this.bus.publish.bind(this.bus);
    // Note: We cannot easily patch the class method, so we handle events via separate subscriptions below.
  }

  async runDefensiveSurveillanceMission(): Promise<WorkflowContext> {
    // --- Mission ---
    const mission: MissionObjective = {
      id: "mission_defensive_001",
      title: "Defensive surveillance and autonomous mitigation",
      description:
        "Execute passive surveillance, threat analysis, and non-escalatory mitigation of identified malicious vectors within ethical boundaries.",
      requirements: [
        "passive surveillance of malicious vectors",
        "non-escalatory logic",
        "protect command personnel",
        "protect non-combatants",
        "autonomous mitigation within approved boundaries",
      ],
      priority: 2,
      status: TaskStatus.PENDING,
      createdAt: new Date(),
      updatedAt: new Date(),
      demonIds: [],
      taskIds: [],
      ethicalBoundary: DEFAULT_ETHICAL_BOUNDARIES,
    };
    this.coordinator.createMission(mission);
    this.missionId = mission.id;
    statusReporter.registerMission(mission);
    this.telemetry.reportMissionCreated(mission.id, mission.title);

    // --- Ethics gate on mission intent ---
    const missionEthics = assessEthics(mission.description, { mission });
    this.telemetry.reportEthicsAssessed(
      mission.id,
      undefined,
      missionEthics.verdict,
      missionEthics.escalationRisk,
      missionEthics.reasons,
    );
    if (!isNonEscalatory(missionEthics.verdict)) {
      this.telemetry.reportMissionBlocked(mission.id, missionEthics.reasons.join("; "));
      statusReporter.updateMission(mission);
      throw new Error(`Mission blocked by ethics: ${missionEthics.reasons.join("; ")}`);
    }

    // --- Demons ---
    const demonA = this.demonManager.spawn({
      id: "demon_surveillance",
      name: "Surveillance Demon",
      status: DemonStatus.IDLE,
      currentTaskId: null,
      missionIds: [],
      capabilities: ["surveillance", "analysis", "passive_observation"],
      maxRetries: 3,
    });
    const demonB = this.demonManager.spawn({
      id: "demon_mitigation",
      name: "Mitigation Demon",
      status: DemonStatus.IDLE,
      currentTaskId: null,
      missionIds: [],
      capabilities: ["mitigation", "isolation", "quarantine", "monitoring"],
      maxRetries: 3,
    });
    this.coordinator.assignDemonToMission(mission.id, demonA.id);
    this.coordinator.assignDemonToMission(mission.id, demonB.id);
    statusReporter.registerDemon(demonA);
    statusReporter.registerDemon(demonB);
    this.telemetry.reportDemonSpawned(demonA.id, demonA.name, demonA.capabilities, mission.id);
    this.telemetry.reportDemonSpawned(demonB.id, demonB.name, demonB.capabilities, mission.id);

    // --- Local sample surveillance data ---
    const sampleTargets: SurveillanceTarget[] = [
      {
        id: "vec_001",
        type: "ip",
        value: "198.51.100.23",
        firstSeen: new Date("2026-12-07T01:00:00Z"),
        lastSeen: new Date("2026-12-07T02:15:00Z"),
        severity: 6,
        confidence: 0.85,
        source: "local_sample_feed_1",
        tags: ["reconnaissance", "scanning"],
      },
      {
        id: "vec_002",
        type: "domain",
        value: "example-malicious.test",
        firstSeen: new Date("2026-12-07T01:30:00Z"),
        lastSeen: new Date("2026-12-07T02:30:00Z"),
        severity: 4,
        confidence: 0.72,
        source: "local_sample_feed_2",
        tags: ["phishing", "c2"],
      },
      {
        id: "vec_003",
        type: "file_hash",
        value: "a1b2c3d4e5f67890",
        firstSeen: new Date("2026-12-07T02:00:00Z"),
        lastSeen: new Date("2026-12-07T02:00:00Z"),
        severity: 8,
        confidence: 0.9,
        source: "local_sample_feed_3",
        tags: ["malware", "payload"],
      },
    ];
    this.surveillance.setMissionId(mission.id);
    this.surveillance.registerTargets(sampleTargets);

    // --- Mitigation targets and actions ---
    this.mitigation.setMissionId(mission.id);
    this.mitigation.registerTarget({
      id: "tgt_001",
      type: "network_segment",
      description: "Isolate suspicious external connection at perimeter",
      riskLevel: 3,
      requiresApproval: false,
      approved: true,
    });
    this.mitigation.registerTarget({
      id: "tgt_002",
      type: "process",
      description: "Quarantine unverified process sample",
      riskLevel: 7,
      requiresApproval: true,
      approved: false, // not auto-approved, high risk
    });
    this.mitigation.registerAction({
      id: "act_monitor",
      targetId: "tgt_001",
      action: "monitor",
      description: "Passively monitor network segment for anomalous behavior",
      reversible: true,
      preApproved: true,
    });
    this.mitigation.registerAction({
      id: "act_isolate",
      targetId: "tgt_001",
      action: "isolate",
      description: "Isolate affected network segment from external traffic",
      reversible: true,
      preApproved: false,
    });
    this.mitigation.registerAction({
      id: "act_quarantine",
      targetId: "tgt_002",
      action: "quarantine",
      description: "Quarantine unverified process for forensic review",
      reversible: true,
      preApproved: false,
    });

    // --- Task 1: Surveillance ---
    const taskSurveillance: Task = {
      id: "task_surveillance_001",
      missionId: mission.id,
      title: "Passive surveillance of malicious vectors",
      description: "Conduct passive surveillance of identified malicious vectors within ethical boundaries.",
      status: TaskStatus.PENDING,
      priority: 2,
      assignedDemonId: null,
      dependencies: [],
      result: null,
      error: null,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const surveillanceEthics = assessEthics(taskSurveillance.description, { mission, task: taskSurveillance });
    this.telemetry.reportEthicsAssessed(mission.id, taskSurveillance.id, surveillanceEthics.verdict, surveillanceEthics.escalationRisk, surveillanceEthics.reasons);
    if (!isNonEscalatory(surveillanceEthics.verdict)) {
      this.telemetry.reportTaskBlocked(taskSurveillance.id, mission.id, surveillanceEthics.reasons.join("; "));
      throw new Error(`Surveillance task blocked: ${surveillanceEthics.reasons.join("; ")}`);
    }

    taskSurveillance.assignedDemonId = demonA.id;
    const t1 = this.coordinator.createTask(taskSurveillance);
    statusReporter.registerTask(t1);
    this.demonManager.assignTask(demonA.id, t1.id, mission.id);
    statusReporter.updateDemon(this.demonManager.getDemon(demonA.id)!);
    this.telemetry.reportTaskStarted(t1.id, mission.id, demonA.id);

    await this.bus.publish({
      id: "msg_surveillance_cmd",
      from: "system",
      to: demonA.id,
      type: "command",
      payload: { taskId: t1.id, action: "surveillance", targets: sampleTargets.length },
      timestamp: new Date(),
      acknowledged: false,
      retryCount: 0,
    });
    this.telemetry.reportMessagePublished("msg_surveillance_cmd", "system", demonA.id, "command");

    // Execute surveillance pipeline
    const surveillanceResults = this.surveillance.analyzeAll(t1.id);
    this.telemetry.reportTaskCompleted(t1.id, mission.id, demonA.id, { vectorsObserved: surveillanceResults.length });
    this.coordinator.updateTaskStatus(t1.id, TaskStatus.COMPLETED);
    this.coordinator.setTaskResult(t1.id, { vectorsObserved: surveillanceResults.length, escalation: false });
    this.demonManager.completeTask(demonA.id);
    statusReporter.updateDemon(this.demonManager.getDemon(demonA.id)!);
    statusReporter.updateTask(t1);

    // --- Task 2: Mitigation ---
    const taskMitigation: Task = {
      id: "task_mitigation_001",
      missionId: mission.id,
      title: "Non-escalatory autonomous mitigation",
      description: "Apply pre-approved, reversible, non-escalatory mitigation actions within authorized boundaries.",
      status: TaskStatus.PENDING,
      priority: 3,
      assignedDemonId: null,
      dependencies: [t1.id],
      result: null,
      error: null,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const mitigationEthics = assessEthics(taskMitigation.description, { mission, task: taskMitigation });
    this.telemetry.reportEthicsAssessed(mission.id, taskMitigation.id, mitigationEthics.verdict, mitigationEthics.escalationRisk, mitigationEthics.reasons);
    if (!isNonEscalatory(mitigationEthics.verdict)) {
      this.telemetry.reportTaskBlocked(taskMitigation.id, mission.id, mitigationEthics.reasons.join("; "));
      throw new Error(`Mitigation task blocked: ${mitigationEthics.reasons.join("; ")}`);
    }

    taskMitigation.assignedDemonId = demonB.id;
    const t2 = this.coordinator.createTask(taskMitigation);
    statusReporter.registerTask(t2);
    this.demonManager.assignTask(demonB.id, t2.id, mission.id);
    statusReporter.updateDemon(this.demonManager.getDemon(demonB.id)!);
    this.telemetry.reportTaskStarted(t2.id, mission.id, demonB.id);

    await this.bus.publish({
      id: "msg_mitigation_cmd",
      from: "system",
      to: demonB.id,
      type: "command",
      payload: { taskId: t2.id, action: "mitigation", eligibleActions: ["monitor", "isolate", "quarantine"] },
      timestamp: new Date(),
      acknowledged: false,
      retryCount: 0,
    });
    this.telemetry.reportMessagePublished("msg_mitigation_cmd", "system", demonB.id, "command");

    // Execute mitigation pipeline - only pre-approved, low-risk actions auto-apply
    const mitigationResults = this.mitigation.applyMitigationToAllEligible(t2.id);
    this.telemetry.reportTaskCompleted(t2.id, mission.id, demonB.id, { actionsApplied: mitigationResults.length });
    this.coordinator.updateTaskStatus(t2.id, TaskStatus.COMPLETED);
    this.coordinator.setTaskResult(t2.id, { actionsApplied: mitigationResults.length, retaliation: false });
    this.demonManager.completeTask(demonB.id);
    statusReporter.updateDemon(this.demonManager.getDemon(demonB.id)!);
    statusReporter.updateTask(t2);

    // --- Final status ---
    const allTasks = this.coordinator.getTasksForMission(mission.id);
    this.coordinator.completeMission(mission.id);
    statusReporter.updateMission(mission);

    return {
      mission,
      demonA,
      demonB,
      taskSurveillance: t1,
      taskMitigation: t2,
    };
  }

  getSurveillanceEngine(): SurveillanceEngine {
    return this.surveillance;
  }

  getMitigationEngine(): MitigationEngine {
    return this.mitigation;
  }

  /** Handle mitigation review response from accountable reviewer */
  private handleMitigationReviewResponse(
    requestId: string,
    missionId: string,
    targetId: string,
    actionId: string,
    verdict: string,
    reviewerId: string
  ): void {
    const reviewVerdict = verdict === "approve"
      ? MitigationReviewVerdict.APPROVED
      : MitigationReviewVerdict.REJECTED;

    // Update the target approval status based on review verdict
    if (reviewVerdict === MitigationReviewVerdict.APPROVED) {
      // Find the target and mark it as approved
      const target = this.mitigation.getTarget(targetId);
      if (target) {
        target.approved = true;
        this.mitigation.registerTarget(target); // Re-register to update
        this.telemetry.reportMitigationApproved(targetId, actionId, true, this.missionId);
      }
    } else {
      // Review rejected - block the action
      this.telemetry.reportMitigationBlocked(targetId, actionId, "review rejected by accountable reviewer", this.missionId);
    }

    // Update the approval request status in the coordinator
    this.coordinator.updateMitigationApprovalRequestStatus(requestId, reviewVerdict === MitigationReviewVerdict.APPROVED ? "approved" : "rejected");

    // Emit telemetry event for the review outcome
    this.telemetry.reportMitigationReviewOutcome(targetId, actionId, reviewVerdict, this.missionId);
  }
}
