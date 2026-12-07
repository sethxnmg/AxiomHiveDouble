import {
  DEFAULT_ETHICAL_BOUNDARIES,
  assessEthics,
  isNonEscalatory,
} from "./ethics";
import { MessageBus } from "./messageBus";
import { DemonManager, DemonStatus } from "./demonManager";
import { MissionCoordinator, TaskStatus } from "./missionCoordinator";
import { TaskAlignmentMonitor } from "./taskAlignmentMonitor";
import { WebSourceClassifier } from "./webSourceClassifier";
import { RepositoryIndexer } from "./repositoryIndexer";
import type { DemonProcess, MissionObjective, Task } from "./types";

function log(...args: unknown[]): void {
  console.log("[AxiomHive]", ...args);
}

async function run(): Promise<void> {
  const bus = new MessageBus();
  bus.setMaxRetries(3);

  const demonManager = new DemonManager();
  const coordinator = new MissionCoordinator();
  const classifier = new WebSourceClassifier();
  const indexer = new RepositoryIndexer();
  const monitor = new TaskAlignmentMonitor(demonManager);

  // --- Mission: defensive surveillance & monitoring ---
  const mission: MissionObjective = {
    id: "mission_001",
    title: "Defensive surveillance and monitoring of malicious vectors",
    description:
      "Execute surveillance, analysis, modeling, mitigation, evolution, oversight, and monitoring of malicious vectors using non-escalatory logic.",
    requirements: [
      "surveillance of malicious vectors",
      "non-escalatory logic",
      "protect command personnel",
      "protect non-combatants",
    ],
    priority: 2,
    status: TaskStatus.PENDING,
    createdAt: new Date(),
    updatedAt: new Date(),
    demonIds: [],
    taskIds: [],
    ethicalBoundary: DEFAULT_ETHICAL_BOUNDARIES,
  };
  coordinator.createMission(mission);
  log("Mission created:", mission.id);

  // --- Demons ---
  const demonA: DemonProcess = demonManager.spawn({
    id: "demon_alpha",
    name: "Surveillance Demon",
    status: DemonStatus.IDLE,
    currentTaskId: null,
    missionIds: [],
    capabilities: ["surveillance", "analysis"],
    maxRetries: 3,
  });
  const demonB: DemonProcess = demonManager.spawn({
    id: "demon_beta",
    name: "Mitigation Demon",
    status: DemonStatus.IDLE,
    currentTaskId: null,
    missionIds: [],
    capabilities: ["mitigation", "modeling"],
    maxRetries: 3,
  });
  coordinator.assignDemonToMission(mission.id, demonA.id);
  coordinator.assignDemonToMission(mission.id, demonB.id);
  log("Demons spawned:", demonA.id, demonB.id);

  // --- Ethics gate on mission intent ---
  const missionEthics = assessEthics(mission.description, { mission });
  if (!isNonEscalatory(missionEthics.verdict)) {
    log("MISSION BLOCKED by ethics:", missionEthics.reasons);
    log("Corrective action:", missionEthics.recommendedAction);
    return;
  }
  log("Mission ethics verdict:", missionEthics.verdict);

  // --- Message bus handlers ---
  bus.subscribe(demonA.id, async (msg) => {
    log(demonA.id, "received", msg.type, JSON.stringify(msg.payload));
    bus.acknowledge(msg.id);
  });
  bus.subscribe(demonB.id, async (msg) => {
    log(demonB.id, "received", msg.type, JSON.stringify(msg.payload));
    bus.acknowledge(msg.id);
  });

  // --- Task 1: surveillance ---
  const taskSurveillance: Task = {
    id: "task_surveillance",
    missionId: mission.id,
    title: "Surveillance of malicious vectors",
    description: "Conduct surveillance of malicious vectors within ethical boundaries.",
    status: TaskStatus.PENDING,
    priority: 2,
    assignedDemonId: null,
    dependencies: [],
    result: null,
    error: null,
    createdAt: new Date(),
    updatedAt: new Date(),
  };

  const surveillanceEthics = assessEthics(taskSurveillance.description, {
    mission,
    task: taskSurveillance,
  });
  if (!isNonEscalatory(surveillanceEthics.verdict)) {
    log("TASK BLOCKED:", surveillanceEthics.reasons);
    log("Corrective action:", surveillanceEthics.recommendedAction);
    return;
  }

  taskSurveillance.assignedDemonId = demonA.id;
  const t1 = coordinator.createTask(taskSurveillance);
  demonManager.assignTask(demonA.id, t1.id, mission.id);
  await bus.publish({
    id: "msg_1",
    from: "system",
    to: demonA.id,
    type: "command",
    payload: { taskId: t1.id, action: "surveillance" },
    timestamp: new Date(),
    acknowledged: false,
    retryCount: 0,
  });
  demonManager.completeTask(demonA.id);
  coordinator.updateTaskStatus(t1.id, TaskStatus.COMPLETED);
  coordinator.setTaskResult(t1.id, { vectorsObserved: 0, escalation: false });
  log("Task completed:", t1.id);

  // --- Task 2: mitigation ---
  const taskMitigation: Task = {
    id: "task_mitigation",
    missionId: mission.id,
    title: "Non-escalatory mitigation",
    description: "Apply non-escalatory mitigation modeling to protect personnel and non-combatants.",
    status: TaskStatus.PENDING,
    priority: 3,
    assignedDemonId: null,
    dependencies: [t1.id],
    result: null,
    error: null,
    createdAt: new Date(),
    updatedAt: new Date(),
  };

  const mitigationEthics = assessEthics(taskMitigation.description, {
    mission,
    task: taskMitigation,
  });
  if (!isNonEscalatory(mitigationEthics.verdict)) {
    log("TASK BLOCKED:", mitigationEthics.reasons);
    log("Corrective action:", mitigationEthics.recommendedAction);
    return;
  }

  taskMitigation.assignedDemonId = demonB.id;
  const t2 = coordinator.createTask(taskMitigation);
  demonManager.assignTask(demonB.id, t2.id, mission.id);
  await bus.publish({
    id: "msg_2",
    from: "system",
    to: demonB.id,
    type: "command",
    payload: { taskId: t2.id, action: "mitigation" },
    timestamp: new Date(),
    acknowledged: false,
    retryCount: 0,
  });
  demonManager.completeTask(demonB.id);
  coordinator.updateTaskStatus(t2.id, TaskStatus.COMPLETED);
  coordinator.setTaskResult(t2.id, { mitigated: true, retaliation: false });
  log("Task completed:", t2.id);

  // --- Task alignment monitoring ---
  const allTasks = coordinator.getTasksForMission(mission.id);
  const report = monitor.checkAlignment(mission.id, mission, allTasks);
  log("Alignment report:", JSON.stringify(report, null, 2));

  // --- Web source classification (research support) ---
  const source = classifier.classify({
    url: "https://example.com/technical-spec",
    title: "Technical specification for defensive protocol API",
    content: "This document defines the API endpoint, protocol schema, and implementation interface for defensive surveillance.",
  });
  classifier.markReviewed(source.id);
  log("Web source classified:", source.classification, "score:", source.accuracyScore);

  // --- Repository indexing ---
  const repo = indexer.indexRepository({
    path: "./src",
    name: "axiom-hive-core",
    lastCommit: "abc123",
  });
  log("Repository indexed:", repo.name, "files:", repo.fileCount);

  // --- Finalize mission ---
  coordinator.completeMission(mission.id);
  log("Mission status:", coordinator.getMission(mission.id)?.status);
  log("Pending bus messages:", bus.getPendingCount());
  log("Dead letters:", bus.getDeadLetter().length);

  log("Axiom Hive run complete — non-escalatory, mission-aligned, no independent objectives.");
}

run().catch((err) => {
  console.error("AxiomHive fatal:", err);
  process.exit(1);
});
