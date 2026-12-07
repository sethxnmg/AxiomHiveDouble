import {
  MissionId,
  MissionObjective,
  Task,
  TaskStatus,
  TaskId,
  MitigationApprovalRequest,
  MitigationReviewVerdict,
} from "./types";

export class MissionCoordinator {
  private missions: Map<MissionId, MissionObjective> = new Map();
  private tasks: Map<TaskId, Task> = new Map();
  private mitigationApprovalRequests: Map<string, MitigationApprovalRequest> = new Map;

  createMission(mission: Omit<MissionObjective, "status" | "createdAt" | "updatedAt">): MissionObjective {
    const now = new Date();
    const m: MissionObjective = {
      ...mission,
      status: TaskStatus.PENDING,
      createdAt: now,
      updatedAt: now,
    };
    this.missions.set(m.id, m);
    return m;
  }

  getMission(id: MissionId): MissionObjective | undefined {
    return this.missions.get(id);
  }

  getAllMissions(): MissionObjective[] {
    return [...this.missions.values()];
  }

  updateMission(id: MissionId, patch: Partial<MissionObjective>): MissionObjective | undefined {
    const mission = this.missions.get(id);
    if (!mission) return undefined;
    const updated: MissionObjective = {
      ...mission,
      ...patch,
      updatedAt: new Date(),
    };
    this.missions.set(id, updated);
    return updated;
  }

  createTask(task: Omit<Task, "status" | "createdAt" | "updatedAt">): Task {
    const mission = this.missions.get(task.missionId);
    if (!mission) throw new Error(`Mission ${task.missionId} not found`);
    const now = new Date();
    const t: Task = {
      ...task,
      status: TaskStatus.PENDING,
      createdAt: now,
      updatedAt: now,
    };
    this.tasks.set(t.id, t);
    mission.taskIds.push(t.id);
    mission.status = TaskStatus.RUNNING;
    mission.updatedAt = now;
    this.missions.set(mission.id, mission);
    return t;
  }

  getTask(id: TaskId): Task | undefined {
    return this.tasks.get(id);
  }

  getTasksForMission(missionId: MissionId): Task[] {
    return [...this.tasks.values()].filter((t) => t.missionId === missionId);
  }

  updateTaskStatus(id: TaskId, status: TaskStatus): Task | undefined {
    const task = this.tasks.get(id);
    if (!task) return undefined;
    const updated: Task = { ...task, status, updatedAt: new Date() };
    this.tasks.set(id, updated);
    return updated;
  }

  setTaskResult(id: TaskId, result: unknown): Task | undefined {
    const task = this.tasks.get(id);
    if (!task) return undefined;
    const updated: Task = { ...task, result, status: TaskStatus.COMPLETED, updatedAt: new Date() };
    this.tasks.set(id, updated);
    return updated;
  }

  setTaskError(id: TaskId, error: string): Task | undefined {
    const task = this.tasks.get(id);
    if (!task) return undefined;
    const updated: Task = { ...task, error, status: TaskStatus.FAILED, updatedAt: new Date() };
    this.tasks.set(id, updated);
    return updated;
  }

  assignDemonToMission(missionId: MissionId, demonId: string): void {
    const mission = this.missions.get(missionId);
    if (!mission) throw new Error(`Mission ${missionId} not found`);
    if (!mission.demonIds.includes(demonId)) {
      mission.demonIds.push(demonId);
      mission.updatedAt = new Date();
      this.missions.set(missionId, mission);
    }
  }

  validateTaskBelongsToMission(taskId: TaskId, missionId: MissionId): boolean {
    const task = this.tasks.get(taskId);
    return task?.missionId === missionId;
  }

  completeMission(missionId: MissionId): void {
    const mission = this.missions.get(missionId);
    if (!mission) return;
    const allTasks = this.getTasksForMission(missionId);
    if (allTasks.every((t) => t.status === TaskStatus.COMPLETED)) {
      mission.status = TaskStatus.COMPLETED;
      mission.updatedAt = new Date();
      this.missions.set(missionId, mission);
    }
  }

  /** Create a new mitigation approval request */
  createMitigationApprovalRequest(request: Omit<MitigationApprovalRequest, "id" | "requestedAt" | "status">): MitigationApprovalRequest {
    const id = `req_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
    const now = new Date();
    const m: MitigationApprovalRequest = {
      id,
      missionId: request.missionId,
      targetId: request.targetId,
      actionId: request.actionId,
      reason: request.reason,
      requestedAt: now,
      status: "pending",
    };
    this.mitigationApprovalRequests.set(id, m);
    return m;
  }

  /** Get a mitigation approval request by ID */
  getMitigationApprovalRequest(requestId: string): MitigationApprovalRequest | undefined {
    return this.mitigationApprovalRequests.get(requestId);
  }

  /** Update the status of a mitigation approval request */
  updateMitigationApprovalRequestStatus(requestId: string, status: MitigationApprovalRequest["status"]): MitigationApprovalRequest | undefined {
    const request = this.mitigationApprovalRequests.get(requestId);
    if (!request) return undefined;
    request.status = status;
    this.mitigationApprovalRequests.set(requestId, request);
    return request;
  }

  /** Get all approval requests for a mission */
  getMitigationApprovalRequestsForMission(missionId: MissionId): MitigationApprovalRequest[] {
    return [...this.mitigationApprovalRequests.values()].filter((r) => r.missionId === missionId);
  }

  /** Complete a mission and clean up approval requests */
  completeMissionWithCleanup(missionId: MissionId): void {
    this.completeMission(missionId);
    // Could optionally clean up or preserve approval requests based on requirements
  }
}

export { TaskStatus } from './types';
