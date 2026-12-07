import {
  MissionId,
  MissionObjective,
  Priority,
  Task,
  TaskStatus,
  TaskId,
} from "./types";

export class MissionCoordinator {
  private missions: Map<MissionId, MissionObjective> = new Map();
  private tasks: Map<TaskId, Task> = new Map();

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
}

export { TaskStatus } from './types';
