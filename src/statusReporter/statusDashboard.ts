import {
  DemonProcess,
  DemonStatus,
  MissionObjective,
  Task,
  TaskStatus,
} from "../types";
import { telemetry } from "../telemetry/telemetryReporter";

export interface SystemSnapshot {
  timestamp: Date;
  demons: DemonProcess[];
  missions: MissionObjective[];
  tasks: Task[];
  telemetrySummary: ReturnType<typeof telemetry.getSummary>;
  health: "healthy" | "degraded" | "critical";
}

export interface StatusReport {
  timestamp: Date;
  overall: "healthy" | "degraded" | "critical";
  demonCount: number;
  activeDemons: number;
  failedDemons: number;
  idleDemons: number;
  missionCount: number;
  activeMissions: number;
  completedMissions: number;
  failedMissions: number;
  pendingTasks: number;
  runningTasks: number;
  completedTasks: number;
  failedTasks: number;
  blockedTasks: number;
  telemetryEvents: number;
  criticalAlerts: number;
  warnings: number;
  recentEvents: Array<{
    id: string;
    timestamp: Date;
    type: string;
    severity: string;
    source: string;
  }>;
}

export class StatusReporter {
  private demons: Map<string, DemonProcess> = new Map();
  private missions: Map<string, MissionObjective> = new Map();
  private tasks: Map<string, Task> = new Map();
  private subscribers: Set<(report: StatusReport) => void> = new Set();
  private reportingIntervalMs = 5000;
  private timer: NodeJS.Timeout | null = null;
  private running = false;

  registerDemon(demon: DemonProcess): void {
    this.demons.set(demon.id, demon);
  }

  unregisterDemon(id: string): void {
    this.demons.delete(id);
  }

  updateDemon(demon: DemonProcess): void {
    this.demons.set(demon.id, demon);
  }

  registerMission(mission: MissionObjective): void {
    this.missions.set(mission.id, mission);
  }

  updateMission(mission: MissionObjective): void {
    this.missions.set(mission.id, mission);
  }

  registerTask(task: Task): void {
    this.tasks.set(task.id, task);
  }

  updateTask(task: Task): void {
    this.tasks.set(task.id, task);
  }

  subscribe(handler: (report: StatusReport) => void): () => void {
    this.subscribers.add(handler);
    return () => {
      this.subscribers.delete(handler);
    };
  }

  start(intervalMs?: number): void {
    if (intervalMs) this.reportingIntervalMs = intervalMs;
    this.running = true;
    this.timer = setInterval(() => {
      this.generateAndPublish();
    }, this.reportingIntervalMs);
    // Generate an immediate report
    this.generateAndPublish();
  }

  stop(): void {
    this.running = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  generateReport(): StatusReport {
    const demons = [...this.demons.values()];
    const missions = [...this.missions.values()];
    const tasks = [...this.tasks.values()];
    const summary = telemetry.getSummary();

    const activeDemons = demons.filter((d) => d.status === DemonStatus.ACTIVE).length;
    const failedDemons = demons.filter((d) => d.status === DemonStatus.FAILED).length;
    const idleDemons = demons.filter((d) => d.status === DemonStatus.IDLE).length;

    const activeMissions = missions.filter((m) => m.status === TaskStatus.RUNNING).length;
    const completedMissions = missions.filter((m) => m.status === TaskStatus.COMPLETED).length;
    const failedMissions = missions.filter((m) => m.status === TaskStatus.FAILED).length;

    const pendingTasks = tasks.filter((t) => t.status === TaskStatus.PENDING).length;
    const runningTasks = tasks.filter((t) => t.status === TaskStatus.RUNNING).length;
    const completedTasks = tasks.filter((t) => t.status === TaskStatus.COMPLETED).length;
    const failedTasks = tasks.filter((t) => t.status === TaskStatus.FAILED).length;
    const blockedTasks = tasks.filter((t) => t.status === TaskStatus.BLOCKED).length;

    const criticalAlerts = summary.bySeverity.critical;
    const warnings = summary.bySeverity.warn;

    let overall: "healthy" | "degraded" | "critical" = "healthy";
    if (failedDemons > 0 || criticalAlerts > 0) overall = "critical";
    else if (failedTasks > 0 || blockedTasks > 0 || warnings > 0) overall = "degraded";

    const report: StatusReport = {
      timestamp: new Date(),
      overall,
      demonCount: demons.length,
      activeDemons,
      failedDemons,
      idleDemons,
      missionCount: missions.length,
      activeMissions,
      completedMissions,
      failedMissions,
      pendingTasks,
      runningTasks,
      completedTasks,
      failedTasks,
      blockedTasks,
      telemetryEvents: summary.totalEvents,
      criticalAlerts,
      warnings,
      recentEvents: summary.recent.map((e) => ({
        id: e.id,
        timestamp: e.timestamp,
        type: e.type,
        severity: e.severity,
        source: e.source,
      })),
    };

    return report;
  }

  private generateAndPublish(): void {
    const report = this.generateReport();
    for (const handler of this.subscribers) {
      try {
        handler(report);
      } catch {
        // Subscriber errors must not break reporting
      }
    }
  }

  getSnapshot(): SystemSnapshot {
    const report = this.generateReport();
    return {
      timestamp: report.timestamp,
      demons: [...this.demons.values()],
      missions: [...this.missions.values()],
      tasks: [...this.tasks.values()],
      telemetrySummary: telemetry.getSummary(),
      health: report.overall,
    };
  }

  isRunning(): boolean {
    return this.running;
  }
}

export const statusReporter = new StatusReporter();
