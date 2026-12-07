import {
  DemonId,
  DemonProcess,
  DemonStatus,
  MissionId,
  TaskId,
} from "./types";

export class DemonManager {
  private demons: Map<DemonId, DemonProcess> = new Map();
  private heartbeatIntervalMs = 30000;
  private staleThresholdMs = 90000;

  spawn(demon: Omit<DemonProcess, "heartbeatAt" | "errorCount" | "maxRetries"> & { maxRetries?: number }): DemonProcess {
    const process: DemonProcess = {
      ...demon,
      maxRetries: demon.maxRetries ?? 3,
      heartbeatAt: new Date(),
      errorCount: 0,
    };
    this.demons.set(process.id, process);
    return process;
  }

  getDemon(id: DemonId): DemonProcess | undefined {
    return this.demons.get(id);
  }

  getAllDemons(): DemonProcess[] {
    return [...this.demons.values()];
  }

  getIdleDemon(capability?: string): DemonProcess | undefined {
    const candidates = this.getAllDemons().filter(
      (d) => d.status === DemonStatus.IDLE && this.isFresh(d)
    );
    if (capability) {
      const matched = candidates.find((d) => d.capabilities.includes(capability));
      if (matched) return matched;
    }
    return candidates[0];
  }

  assignTask(demonId: DemonId, taskId: TaskId, missionId: MissionId): void {
    const demon = this.demons.get(demonId);
    if (!demon) throw new Error(`Demon ${demonId} not found`);
    if (demon.status === DemonStatus.FAILED)
      throw new Error(`Demon ${demonId} has failed`);
    demon.currentTaskId = taskId;
    if (!demon.missionIds.includes(missionId)) {
      demon.missionIds.push(missionId);
    }
    demon.status = DemonStatus.ACTIVE;
    demon.heartbeatAt = new Date();
    this.demons.set(demonId, demon);
  }

  completeTask(demonId: DemonId): void {
    const demon = this.demons.get(demonId);
    if (!demon) return;
    demon.currentTaskId = null;
    demon.status = DemonStatus.IDLE;
    demon.heartbeatAt = new Date();
    this.demons.set(demonId, demon);
  }

  recordError(demonId: DemonId): void {
    const demon = this.demons.get(demonId);
    if (!demon) return;
    demon.errorCount += 1;
    demon.heartbeatAt = new Date();
    if (demon.errorCount >= demon.maxRetries) {
      demon.status = DemonStatus.FAILED;
    }
    this.demons.set(demonId, demon);
  }

  heartbeat(demonId: DemonId): void {
    const demon = this.demons.get(demonId);
    if (!demon) return;
    demon.heartbeatAt = new Date();
    if (demon.status === DemonStatus.FAILED) {
      demon.status = DemonStatus.IDLE;
      demon.errorCount = 0;
    }
    this.demons.set(demonId, demon);
  }

  pause(demonId: DemonId): void {
    const demon = this.demons.get(demonId);
    if (!demon) return;
    demon.status = DemonStatus.PAUSED;
    this.demons.set(demonId, demon);
  }

  resume(demonId: DemonId): void {
    const demon = this.demons.get(demonId);
    if (!demon) return;
    demon.status = DemonStatus.IDLE;
    this.demons.set(demonId, demon);
  }

  refreshStaleDemons(): DemonId[] {
    const now = Date.now();
    const recovered: DemonId[] = [];
    for (const [id, demon] of this.demons) {
      if (
        demon.status !== DemonStatus.FAILED &&
        now - demon.heartbeatAt.getTime() > this.staleThresholdMs
      ) {
        demon.status = DemonStatus.IDLE;
        demon.currentTaskId = null;
        recovered.push(id);
        this.demons.set(id, demon);
      }
    }
    return recovered;
  }

  isFresh(demon: DemonProcess): boolean {
    return Date.now() - demon.heartbeatAt.getTime() <= this.staleThresholdMs;
  }

  setHeartbeatInterval(ms: number): void {
    this.heartbeatIntervalMs = ms;
  }

  setStaleThreshold(ms: number): void {
    this.staleThresholdMs = ms;
  }
}

export { DemonStatus } from './types';
