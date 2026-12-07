import {
  AlignmentReport,
  DemonId,
  DemonProcess,
  MissionId,
  MissionObjective,
  Task,
  TaskStatus,
} from "./types";

export class TaskAlignmentMonitor {
  private demonManager: { getAllDemons: () => DemonProcess[] };

  constructor(demonManager: { getAllDemons: () => DemonProcess[] }) {
    this.demonManager = demonManager;
  }

  checkAlignment(
    missionId: MissionId,
    mission: MissionObjective,
    tasks: Task[]
  ): AlignmentReport {
    const violations: string[] = [];
    const demonCompliance: Record<DemonId, boolean> = {};

    const allDemons = this.demonManager.getAllDemons();
    for (const demon of allDemons) {
      demonCompliance[demon.id as DemonId] = demon.status !== "failed";
    }

    let tasksAligned = 0;
    let tasksDrifted = 0;

    for (const task of tasks) {
      if (task.missionId !== missionId) {
        violations.push(`Task ${task.id} references mission ${task.missionId}, not ${missionId}`);
        tasksDrifted += 1;
        continue;
      }

      const assignedDemon = allDemons.find((d) => d.id === task.assignedDemonId);
      if (!assignedDemon) {
        violations.push(`Task ${task.id} has no assigned demon`);
        tasksDrifted += 1;
        continue;
      }

      if (!demonCompliance[assignedDemon.id as DemonId]) {
        violations.push(`Demon ${assignedDemon.id} for task ${task.id} is non-compliant`);
        tasksDrifted += 1;
        continue;
      }

      const requirementCovered = mission.requirements.some((req) =>
        task.description.toLowerCase().includes(req.toLowerCase().slice(0, 20))
      );
      if (!requirementCovered && task.status === TaskStatus.COMPLETED) {
        violations.push(`Task ${task.id} result not traceable to mission requirements`);
        tasksDrifted += 1;
        continue;
      }

      tasksAligned += 1;
    }

    const objectiveAligned = tasksDrifted === 0 && tasks.length > 0;

    return {
      missionId,
      objectiveAligned,
      tasksAligned,
      tasksDrifted,
      demonCompliance,
      violations,
      timestamp: new Date(),
    };
  }
}
