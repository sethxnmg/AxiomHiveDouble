import {
  MessageBus,
} from "./messageBus";
import { DemonManager, DemonStatus } from "./demonManager";
import { MissionCoordinator, TaskStatus } from "./missionCoordinator";
import { TelemetryReporter } from "./telemetry/telemetryReporter";
import { statusReporter } from "./statusReporter/statusDashboard";
import { DefensiveWorkflowOrchestrator } from "./defensiveWorkflow";
import type { DemonProcess, MissionObjective, Task } from "./types";

function log(...args: unknown[]): void {
  console.log("[AxiomHive]", ...args);
}

function formatReport(r: ReturnType<typeof statusReporter.generateReport>): string {
  const lines: string[] = [];
  lines.push(`  Overall: ${r.overall.toUpperCase()}`);
  lines.push(`  Demons: ${r.demonCount} total | ${r.activeDemons} active | ${r.idleDemons} idle | ${r.failedDemons} failed`);
  lines.push(`  Missions: ${r.missionCount} total | ${r.activeMissions} active | ${r.completedMissions} completed | ${r.failedMissions} failed`);
  lines.push(`  Tasks: ${r.pendingTasks} pending | ${r.runningTasks} running | ${r.completedTasks} completed | ${r.failedTasks} failed | ${r.blockedTasks} blocked`);
  lines.push(`  Telemetry: ${r.telemetryEvents} events | ${r.criticalAlerts} critical | ${r.warnings} warnings`);
  return lines.join("\n");
}

export async function runDemo(): Promise<void> {
  const bus = new MessageBus();
  bus.setMaxRetries(3);

  const demonManager = new DemonManager();
  const coordinator = new MissionCoordinator();
  const telemetry = new TelemetryReporter();

  // Real-time status reporting: subscribe to status updates and print them
  const unsubscribe = statusReporter.subscribe((report) => {
    console.log("\n[STATUS REPORT]", report.timestamp.toISOString());
    console.log(formatReport(report));
    if (report.recentEvents.length > 0) {
      console.log("  Recent events:");
      for (const e of report.recentEvents.slice(-5)) {
        console.log(`    - [${e.severity.toUpperCase()}] ${e.source}::${e.type} (${e.id})`);
      }
    }
    console.log("");
  });

  // Subscribe to telemetry events for detailed event streaming
  telemetry.subscribe((event) => {
    console.log(
      `[TELEMETRY] [${event.severity.toUpperCase()}] ${event.source}::${event.type}`,
      event.correlationId ? `corr=${event.correlationId}` : "",
      event.payload,
    );
  });

  const orchestrator = new DefensiveWorkflowOrchestrator(
    bus,
    demonManager,
    coordinator,
    telemetry,
  );

  // Start real-time status reporting (every 2 seconds)
  statusReporter.start(2000);

  log("Starting defensive surveillance mission demonstration...");

  try {
    const ctx = await orchestrator.runDefensiveSurveillanceMission();

    log("\n=== Surveillance Results ===");
    const survResults = orchestrator.getSurveillanceEngine().getAllResults();
    for (const r of survResults) {
      log(`  Target ${r.targetId}: ${r.analysis}`);
      log(`    Threats identified: ${r.threatsIdentified} | Escalation: ${r.escalationDetected} | Non-escalatory: ${r.nonEscalatoryConfirmed}`);
    }

    log("\n=== Mitigation Results ===");
    const mitResults = orchestrator.getMitigationEngine().getAllResults();
    for (const r of mitResults) {
      log(`  Target ${r.targetId}: ${r.action} | Applied: ${r.applied} | Review required: ${r.requiresReview}`);
      log(`    Reason: ${r.reason}`);
    }

    log("\n=== Mission Complete ===");
    log(`Mission: ${ctx.mission.id} - ${ctx.mission.title}`);
    log(`Demon A (${ctx.demonA.id}): ${ctx.demonA.status}`);
    log(`Demon B (${ctx.demonB.id}): ${ctx.demonB.status}`);

    // Stop status reporting
    statusReporter.stop();
    unsubscribe();

    log("\nAxiom Hive demonstration complete — non-escalatory, mission-aligned, no independent objectives.");
  } catch (err) {
    statusReporter.stop();
    unsubscribe();
    console.error("Demo failed:", err);
    process.exit(1);
  }
}

if (require.main === module) {
  runDemo().catch((err) => {
    console.error("AxiomHive fatal:", err);
    process.exit(1);
  });
}
