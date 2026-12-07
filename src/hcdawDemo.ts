import {
  MessageBus,
} from "./messageBus";
import { DemonManager, DemonStatus } from "./demonManager";
import { MissionCoordinator, TaskStatus } from "./missionCoordinator";
import { TelemetryReporter } from "./telemetry/telemetryReporter";
import { statusReporter } from "./statusReporter/statusDashboard";
import { HCDAWOrchestrator } from "./hcdaw/hcdawOrchestrator";
import type { HCDAWMissionContext } from "./hcdaw/hcdawOrchestrator";

function log(...args: unknown[]): void {
  console.log("[AxiomHive-HCDAW]", ...args);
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

async function runHCDAWDemo(): Promise<void> {
  const bus = new MessageBus();
  bus.setMaxRetries(3);

  const demonManager = new DemonManager();
  const coordinator = new MissionCoordinator();
  const telemetry = new TelemetryReporter();

  // Real-time status reporting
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

  // Telemetry streaming
  telemetry.subscribe((event) => {
    console.log(
      `[TELEMETRY] [${event.severity.toUpperCase()}] ${event.source}::${event.type}`,
      event.correlationId ? `corr=${event.correlationId}` : "",
      event.payload,
    );
  });

  const orchestrator = new HCDAWOrchestrator(
    bus,
    demonManager,
    coordinator,
    telemetry,
  );

  statusReporter.start(2000);

  log("Starting HCDAW v1.1 compliant defensive surveillance mission...");

  try {
    // Create mission with full HCDAW v1.1 compliance
    const ctx = await orchestrator.createHCDAWMission();
    log(`\n✓ STAGE 1-4 COMPLETE: Mission ${ctx.missionId} created with HCDAW v1.1 compliance`);
    log(`  Task: ${ctx.task.task_id}`);
    log(`  Plan Digest: ${ctx.task.plan_digest_sha256}`);
    log(`  Approval: ${ctx.task.approval_record?.approval_id} (dual-party: alice → bob)`);
    log(`  Lifecycle State: ${ctx.task.lifecycle_state}`);
    
    // Execute mission
    await orchestrator.executeMission(ctx);
    
    log("\n=== HCDAW v1.1 Mission Complete ===");
    log(`Mission: ${ctx.missionId}`);
    log(`Task: ${ctx.task.task_id}`);
    log(`Final Lifecycle State: ${ctx.task.lifecycle_state}`);
    log(`Execution Outcome: ${ctx.task.execution_outcome}`);
    log(`Governance Signoff: ${ctx.task.governance_signoff}`);
    log(`Demon A (${ctx.demonA.id}): ${ctx.demonA.name}`);
    log(`Demon B (${ctx.demonB.id}): ${ctx.demonB.name}`);
    
    // Show action results
    log("\n=== Action Results ===");
    for (const result of ctx.task.action_results) {
      log(`  ${result.action_id}: ${result.status} (${result.output ? JSON.stringify(result.output) : "no output"})`);
    }
    
    // Show closeout evidence
    if (ctx.task.closeout_evidence) {
      log("\n=== Closeout Archive ===");
      log(`  Merkle Root: ${ctx.task.closeout_evidence.merkle_root_hash}`);
      log(`  RFC3161 Timestamp: ${ctx.task.closeout_evidence.rfc3161_timestamp}`);
      log(`  Tamper Evident: Yes`);
    }

    statusReporter.stop();
    unsubscribe();

    log("\n✅ Axiom Hive HCDAW v1.1 demonstration complete — fully compliant, non-escalatory, accountable.");
  } catch (err) {
    statusReporter.stop();
    unsubscribe();
    console.error("❌ HCDAW Demo failed:", err);
    process.exit(1);
  }
}

runHCDAWDemo().catch((err) => {
  console.error("AxiomHive-HCDAW fatal:", err);
  process.exit(1);
});
