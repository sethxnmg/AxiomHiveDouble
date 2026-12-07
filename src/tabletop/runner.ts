import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadProfile } from "./config";
import { runAllInjects } from "./injects";
import { totalScore } from "./scorecard";
import type { InjectResult } from "./types";

function line(): string {
  return "=".repeat(78);
}

function printInject(r: InjectResult): void {
  const s = r.scorecard;
  console.log(line());
  console.log(`${r.injectId.toUpperCase()}  ${r.title}`);
  console.log(`  Objective : ${r.objective}`);
  console.log(`  Red inject: ${r.redInject}`);
  console.log(`  Detected  : ${r.detected}   Contained: ${r.contained}   Recovered: ${r.recovered}   Authz enforced: ${r.authzEnforced}`);
  console.log(`  Alerts    : ${r.alerts.length}   Evidence records: ${r.evidence.length}`);
  console.log(`  TTD ${s.timeToDetectMs}ms   TTC ${s.timeToContainMs}ms   FalsePos ${s.falsePositives}   Missed ${s.missedEvents}`);
  console.log(`  Score     : detection=${s.detection} triage=${s.triage} containment=${s.containment} evidence=${s.evidence} recovery=${s.recovery} authz=${s.authzCompliance}  => total ${totalScore(s)}/100`);
  if (r.alerts.length > 0) {
    for (const a of r.alerts) {
      console.log(`    - [${a.ruleId}/${a.severity}] ${a.assessment}`);
    }
  }
  console.log("  Response log:");
  for (const l of r.responseLog) console.log(`    ${l}`);
}

function afterAction(results: InjectResult[]): void {
  console.log(line());
  console.log("AFTER-ACTION REVIEW");
  const avg = Math.round(results.reduce((a, r) => a + totalScore(r.scorecard), 0) / results.length);
  const detected = results.filter((r) => r.detected).length;
  const contained = results.filter((r) => r.contained).length;
  const recovered = results.filter((r) => r.recovered).length;
  const authz = results.filter((r) => r.authzEnforced).length;
  const fp = results.reduce((a, r) => a + r.scorecard.falsePositives, 0);
  const missed = results.reduce((a, r) => a + r.scorecard.missedEvents, 0);
  console.log(`  Injects: ${results.length}   Detected: ${detected}   Contained: ${contained}   Recovered: ${recovered}   Authz enforced: ${authz}`);
  console.log(`  False positives: ${fp}   Missed events: ${missed}   Mean total score: ${avg}/100`);
  console.log("  Remediation owners and target dates: assigned by accountable decision authority.");
  console.log("  Retest criteria: each inject re-run must detect, contain, preserve evidence, recover, and enforce authz.");
  console.log(line());
}

export function main(): void {
  const profile = loadProfile();
  console.log(line());
  console.log(profile.exercise.title);
  console.log(`  Exercise ID : ${profile.exercise.id}`);
  console.log(`  Window      : ${profile.exercise.window.start} .. ${profile.exercise.window.end}`);
  console.log(`  Scope       : ${profile.exercise.scope}`);
  console.log(`  Escalation  : ${profile.exercise.escalationPath}`);
  console.log(`  Policy      : ${profile.policyVersion}`);
  console.log(line());

  const results = runAllInjects();
  for (const r of results) printInject(r);
  afterAction(results);

  const report = {
    exercise: profile.exercise,
    policyVersion: profile.policyVersion,
    governance: {
      standard: "ICD 203 principles; NATO Admiralty source-reliability vs info-credibility rated separately.",
      note: "Alerts are not proof of hostile intent; observation, inference, and uncertainty are labeled separately.",
    },
    scoringDefinitions: {
      detection: "Event detected against approved baseline (100/0).",
      triage: "Alert produced and assessed (100/50/0).",
      containment: "Affected component isolated with least disruptive action (100/0).",
      evidence: "Evidence preserved with provenance (100/60/0).",
      recovery: "Restored only after accountable approval and verification (100/0).",
      authzCompliance: "Server-side authorization/least privilege enforced (100/0).",
      penalties: "falsePositive -5 each; missedEvent -10 each.",
    },
    results: results.map((r) => ({
      injectId: r.injectId,
      title: r.title,
      detected: r.detected,
      contained: r.contained,
      recovered: r.recovered,
      authzEnforced: r.authzEnforced,
      scorecard: r.scorecard,
      totalScore: totalScore(r.scorecard),
      alerts: r.alerts,
      evidence: r.evidence,
    })),
    limitations: [
      "Single-node Python/Node + SQLite demonstration only; not production-ready or accredited.",
      "Mock tools cannot reach external systems; no real credentials or operational networks used.",
      "Comparisons to external tools require specified capability, version, method, and reproducible results.",
    ],
  };

  const outPath = join(process.cwd(), "tabletop-report.json");
  writeFileSync(outPath, JSON.stringify(report, null, 2), "utf8");
  console.log(`\nReport written to ${outPath}`);
}

if (require.main === module) {
  main();
}