import { LiveSurveillanceEngine, LiveTarget } from "./liveSurveillance";

export const DEFAULT_LIVE_TARGETS: LiveTarget[] = [
  {
    id: "live_example_com",
    type: "domain",
    value: "example.com",
    severity: 2,
    confidence: 0.9,
    source: "iana_reserved_domain",
    tags: ["documentation", "reserved"],
  },
  {
    id: "live_example_org",
    type: "domain",
    value: "example.org",
    severity: 2,
    confidence: 0.9,
    source: "iana_reserved_domain",
    tags: ["documentation", "reserved"],
  },
  {
    id: "live_loopback",
    type: "ip",
    value: "127.0.0.1",
    severity: 1,
    confidence: 1.0,
    source: "loopback_interface",
    tags: ["localhost", "loopback"],
  },
];

export async function runLiveSurveillance(): Promise<void> {
  const engine = new LiveSurveillanceEngine({
    enableEthicsGate: true,
    enableGuardrails: true,
    tcpTimeoutMs: 3000,
    httpTimeoutMs: 5000,
    tlsTimeoutMs: 5000,
    pingTimeoutMs: 3000,
    tcpPorts: [80, 443],
  });
  engine.registerTargets(DEFAULT_LIVE_TARGETS);

  console.log("[AxiomHive] Starting passive live surveillance of reserved targets...");
  console.log("");

  const results = await engine.surveilAll();

  for (const result of results) {
    console.log(`Target ${result.targetId} (${result.target.type}: ${result.target.value})`);
    console.log(`  Reachable: ${result.reachable}`);
    console.log(`  Notes: ${result.notes}`);
    console.log(`  Observed at: ${result.observedAt.toISOString()}`);
    console.log("");
  }

  console.log(`[AxiomHive] Live surveillance complete. ${results.length} target(s) observed.`);
}

if (require.main === module) {
  runLiveSurveillance().catch((err) => {
    console.error("Live surveillance failed:", err);
    process.exit(1);
  });
}
