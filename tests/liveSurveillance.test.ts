import assert from "node:assert/strict";
import test from "node:test";
import {
  LiveSurveillanceEngine,
  LiveTarget,
} from "../src/surveillance/liveSurveillance";

const baseConfig = {
  enableEthicsGate: false,
  enableGuardrails: false,
  tcpTimeoutMs: 50,
  httpTimeoutMs: 50,
  tlsTimeoutMs: 50,
  pingTimeoutMs: 50,
  tcpPorts: [80, 443],
};

function makeTarget(overrides: Partial<LiveTarget> = {}): LiveTarget {
  return {
    id: "t1",
    type: "domain",
    value: "example.com",
    severity: 2,
    confidence: 0.9,
    source: "test",
    tags: [],
    ...overrides,
  };
}

test("surveilTarget combines passive probes into a reachable result", async () => {
  const calls: string[] = [];
  const engine = new LiveSurveillanceEngine(baseConfig, {
    resolveDns: async (hostname) => {
      calls.push(`dns:${hostname}`);
      return [
        { type: "A", value: "93.184.216.34" },
        { type: "AAAA", value: "2606:2800:220:1:248:1893:25c8:1946" },
      ];
    },
    reverseDns: async () => [],
    probeTcp: async (_host, port) => {
      calls.push(`tcp:${port}`);
      return { port, reachable: port === 80, latencyMs: 5, error: null };
    },
    fetchHttp: async (url) => {
      calls.push(`http:${url}`);
      return { url, statusCode: 200, headers: {}, reachable: true, error: null };
    },
    inspectTls: async (_host, _port) => ({
      host: "example.com",
      port: 443,
      reachable: true,
      subject: null,
      issuer: null,
      validFrom: null,
      validTo: null,
      error: null,
    }),
    pingHost: async () => ({ reachable: true, avgLatencyMs: 10, error: null }),
  });

  engine.registerTarget(makeTarget());
  const result = await engine.surveilTarget("t1");

  assert.ok(result);
  assert.equal(result!.targetId, "t1");
  assert.equal(result!.reachable, true);
  assert.equal(result!.dns.length, 2);
  assert.equal(result!.tcp.length, 2);
  assert.ok(result!.http);
  assert.equal(result!.http!.statusCode, 200);
  assert.ok(result!.tls);
  assert.ok(result!.ping);
  assert.equal(result!.ping!.reachable, true);
  assert.match(result!.notes, /DNS:/);
  assert.match(result!.notes, /TCP:/);
  assert.match(result!.notes, /HTTP/);
  assert.match(result!.notes, /Ping/);
  assert.ok(calls.includes("dns:example.com"));
  assert.ok(calls.includes("tcp:80"));
  assert.ok(calls.includes("tcp:443"));
});

test("surveilTarget skips forward DNS for IP targets", async () => {
  const engine = new LiveSurveillanceEngine(baseConfig, {
    resolveDns: async () => {
      throw new Error("forward DNS should not be called for IP targets");
    },
    reverseDns: async () => ["example.com"],
    probeTcp: async () => ({ port: 80, reachable: false, latencyMs: null, error: "refused" }),
    fetchHttp: async () => ({ url: "http://127.0.0.1", statusCode: null, headers: {}, reachable: false, error: "refused" }),
    inspectTls: async () => ({
      host: "127.0.0.1",
      port: 443,
      reachable: false,
      subject: null,
      issuer: null,
      validFrom: null,
      validTo: null,
      error: "refused",
    }),
    pingHost: async () => ({ reachable: true, avgLatencyMs: 0, error: null }),
  });

  engine.registerTarget(makeTarget({ id: "t2", type: "ip", value: "127.0.0.1" }));
  const result = await engine.surveilTarget("t2");

  assert.ok(result);
  assert.equal(result!.dns.length, 0);
  assert.equal(result!.ping!.reachable, true);
  assert.equal(result!.reachable, true);
});

test("surveilTarget returns undefined for unknown target", async () => {
  const engine = new LiveSurveillanceEngine(baseConfig);
  const result = await engine.surveilTarget("does-not-exist");
  assert.equal(result, undefined);
});

test("surveilAll returns results for all registered targets", async () => {
  const engine = new LiveSurveillanceEngine(baseConfig, {
    resolveDns: async () => [{ type: "A", value: "1.2.3.4" }],
    reverseDns: async () => [],
    probeTcp: async () => ({ port: 80, reachable: false, latencyMs: null, error: "refused" }),
    fetchHttp: async () => ({ url: "http://x", statusCode: null, headers: {}, reachable: false, error: "refused" }),
    inspectTls: async () => ({
      host: "x", port: 443, reachable: false, subject: null, issuer: null, validFrom: null, validTo: null, error: "refused",
    }),
    pingHost: async () => ({ reachable: false, avgLatencyMs: null, error: "timeout" }),
  });
  engine.registerTarget(makeTarget({ id: "a" }));
  engine.registerTarget(makeTarget({ id: "b" }));

  const results = await engine.surveilAll();
  assert.equal(results.length, 2);
  assert.equal(results[0]!.targetId, "a");
  assert.equal(results[1]!.targetId, "b");
});
