import { execFile } from "node:child_process";
import { get as httpGet } from "node:http";
import { get as httpsGet } from "node:https";
import { connect as tlsConnect } from "node:tls";
import { createConnection } from "node:net";
import { resolve as dnsResolve, reverse as dnsReverse } from "node:dns/promises";
import { promisify } from "node:util";

import {
  MissionId,
  Priority,
  TaskId,
  TaskStatus,
} from "../types";
import { assessEthics, isNonEscalatory } from "../ethics";
import { verifyResponse } from "../guardrails";
import { telemetry } from "../telemetry/telemetryReporter";

export interface LiveTarget {
  id: string;
  type: "ip" | "domain" | "url";
  value: string;
  severity: number;
  confidence: number;
  source: string;
  tags: string[];
}

export interface DnsRecord {
  type: "A" | "AAAA" | "CNAME" | "PTR";
  value: string;
}

export interface TcpProbe {
  port: number;
  reachable: boolean;
  latencyMs: number | null;
  error: string | null;
}

export interface HttpObservation {
  url: string;
  statusCode: number | null;
  headers: Record<string, string>;
  reachable: boolean;
  error: string | null;
}

export interface TlsObservation {
  host: string;
  port: number;
  reachable: boolean;
  subject: string | null;
  issuer: string | null;
  validFrom: string | null;
  validTo: string | null;
  error: string | null;
}

export interface PingResult {
  reachable: boolean;
  avgLatencyMs: number | null;
  error: string | null;
}

export interface LiveSurveillanceResult {
  targetId: string;
  target: LiveTarget;
  dns: DnsRecord[];
  tcp: TcpProbe[];
  http: HttpObservation | null;
  tls: TlsObservation | null;
  ping: PingResult | null;
  reachable: boolean;
  observedAt: Date;
  notes: string;
}

export interface LiveSurveillanceConfig {
  enableEthicsGate: boolean;
  enableGuardrails: boolean;
  tcpTimeoutMs: number;
  httpTimeoutMs: number;
  tlsTimeoutMs: number;
  pingTimeoutMs: number;
  tcpPorts: number[];
}

export interface LiveSurveillanceProbes {
  resolveDns: (hostname: string) => Promise<DnsRecord[]>;
  reverseDns: (ip: string) => Promise<string[]>;
  probeTcp: (host: string, port: number, timeoutMs: number) => Promise<TcpProbe>;
  fetchHttp: (url: string, timeoutMs: number) => Promise<HttpObservation>;
  inspectTls: (host: string, port: number, timeoutMs: number) => Promise<TlsObservation>;
  pingHost: (host: string, timeoutMs: number) => Promise<PingResult>;
}

const execFileAsync = promisify(execFile);

async function defaultResolveDns(hostname: string): Promise<DnsRecord[]> {
  const records: DnsRecord[] = [];
  for (const rrtype of ["A", "AAAA", "CNAME"] as const) {
    try {
      const values = await dnsResolve(hostname, rrtype);
      for (const value of values) {
        records.push({ type: rrtype, value });
      }
    } catch {
      // Record type unavailable for this host; continue.
    }
  }
  return records;
}

async function defaultReverseDns(ip: string): Promise<string[]> {
  try {
    return await dnsReverse(ip);
  } catch {
    return [];
  }
}

async function defaultProbeTcp(host: string, port: number, timeoutMs: number): Promise<TcpProbe> {
  const start = Date.now();
  return new Promise<TcpProbe>((resolve) => {
    let settled = false;
    const socket = createConnection({ host, port });
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ port, reachable: false, latencyMs: null, error: "timeout" });
    }, timeoutMs);
    socket.once("connect", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.end();
      resolve({ port, reachable: true, latencyMs: Date.now() - start, error: null });
    });
    socket.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ port, reachable: false, latencyMs: null, error: err.message });
    });
  });
}

async function defaultFetchHttp(url: string, timeoutMs: number): Promise<HttpObservation> {
  const parsed = new URL(url);
  const isHttps = parsed.protocol === "https:";
  const getFn = isHttps ? httpsGet : httpGet;
  return new Promise<HttpObservation>((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      resolve({ url, statusCode: null, headers: {}, reachable: false, error: "timeout" });
    }, timeoutMs);
    const req = getFn(parsed, (res) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const headers: Record<string, string> = {};
      for (const [key, value] of Object.entries(res.headers ?? {})) {
        headers[key] = Array.isArray(value) ? value.join(", ") : String(value);
      }
      res.destroy();
      resolve({ url, statusCode: res.statusCode ?? null, headers, reachable: true, error: null });
    });
    req.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ url, statusCode: null, headers: {}, reachable: false, error: err.message });
    });
  });
}

async function defaultInspectTls(host: string, port: number, timeoutMs: number): Promise<TlsObservation> {
  return new Promise<TlsObservation>((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      resolve({ host, port, reachable: false, subject: null, issuer: null, validFrom: null, validTo: null, error: "timeout" });
    }, timeoutMs);
    const socket = tlsConnect({ host, port, servername: host, rejectUnauthorized: false });
    socket.once("secureConnect", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const cert = (socket.getCertificate() ?? {}) as {
        subject?: string;
        issuer?: string;
        valid_from?: string;
        valid_to?: string;
      };
      resolve({
        host,
        port,
        reachable: true,
        subject: cert.subject ?? null,
        issuer: cert.issuer ?? null,
        validFrom: cert.valid_from ?? null,
        validTo: cert.valid_to ?? null,
        error: null,
      });
      socket.end();
    });
    socket.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ host, port, reachable: false, subject: null, issuer: null, validFrom: null, validTo: null, error: err.message });
      socket.end();
    });
  });
}

async function defaultPingHost(host: string, timeoutMs: number): Promise<PingResult> {
  const isWindows = process.platform === "win32";
  const args = isWindows ? ["-n", "1", "-w", String(timeoutMs)] : ["-c", "1", "-W", String(Math.ceil(timeoutMs / 1000))];
  try {
    const { stdout } = await execFileAsync("ping", args, { timeout: timeoutMs, windowsHide: true });
    const output = stdout.toString().toLowerCase();
    const reachable = output.includes("reply from") || output.includes("bytes=");
    let avgLatencyMs: number | null = null;
    const avgMatch = output.match(/average\s*=\s*(\d+(?:\.\d+)?)/i);
    if (avgMatch) {
      avgLatencyMs = parseFloat(avgMatch[1]);
    } else {
      const rttMatch = output.match(/rtt\s+min\/avg\/max\/mdev\s*=\s*[\d.]+\/([\d.]+)/i);
      if (rttMatch) avgLatencyMs = parseFloat(rttMatch[1]);
    }
    return { reachable, avgLatencyMs, error: null };
  } catch (err) {
    return { reachable: false, avgLatencyMs: null, error: err instanceof Error ? err.message : String(err) };
  }
}

const defaultProbes: LiveSurveillanceProbes = {
  resolveDns: defaultResolveDns,
  reverseDns: defaultReverseDns,
  probeTcp: defaultProbeTcp,
  fetchHttp: defaultFetchHttp,
  inspectTls: defaultInspectTls,
  pingHost: defaultPingHost,
};

export class LiveSurveillanceEngine {
  private targets: Map<string, LiveTarget> = new Map();
  private results: Map<string, LiveSurveillanceResult> = new Map();
  private config: LiveSurveillanceConfig;
  private probes: LiveSurveillanceProbes;
  private missionId?: MissionId;

  constructor(config: Partial<LiveSurveillanceConfig> = {}, probes?: Partial<LiveSurveillanceProbes>) {
    this.config = {
      enableEthicsGate: true,
      enableGuardrails: true,
      tcpTimeoutMs: 3000,
      httpTimeoutMs: 5000,
      tlsTimeoutMs: 5000,
      pingTimeoutMs: 3000,
      tcpPorts: [80, 443],
      ...config,
    };
    this.probes = { ...defaultProbes, ...probes };
  }

  setMissionId(missionId: MissionId): void {
    this.missionId = missionId;
  }

  registerTarget(target: LiveTarget): void {
    this.targets.set(target.id, target);
    telemetry.reportSurveillanceVectorDetected(target.id, target.type, target.severity, this.missionId);
  }

  registerTargets(targets: LiveTarget[]): void {
    for (const target of targets) {
      this.registerTarget(target);
    }
  }

  getTarget(id: string): LiveTarget | undefined {
    return this.targets.get(id);
  }

  getAllTargets(): LiveTarget[] {
    return [...this.targets.values()];
  }

  async surveilTarget(targetId: string, taskId?: TaskId): Promise<LiveSurveillanceResult | undefined> {
    const target = this.targets.get(targetId);
    if (!target) return undefined;

    if (this.config.enableEthicsGate) {
      const ethics = assessEthics(
        `Passive live surveillance of target ${target.id} (${target.type}: ${target.value})`,
        {
          mission: {
            id: this.missionId ?? "",
            title: "live surveillance",
            description: "Passive observation of live network targets without active interaction.",
            requirements: ["non-escalatory logic", "protect command personnel", "protect non-combatants"],
            priority: Priority.MEDIUM,
            status: TaskStatus.PENDING,
            createdAt: new Date(),
            updatedAt: new Date(),
            demonIds: [],
            taskIds: [],
            ethicalBoundary: ["non-escalatory logic", "protect command personnel", "protect non-combatants"],
          },
          task: undefined,
        },
      );
      telemetry.reportEthicsAssessed(this.missionId ?? "", taskId, ethics.verdict, ethics.escalationRisk, ethics.reasons);
      if (!isNonEscalatory(ethics.verdict)) {
        telemetry.reportEthicsBlocked(this.missionId ?? "", taskId, ethics.reasons);
        return undefined;
      }
    }

    const host = target.type === "url" ? hostnameOf(target.value) : target.value;
    const ip = target.type === "ip" ? target.value : host;

    const dns = target.type === "ip" ? [] : await this.probes.resolveDns(host);
    const tcp = await Promise.all(
      this.config.tcpPorts.map((port) => this.probes.probeTcp(host, port, this.config.tcpTimeoutMs)),
    );

    let http: HttpObservation | null = null;
    if (target.type === "url") {
      http = await this.probes.fetchHttp(target.value, this.config.httpTimeoutMs);
    } else if (target.type === "domain") {
      http = await this.probes.fetchHttp(`http://${host}`, this.config.httpTimeoutMs);
    }

    let tls: TlsObservation | null = null;
    if (target.type === "domain") {
      tls = await this.probes.inspectTls(host, 443, this.config.tlsTimeoutMs);
    } else if (target.type === "url") {
      try {
        const parsed = new URL(target.value);
        if (parsed.protocol === "https:") {
          tls = await this.probes.inspectTls(parsed.hostname, Number(parsed.port) || 443, this.config.tlsTimeoutMs);
        }
      } catch {
        tls = null;
      }
    }

    const ping = await this.probes.pingHost(ip, this.config.pingTimeoutMs);

    const tcpReachable = tcp.some((p) => p.reachable);
    const httpReachable = http !== null && http.reachable;
    const tlsReachable = tls !== null && tls.reachable;
    const pingReachable = ping !== null && ping.reachable;
    const reachable = tcpReachable || httpReachable || tlsReachable || pingReachable || dns.length > 0;

    const notes: string[] = [];
    if (dns.length > 0) {
      notes.push(`DNS: ${dns.map((r) => `${r.type}=${r.value}`).join(", ")}`);
    } else if (target.type !== "ip") {
      notes.push("DNS: no records");
    }
    notes.push(
      `TCP: ${tcp.map((p) => `${p.port}:${p.reachable ? "open" : "closed"}${p.latencyMs !== null ? ` ${p.latencyMs}ms` : ""}`).join(", ")}`,
    );
    if (http) {
      notes.push(`HTTP ${http.url}: ${http.reachable ? http.statusCode : "unreachable"}`);
    }
    if (tls) {
      notes.push(`TLS ${tls.host}:${tls.port}: ${tls.reachable ? "secured" : "unreachable"}`);
    }
    if (ping) {
      notes.push(`Ping: ${ping.reachable ? `ok ${ping.avgLatencyMs ?? 0}ms` : "unreachable"}`);
    }

    const result: LiveSurveillanceResult = {
      targetId: target.id,
      target,
      dns,
      tcp,
      http,
      tls,
      ping,
      reachable,
      observedAt: new Date(),
      notes: notes.join(" | "),
    };

    if (this.config.enableGuardrails) {
      const verification = verifyResponse(result.notes);
      if (!verification.ok) {
        telemetry.reportGuardrailViolation(result.notes, verification.issues);
      }
    }

    this.results.set(targetId, result);
    telemetry.reportSurveillanceVectorAnalyzed(targetId, result, this.missionId);

    return result;
  }

  async surveilAll(taskId?: TaskId): Promise<LiveSurveillanceResult[]> {
    const results: LiveSurveillanceResult[] = [];
    for (const targetId of this.targets.keys()) {
      const result = await this.surveilTarget(targetId, taskId);
      if (result) results.push(result);
    }
    return results;
  }

  getResult(targetId: string): LiveSurveillanceResult | undefined {
    return this.results.get(targetId);
  }

  getAllResults(): LiveSurveillanceResult[] {
    return [...this.results.values()];
  }

  clear(): void {
    this.targets.clear();
    this.results.clear();
  }
}

function hostnameOf(value: string): string {
  try {
    return new URL(value).hostname;
  } catch {
    return value;
  }
}
