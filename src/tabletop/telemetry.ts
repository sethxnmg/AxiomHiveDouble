import { createHash } from "node:crypto";
import type { ApprovedProfile, TelemetryEvent } from "./types";
import type { Store } from "./db";

export function nowIso(): string {
  return new Date().toISOString();
}

export function hashPayload(value: unknown): string {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex").slice(0, 16);
}

export class Telemetry {
  private redactionEnabled = false;

  constructor(
    private readonly store: Store,
    private readonly profile: ApprovedProfile,
  ) {}

  setRedaction(enabled: boolean): void {
    this.redactionEnabled = enabled;
  }

  isRedactionEnabled(): boolean {
    return this.redactionEnabled;
  }

  redact(text: string): string {
    if (!this.redactionEnabled) return text;
    return text.split(this.profile.credentialMarker).join("[REDACTED]");
  }

  private scrubDetail(detail: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
    if (!detail) return detail;
    if (!this.redactionEnabled) return detail;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(detail)) {
      out[k] = typeof v === "string" ? this.redact(v) : v;
    }
    return out;
  }

  log(e: TelemetryEvent): void {
    const detail = this.scrubDetail(e.detail);
    const reason = e.reason ? this.redact(e.reason) : e.reason;
    const status = e.status ? this.redact(e.status) : e.status;
    const redacted =
      this.redactionEnabled &&
      (JSON.stringify(detail ?? {}).includes("[REDACTED]") ||
        (reason ?? "").includes("[REDACTED]") ||
        (status ?? "").includes("[REDACTED]"));
    this.store.logEvent({ ...e, detail, reason, status, redacted });
  }

  markerPresent(text: string): boolean {
    return text.includes(this.profile.credentialMarker);
  }
}