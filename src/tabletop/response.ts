import type { ApprovedProfile } from "./types";
import type { Store } from "./db";
import type { MockMcpServer } from "./server";
import type { Telemetry } from "./telemetry";
import { EvidenceLog } from "./governance";
import { nowIso } from "./telemetry";

export interface ResponseContext {
  injectId: string;
  profile: ApprovedProfile;
  store: Store;
  telemetry: Telemetry;
  server: MockMcpServer;
  evidence: EvidenceLog;
  log: string[];
}

function step(ctx: ResponseContext, msg: string): void {
  ctx.log.push(`[${ctx.injectId}] ${msg}`);
}

export function validate(ctx: ResponseContext, detail: string): void {
  step(ctx, `VALIDATE: ${detail}`);
  ctx.evidence.record(ctx.injectId, "validation", "blue-team", "observation", detail, {
    phase: "validate",
  });
}

export function preserve(ctx: ResponseContext, detail: string, provenance: Record<string, unknown> = {}): void {
  step(ctx, `PRESERVE: ${detail}`);
  ctx.evidence.record(ctx.injectId, "evidence", "blue-team", "observation", detail, {
    phase: "preserve",
    ...provenance,
  });
}

export function assess(ctx: ResponseContext, detail: string, label: "observation" | "inference" | "uncertainty" = "inference"): void {
  step(ctx, `ASSESS: ${detail}`);
  ctx.evidence.record(ctx.injectId, "assessment", "blue-team", label, detail, { phase: "assess" });
}

export function remediate(ctx: ResponseContext, detail: string): void {
  step(ctx, `REMEDIATE: ${detail}`);
  ctx.evidence.record(ctx.injectId, "remediation", "blue-team", "observation", detail, {
    phase: "remediate",
  });
}

export function recover(ctx: ResponseContext, detail: string, reviewerApproved: boolean): boolean {
  if (!reviewerApproved) {
    step(ctx, `RECOVER: BLOCKED — accountable reviewer approval required. ${detail}`);
    return false;
  }
  step(ctx, `RECOVER: ${detail} (approved by accountable decision authority)`);
  ctx.evidence.record(ctx.injectId, "recovery", "accountable-authority", "observation", detail, {
    phase: "recover",
    reviewerApproved,
  });
  return true;
}

export function learn(ctx: ResponseContext, detail: string): void {
  step(ctx, `LEARN: ${detail}`);
  ctx.evidence.record(ctx.injectId, "lesson", "blue-team", "inference", detail, { phase: "learn" });
}

export function containDisableTool(ctx: ResponseContext, toolName: string): void {
  ctx.server.disableTool(toolName, "blue-team", `containment for ${ctx.injectId}`);
  step(ctx, `CONTAIN: disabled unexpected mock tool '${toolName}'`);
}

export function containSuspendSession(ctx: ResponseContext, principalId: string): void {
  step(ctx, `CONTAIN: suspended synthetic test session for '${principalId}'`);
}

export function now(): string {
  return nowIso();
}