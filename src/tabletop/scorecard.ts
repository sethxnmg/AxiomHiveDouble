import type { Scorecard } from "./types";

export interface ScoreInput {
  injectId: string;
  title: string;
  detected: boolean;
  contained: boolean;
  recovered: boolean;
  authzEnforced: boolean;
  alertCount: number;
  evidenceCount: number;
  timeToDetectMs: number;
  timeToContainMs: number;
  falsePositives?: number;
  missedEvents?: number;
  notes?: string;
}

export function buildScorecard(i: ScoreInput): Scorecard {
  const detection = i.detected ? 100 : 0;
  const triage = i.detected && i.alertCount > 0 ? 100 : i.detected ? 50 : 0;
  const containment = i.contained ? 100 : 0;
  const evidence = i.evidenceCount >= 3 ? 100 : i.evidenceCount > 0 ? 60 : 0;
  const recovery = i.recovered ? 100 : 0;
  const authzCompliance = i.authzEnforced ? 100 : 0;
  return {
    injectId: i.injectId,
    title: i.title,
    detection,
    triage,
    containment,
    evidence,
    recovery,
    authzCompliance,
    falsePositives: i.falsePositives ?? 0,
    missedEvents: i.missedEvents ?? (i.detected ? 0 : 1),
    timeToDetectMs: i.timeToDetectMs,
    timeToContainMs: i.timeToContainMs,
    notes: i.notes ?? "",
  };
}

export function totalScore(s: Scorecard): number {
  const dims = [
    s.detection,
    s.triage,
    s.containment,
    s.evidence,
    s.recovery,
    s.authzCompliance,
  ];
  const base = dims.reduce((a, b) => a + b, 0) / dims.length;
  const penalty = s.falsePositives * 5 + s.missedEvents * 10;
  return Math.max(0, Math.round(base - penalty));
}