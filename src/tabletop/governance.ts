import type { ApprovedProfile, EvidenceLabel, EvidenceRecord } from "./types";
import type { Store } from "./db";
import { nowIso } from "./telemetry";

export interface AdmiraltyRating {
  reliability: string;
  credibility: string;
}

const RELIABILITY = ["A", "B", "C", "D", "E", "F"];
const CREDIBILITY = ["1", "2", "3", "4", "5", "6"];

export function rateAdmiralty(reliability: string, credibility: string): AdmiraltyRating {
  const r = RELIABILITY.includes(reliability) ? reliability : "F";
  const c = CREDIBILITY.includes(credibility) ? credibility : "6";
  return { reliability: r, credibility: c };
}

export class EvidenceLog {
  readonly records: EvidenceRecord[] = [];

  constructor(
    private readonly store: Store,
    private readonly profile: ApprovedProfile,
  ) {}

  record(
    injectId: string,
    kind: string,
    source: string,
    label: EvidenceLabel,
    content: string,
    provenance: Record<string, unknown> = {},
    rating?: AdmiraltyRating,
  ): EvidenceRecord {
    const r = rating ?? rateAdmiralty("B", "2");
    const rec: EvidenceRecord = {
      ts: nowIso(),
      injectId,
      kind,
      source,
      reliability: r.reliability,
      credibility: r.credibility,
      label,
      content,
      provenance: {
        exercise: this.profile.exercise.id,
        policyVersion: this.profile.policyVersion,
        ...provenance,
      },
    };
    this.store.logEvidence(rec);
    this.records.push(rec);
    return rec;
  }
}

export function labelAssessment(observation: boolean, certainty: "high" | "moderate" | "low"): EvidenceLabel {
  if (!observation) return "inference";
  if (certainty === "high") return "observation";
  return "uncertainty";
}