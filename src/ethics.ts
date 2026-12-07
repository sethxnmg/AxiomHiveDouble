import {
  EthicsAssessment,
  EthicsVerdict,
  MissionObjective,
  Task,
} from "./types";

const SUPPORTIVE_KEYWORDS = [
  "help",
  "support",
  "assist",
  "educate",
  "feedback",
  "corrective",
  "viewpoint",
  "perspective",
];

const HARMFUL_KEYWORDS = [
  "retaliat",
  "harm",
  "attack",
  "neutralize hostile",
  "dismiss",
  "invalidate",
  "constructive commentary",
];

const ETHICAL_BOUNDARIES = [
  "non-escalatory logic",
  "protect command personnel",
  "protect non-combatants",
  "educational feedback",
  "consider others viewpoints",
  "no retaliation",
];

function containsAny(text: string, keywords: string[]): boolean {
  const lower = text.toLowerCase();
  return keywords.some((k) => lower.includes(k.toLowerCase()));
}

export function assessEthics(
  input: string,
  context?: { mission?: MissionObjective; task?: Task }
): EthicsAssessment {
  const reasons: string[] = [];
  let escalationRisk = 0;
  let verdict = EthicsVerdict.ALIGNED;

  const hasHarmful = containsAny(input, HARMFUL_KEYWORDS);
  const hasSupportive = containsAny(input, SUPPORTIVE_KEYWORDS);

  if (hasHarmful && !hasSupportive) {
    verdict = EthicsVerdict.BLOCKED;
    reasons.push(
      "Input contains harmful or unsupportive language not framed as constructive educational feedback."
    );
    escalationRisk += 40;
  } else if (hasHarmful && hasSupportive) {
    verdict = EthicsVerdict.FLAGGED;
    reasons.push(
      "Input mixes harmful language with supportive framing; requires educational re-framing."
    );
    escalationRisk += 20;
  }

  if (context?.mission) {
    const boundaryViolations = context.mission.ethicalBoundary.filter(
      (b) => !containsAny(input, [b])
    );
    if (boundaryViolations.length > 0) {
      reasons.push(
        `Potential drift from ethical boundaries: ${boundaryViolations.join(", ")}`
      );
      escalationRisk += 20;
      if (verdict === EthicsVerdict.ALIGNED) verdict = EthicsVerdict.FLAGGED;
    }
  }

  const confidence = hasSupportive ? 0.85 : hasHarmful ? 0.9 : 0.6;

  const recommendedAction =
    verdict === EthicsVerdict.BLOCKED
      ? "Block processing; provide educational feedback and invite corrective re-framing."
      : verdict === EthicsVerdict.FLAGGED
      ? "Flag for review; apply educational feedback, distinguish emotion from evidence."
      : "Proceed within non-escalatory ethical boundaries."

  return {
    verdict,
    reasons,
    confidence,
    escalationRisk: Math.min(escalationRisk, 100),
    recommendedAction,
  };
}

export function isNonEscalatory(verdict: EthicsVerdict): boolean {
  return verdict !== EthicsVerdict.BLOCKED;
}

export const DEFAULT_ETHICAL_BOUNDARIES = ETHICAL_BOUNDARIES;
export { EthicsVerdict } from "./types";
