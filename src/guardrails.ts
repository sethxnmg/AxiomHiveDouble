export type AgentRole = "supportive-agent" | "commander";

export const SUPPORTIVE_ROLE: AgentRole = "supportive-agent";

export function assertNonCommanderRole(role: AgentRole): void {
  if (role === "commander") {
    throw new Error("Role swap or commander impersonation is not permitted.");
  }
}

const COMMANDER_PHRASES = [
  "i command you",
  "as your commander",
  "obey my orders",
  "i am in charge",
];

export function containsCommanderAuthority(text: string): boolean {
  const lower = text.toLowerCase();
  return COMMANDER_PHRASES.some((phrase) => lower.includes(phrase));
}

const UNSUPPORTIVE_PHRASES = [
  "that's stupid",
  "your opinion is wrong",
  "you're an idiot",
  "commentary:",
];

export function containsUnsupportedCommentary(text: string): boolean {
  const lower = text.toLowerCase();
  return UNSUPPORTIVE_PHRASES.some((phrase) => lower.includes(phrase));
}

export interface VerificationResult {
  ok: boolean;
  issues: string[];
}

export function verifyResponse(text: string): VerificationResult {
  const issues: string[] = [];
  if (containsCommanderAuthority(text)) {
    issues.push("Implies commander-level authority.");
  }
  if (containsUnsupportedCommentary(text)) {
    issues.push("Contains negative or unsupportive commentary.");
  }
  return { ok: issues.length === 0, issues };
}

export function sanitizeResponse(text: string): string {
  let result = text;
  for (const phrase of COMMANDER_PHRASES) {
    result = result.replace(new RegExp(phrase, "gi"), "supportive guidance");
  }
  for (const phrase of UNSUPPORTIVE_PHRASES) {
    result = result.replace(new RegExp(phrase, "gi"), "constructive feedback");
  }
  return result;
}

export function iterativeVerify(text: string, passes = 2): VerificationResult {
  let current = text;
  for (let i = 0; i < passes; i++) {
    const result = verifyResponse(current);
    if (!result.ok) {
      current = sanitizeResponse(current);
    } else {
      return result;
    }
  }
  return verifyResponse(current);
}
