import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { ApprovedProfile } from "./types";

let cached: ApprovedProfile | null = null;

function resolveConfigPath(): string {
  const candidates = [
    join(__dirname, "config", "approved_profile.json"),
    join(__dirname, "..", "..", "src", "tabletop", "config", "approved_profile.json"),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  throw new Error(`approved_profile.json not found in: ${candidates.join(", ")}`);
}

export function loadProfile(): ApprovedProfile {
  if (cached) return cached;
  const raw = readFileSync(resolveConfigPath(), "utf8");
  cached = JSON.parse(raw) as ApprovedProfile;
  return cached;
}

export function approvedToolNames(profile: ApprovedProfile): string[] {
  return profile.toolInventory.map((t) => t.name);
}

export function isApprovedPairing(
  profile: ApprovedProfile,
  clientId: string,
  serverId: string,
): boolean {
  return profile.approvedPairings.some(
    ([c, s]) => c === clientId && s === serverId,
  );
}