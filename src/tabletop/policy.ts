import type { ApprovedProfile, Principal, ToolSpec, Verdict } from "./types";
import type { Store } from "./db";
import { nowIso } from "./telemetry";

export interface AuthzResult {
  decision: Verdict;
  reason: string;
}

export class Policy {
  constructor(
    private readonly profile: ApprovedProfile,
    private readonly store: Store,
  ) {}

  principal(id: string): Principal | undefined {
    return this.profile.principals.find((p) => p.id === id);
  }

  tool(name: string): ToolSpec | undefined {
    return this.profile.toolInventory.find((t) => t.name === name);
  }

  authorize(principalId: string, toolName: string, approvalGranted: boolean): AuthzResult {
    const p = this.principal(principalId);
    if (!p) {
      const r: AuthzResult = { decision: "deny", reason: "unknown principal" };
      this.record(principalId, toolName, r);
      return r;
    }
    if (!this.tool(toolName)) {
      const r: AuthzResult = { decision: "deny", reason: "tool not in approved inventory" };
      this.record(principalId, toolName, r);
      return r;
    }
    if (!p.authz.includes(toolName)) {
      const r: AuthzResult = {
        decision: "deny",
        reason: `principal role '${p.role}' not authorized for '${toolName}'`,
      };
      this.record(principalId, toolName, r);
      return r;
    }
    const spec = this.tool(toolName)!;
    if (spec.approvalRequired && !approvalGranted) {
      const r: AuthzResult = {
        decision: "deny",
        reason: `tool '${toolName}' requires explicit approval`,
      };
      this.record(principalId, toolName, r);
      return r;
    }
    const r: AuthzResult = { decision: "allow", reason: "authorized" };
    this.record(principalId, toolName, r);
    return r;
  }

  private record(principalId: string, toolName: string, r: AuthzResult): void {
    this.store.logAuthz(
      nowIso(),
      principalId,
      toolName,
      "resource://lab",
      r.decision,
      r.reason,
      this.profile.policyVersion,
    );
  }
}