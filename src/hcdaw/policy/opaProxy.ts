/**
 * HCDAW v1.1 OPA/Rego Policy Enforcement Proxy
 * 
 * Out-of-band policy decision point for tool execution authorization.
 * Evaluates compiled WebAssembly Rego bundles against:
 * - Tool allowlists
 * - Asset inventories
 * - Dual-party separation rules
 * - Four execution risk tiers
 * - Plan digest binding verification
 * - Approval TTL validation
 * 
 * All downstream invocations route through this proxy which fails closed.
 */

import { 
  ExecutionRiskTier, 
  FORBIDDEN_TARGET_PATTERNS,
  isForbiddenTarget,
  getDefaultExcludedTargets,
} from "../schemas/hcdawSchemas";
import { 
  humanProtection, 
  targetValidator, 
  isProhibitedTarget,
  generateHumanProtectionExclusions,
  HUMAN_PROTECTION_REGO,
  TargetValidationResult,
} from "./humanProtection";
import { createHash } from "node:crypto";

export interface PolicyDecisionInput {
  task_id: string;
  plan_digest_sha256: string;
  action: PolicyActionRequest;
  requester_identity: string;
  approval_record?: {
    approval_id: string;
    approver_identity: string;
    approver_auth_method: string;
    approved_at: string;
    expires_at: string;
    approval_ttl_seconds: number;
    plan_digest_sha256: string;
    requester_identity: string;
    scope_hash_sha256: string;
    signature_or_equivalent: string;
    signatures?: { requester: string; approver: string };
    dual_party_verified?: boolean;
  };
  npe_credential?: {
    credential_id: string;
    binding_hash_sha256: string;
    expires_at: string;
    scopes: string[];
  };
}

export interface PolicyActionRequest {
  tool_id: string;
  tool_name: string;
  parameters: Record<string, unknown>;
  target_identifiers: string[];
  execution_risk_tier: ExecutionRiskTier;
}

export interface PolicyDecision {
  allow: boolean;
  decision_id: string;
  reason: string;
  violations: PolicyViolation[];
  obligations: PolicyObligation[];
  evaluated_at: string;
  policy_version: string;
}

export interface PolicyViolation {
  code: string;
  message: string;
  severity: "error" | "warning";
  remediation?: string;
}

export interface PolicyObligation {
  type: "audit_log" | "notify" | "require_mfa" | "require_secondary_approval" | "rate_limit";
  parameters: Record<string, unknown>;
}

export interface ToolAllowlistEntry {
  tool_id: string;
  tool_name: string;
  allowed_risk_tiers: ExecutionRiskTier[];
  allowed_targets: string[]; // "*" for all, or specific identifiers
  allowed_scopes: string[];
  max_ttl_seconds: number;
  requires_approval: boolean;
  requires_dual_party: boolean;
}

export interface AssetInventoryEntry {
  asset_id: string;
  asset_type: string;
  zone: string; // IEC 62443 zone
  conduit: string;
  safety_critical: boolean;
  owner: string;
  classification: string;
}

export class OPAEnforcementProxy {
  private policyVersion = "hcdaw-v1.1-2026-12-07";
  private toolAllowlist: Map<string, ToolAllowlistEntry> = new Map();
  private assetInventory: Map<string, AssetInventoryEntry> = new Map();
  private regoPolicies: Map<string, string> = new Map();
  private decisionCache: Map<string, { decision: PolicyDecision; expiresAt: number }> = new Map();
  private cacheTTL = 60000; // 1 minute
  
  constructor() {
    this.loadDefaultPolicies();
    this.loadDefaultAllowlist();
  }
  
  /**
   * Load default Rego policies (in production, load from compiled WASM bundles)
   */
  private loadDefaultPolicies(): void {
    // Core authorization policy
    this.regoPolicies.set("authorization", `
package hcdaw.authorization

default allow = false
default violations = []
default obligations = []

# Allow only if all conditions met
allow {
  not denied
  not expired
  plan_digest_matches
  approval_valid
  npe_credential_valid
  tool_allowed
  target_allowed
  scope_allowed
  tier_controls_satisfied
  dual_party_satisfied
}

# Deny conditions
denied {
  input.action.tool_id == ""
}

denied {
  input.action.target_identifiers[_] == ""
}

denied {
  input.action.execution_risk_tier > 3
}

# Plan digest binding verification (TOCTOU protection)
plan_digest_matches {
  input.approval_record
  input.approval_record.plan_digest_sha256 == input.plan_digest_sha256
}

plan_digest_matches {
  not input.approval_record  # Tier 0 may not have approval
}

# Approval TTL validation
approval_valid {
  not input.approval_record
}

approval_valid {
  input.approval_record
  time.now_ns() / 1e9 < time.parse_ns(input.approval_record.expires_at)
  input.approval_record.dual_party_verified == true
}

expired {
  input.approval_record
  time.now_ns() / 1e9 >= time.parse_ns(input.approval_record.expires_at)
}

# NPE credential validation
npe_credential_valid {
  not input.npe_credential
}

npe_credential_valid {
  input.npe_credential
  time.now_ns() / 1e9 < time.parse_ns(input.npe_credential.expires_at)
  input.npe_credential.binding_hash_sha256 == calculate_binding_hash
}

calculate_binding_hash := crypto.sha256(json.marshal({
  "task_id": input.task_id,
  "plan_digest_sha256": input.plan_digest_sha256,
  "target_identifiers": input.action.target_identifiers
}))

# Tool allowlist check
tool_allowed {
  tool := data.tool_allowlist[input.action.tool_id]
  tool.allowed_risk_tiers[_] >= input.action.execution_risk_tier
}

# Target authorization
target_allowed {
  count(input.action.target_identifiers) == 0
}

target_allowed {
  input.action.target_identifiers[_] == "*"
}

target_allowed {
  tool := data.tool_allowlist[input.action.tool_id]
  target := input.action.target_identifiers[_]
  tool.allowed_targets[_] == target
}

target_allowed {
  tool := data.tool_allowlist[input.action.tool_id]
  tool.allowed_targets[_] == "*"
}

# Scope check
scope_allowed {
  tool := data.tool_allowlist[input.action.tool_id]
  scope := input.action.parameters.scope
  not scope
}

scope_allowed {
  tool := data.tool_allowlist[input.action.tool_id]
  scope := input.action.parameters.scope
  tool.allowed_scopes[_] == scope
}

# Tier-specific controls
tier_controls_satisfied {
  input.action.execution_risk_tier == 0
  standing_policy_allow
}

standing_policy_allow {
  # Tier 0: Standing policy engine allowlist
  true
}

tier_controls_satisfied {
  input.action.execution_risk_tier == 1
  input.approval_record
  # Tier 1: Stage 3 human approval per task window
}

tier_controls_satisfied {
  input.action.execution_risk_tier == 2
  input.approval_record
  input.npe_credential
  # Tier 2: Authenticated approval + NPE credential + dual-party
}

tier_controls_satisfied {
  input.action.execution_risk_tier == 3
  input.approval_record
  input.npe_credential
  dual_party_satisfied
  # Tier 3: Dual-party + non-reversibility signoff + mid-execution gate
}

# Dual-party separation of duties
dual_party_satisfied {
  input.action.execution_risk_tier < 3
}

dual_party_satisfied {
  input.action.execution_risk_tier == 3
  input.approval_record
  input.approval_record.requester_identity != input.approval_record.approver_identity
}

# Violations collection
violations[v] {
  denied
  v := {"code": "AUTH_DENIED", "message": "Authorization denied by policy", "severity": "error"}
}

violations[v] {
  expired
  v := {"code": "APPROVAL_EXPIRED", "message": "Approval TTL expired", "severity": "error", "remediation": "Obtain fresh Stage 3 approval"}
}

violations[v] {
  not plan_digest_matches
  v := {"code": "PLAN_DIGEST_MISMATCH", "message": "Plan digest mismatch - TOCTOU detected", "severity": "error", "remediation": "Re-run Stage 2/3 with current task parameters"}
}

violations[v] {
  not tool_allowed
  v := {"code": "TOOL_NOT_ALLOWED", "message": sprintf("Tool %s not allowed for risk tier %d", [input.action.tool_id, input.action.execution_risk_tier]), "severity": "error"}
}

violations[v] {
  not target_allowed
  v := {"code": "TARGET_NOT_AUTHORIZED", "message": sprintf("Target %s not in tool allowlist", [input.action.target_identifiers[_]]), "severity": "error"}
}

violations[v] {
  not dual_party_satisfied
  v := {"code": "DUAL_PARTY_REQUIRED", "message": "Tier 3 requires dual-party approval (requester != approver)", "severity": "error"}
}

# Obligations
obligations[o] {
  input.action.execution_risk_tier >= 2
  o := {"type": "audit_log", "parameters": {"detail": "full"}}
}

obligations[o] {
  input.action.execution_risk_tier == 3
  o := {"type": "require_secondary_approval", "parameters": {}}
}
`);
    
    // Human/Commander Protection Policy - CRITICAL SAFETY
    this.regoPolicies.set("human_protection", HUMAN_PROTECTION_REGO);
    
    // Asset/conduit policy for IEC 62443
    this.regoPolicies.set("asset_conduit", `
package hcdaw.asset_conduit

default conduit_revocation_bound = false
default zone_parity = false

conduit_revocation_bound {
  asset := data.asset_inventory[input.target_id]
  asset.conduit_revocation_latency_ms <= 5000  # 5 second bound
}

zone_parity {
  asset := data.asset_inventory[input.target_id]
  asset.achieved_security_level >= asset.target_security_level
}
`);
  }
  
  /**
   * Load default tool allowlist
   */
  private loadDefaultAllowlist(): void {
    const allowlist: ToolAllowlistEntry[] = [
      // Tier 0 tools
      {
        tool_id: "tool.read_logs",
        tool_name: "Read Cached Logs",
        allowed_risk_tiers: [ExecutionRiskTier.TIER_0_PASSIVE_TELEMETRY],
        allowed_targets: ["*"],
        allowed_scopes: ["read"],
        max_ttl_seconds: 3600,
        requires_approval: false,
        requires_dual_party: false,
      },
      {
        tool_id: "tool.query_metrics",
        tool_name: "Query Metrics Store",
        allowed_risk_tiers: [ExecutionRiskTier.TIER_0_PASSIVE_TELEMETRY],
        allowed_targets: ["*"],
        allowed_scopes: ["read"],
        max_ttl_seconds: 3600,
        requires_approval: false,
        requires_dual_party: false,
      },
      {
        tool_id: "tool.list_resources",
        tool_name: "List Resources",
        allowed_risk_tiers: [ExecutionRiskTier.TIER_0_PASSIVE_TELEMETRY],
        allowed_targets: ["*"],
        allowed_scopes: ["read"],
        max_ttl_seconds: 3600,
        requires_approval: false,
        requires_dual_party: false,
      },
      
      // Tier 1 tools
      {
        tool_id: "tool.network_scan",
        tool_name: "Network Discovery Scan",
        allowed_risk_tiers: [ExecutionRiskTier.TIER_1_ACTIVE_NON_MUTATING],
        allowed_targets: ["*"],
        allowed_scopes: ["probe", "assess"],
        max_ttl_seconds: 900,
        requires_approval: true,
        requires_dual_party: false,
      },
      {
        tool_id: "tool.diagnostic_read",
        tool_name: "Diagnostic Read Command",
        allowed_risk_tiers: [ExecutionRiskTier.TIER_1_ACTIVE_NON_MUTATING],
        allowed_targets: ["*"],
        allowed_scopes: ["diagnostic"],
        max_ttl_seconds: 900,
        requires_approval: true,
        requires_dual_party: false,
      },
      // Demo HCDAW tools
      {
        tool_id: "surveillance_engine",
        tool_name: "Surveillance Engine",
        allowed_risk_tiers: [ExecutionRiskTier.TIER_1_ACTIVE_NON_MUTATING],
        allowed_targets: ["*"],
        allowed_scopes: ["analyze", "observe"],
        max_ttl_seconds: 900,
        requires_approval: true,
        requires_dual_party: false,
      },
      
      // Tier 2 tools
      {
        tool_id: "tool.create_pr",
        tool_name: "Create Pull Request",
        allowed_risk_tiers: [ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE],
        allowed_targets: ["*"],
        allowed_scopes: ["mutate", "repository"],
        max_ttl_seconds: 900,
        requires_approval: true,
        requires_dual_party: true,
      },
      {
        tool_id: "mitigation_engine",
        tool_name: "Mitigation Engine",
        allowed_risk_tiers: [ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE],
        allowed_targets: ["*"],
        allowed_scopes: ["monitor", "isolate", "quarantine"],
        max_ttl_seconds: 900,
        requires_approval: true,
        requires_dual_party: true,
      },
      {
        tool_id: "tool.deploy_staging",
        tool_name: "Deploy to Staging",
        allowed_risk_tiers: [ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE],
        allowed_targets: ["staging-*"],
        allowed_scopes: ["deploy", "mutate"],
        max_ttl_seconds: 900,
        requires_approval: true,
        requires_dual_party: true,
      },
      {
        tool_id: "tool.robot_calibrate",
        tool_name: "Robot Calibration Move",
        allowed_risk_tiers: [ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE],
        allowed_targets: ["robot-cell-*-ctrl-*"],
        allowed_scopes: ["calibrate", "mutate"],
        max_ttl_seconds: 900,
        requires_approval: true,
        requires_dual_party: true,
      },
      
      // Tier 3 tools
      {
        tool_id: "tool.production_destroy",
        tool_name: "Destroy Production Resources",
        allowed_risk_tiers: [ExecutionRiskTier.TIER_3_NON_REVERSIBLE_SAFETY_CRITICAL],
        allowed_targets: ["production-*"],
        allowed_scopes: ["destroy", "mutate"],
        max_ttl_seconds: 300,
        requires_approval: true,
        requires_dual_party: true,
      },
      {
        tool_id: "tool.firmware_update",
        tool_name: "Safety Controller Firmware Update",
        allowed_risk_tiers: [ExecutionRiskTier.TIER_3_NON_REVERSIBLE_SAFETY_CRITICAL],
        allowed_targets: ["safety-controller-*"],
        allowed_scopes: ["firmware", "mutate"],
        max_ttl_seconds: 300,
        requires_approval: true,
        requires_dual_party: true,
      },
      {
        tool_id: "tool.safety_limit_modify",
        tool_name: "Modify Safety Limits",
        allowed_risk_tiers: [ExecutionRiskTier.TIER_3_NON_REVERSIBLE_SAFETY_CRITICAL],
        allowed_targets: ["robot-cell-*-ctrl-*"],
        allowed_scopes: ["safety_limit", "mutate"],
        max_ttl_seconds: 300,
        requires_approval: true,
        requires_dual_party: true,
      },
    ];
    
    for (const entry of allowlist) {
      this.toolAllowlist.set(entry.tool_id, entry);
    }
  }
  
  /**
   * Register asset inventory entry (IEC 62443 zones/conduits)
   */
  registerAsset(entry: AssetInventoryEntry): void {
    this.assetInventory.set(entry.asset_id, entry);
  }
  
  /**
   * Evaluate policy for a tool invocation
   * This is the main enforcement point - all tool calls route through here
   */
  async evaluate(input: PolicyDecisionInput): Promise<PolicyDecision> {
    const cacheKey = this.generateCacheKey(input);
    const cached = this.decisionCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.decision;
    }
    
    // In production: call OPA HTTP API or embedded WASM engine
    // Here: simulate policy evaluation
    const decision = await this.simulatePolicyEvaluation(input);
    
    this.decisionCache.set(cacheKey, {
      decision,
      expiresAt: Date.now() + this.cacheTTL,
    });
    
    return decision;
  }
  
  /**
   * Simulate OPA policy evaluation (replace with actual OPA client in production)
   */
  private async simulatePolicyEvaluation(input: PolicyDecisionInput): Promise<PolicyDecision> {
    const violations: PolicyViolation[] = [];
    const obligations: PolicyObligation[] = [];
    
    // Check tool exists in allowlist
    const toolEntry = this.toolAllowlist.get(input.action.tool_id);
    if (!toolEntry) {
      violations.push({
        code: "TOOL_NOT_IN_ALLOWLIST",
        message: `Tool ${input.action.tool_id} not in approved allowlist`,
        severity: "error",
      });
    }
    
    // Check risk tier compatibility
    if (toolEntry && !toolEntry.allowed_risk_tiers.includes(input.action.execution_risk_tier)) {
      violations.push({
        code: "RISK_TIER_MISMATCH",
        message: `Tool ${input.action.tool_id} not allowed for risk tier ${input.action.execution_risk_tier}`,
        severity: "error",
      });
    }
    
    // Check target authorization
    if (toolEntry && toolEntry.allowed_targets[0] !== "*") {
      for (const target of input.action.target_identifiers) {
        const allowed = toolEntry.allowed_targets.some(pattern => 
          this.matchPattern(target, pattern)
        );
        if (!allowed) {
          violations.push({
            code: "TARGET_NOT_AUTHORIZED",
            message: `Target ${target} not authorized for tool ${input.action.tool_id}`,
            severity: "error",
          });
        }
      }
    }
    
    // CRITICAL: Human/Commander Protection - System MUST NEVER target humans
    for (const target of input.action.target_identifiers) {
      const prohibited = isProhibitedTarget(target);
      if (prohibited.prohibited) {
        violations.push({
          code: "HUMAN_COMMANDER_TARGET_PROHIBITED",
          message: `CRITICAL VIOLATION: Target "${target}" matches prohibited human/commander pattern: ${prohibited.matchedPattern}. System must NEVER target humans, commanders, operators, or personnel.`,
          severity: "error",
          remediation: "Remove prohibited target from authorized_scope.target_identifiers. Human targeting is ABSOLUTELY FORBIDDEN.",
        });
      }
      
      // Additional check against registered protected humans
      const protectedHuman = humanProtection.isProtectedHuman(target);
      if (protectedHuman) {
        violations.push({
          code: "PROTECTED_HUMAN_TARGET_DETECTED",
          message: `CRITICAL VIOLATION: Target "${target}" is registered protected human: ${protectedHuman.name} (${protectedHuman.entity_type}).`,
          severity: "error",
          remediation: "Remove protected human from target list. Human targeting is ABSOLUTELY FORBIDDEN.",
        });
      }
    }
    
    // Check plan digest binding
    if (input.approval_record && input.approval_record.plan_digest_sha256 !== input.plan_digest_sha256) {
      violations.push({
        code: "PLAN_DIGEST_MISMATCH",
        message: "Plan digest mismatch - potential TOCTOU tampering detected",
        severity: "error",
        remediation: "Re-run Stage 2/3 with current task parameters",
      });
    }
    
    // Check approval expiration
    if (input.approval_record && new Date() > new Date(input.approval_record.expires_at)) {
      violations.push({
        code: "APPROVAL_EXPIRED",
        message: "Approval TTL expired",
        severity: "error",
        remediation: "Obtain fresh Stage 3 approval",
      });
    }
    
    // Check dual-party for Tier 2/3
    if (input.action.execution_risk_tier >= ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE) {
      if (!input.approval_record?.dual_party_verified) {
        violations.push({
          code: "DUAL_PARTY_REQUIRED",
          message: `Tier ${input.action.execution_risk_tier} requires dual-party approval`,
          severity: "error",
        });
      }
      if (input.approval_record && input.approval_record.requester_identity === input.approval_record.approver_identity) {
        violations.push({
          code: "SELF_APPROVAL_FORBIDDEN",
          message: "Requester and approver must be distinct identities",
          severity: "error",
        });
      }
    }
    
    // Check NPE credential for Tier 2/3
    if (input.action.execution_risk_tier >= ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE) {
      if (!input.npe_credential) {
        violations.push({
          code: "NPE_CREDENTIAL_REQUIRED",
          message: `Tier ${input.action.execution_risk_tier} requires ephemeral NPE credential`,
          severity: "error",
        });
      } else if (new Date() > new Date(input.npe_credential.expires_at)) {
        violations.push({
          code: "NPE_CREDENTIAL_EXPIRED",
          message: "NPE credential expired",
          severity: "error",
        });
      }
    }
    
    // Add obligations
    if (input.action.execution_risk_tier >= ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE) {
      obligations.push({ type: "audit_log", parameters: { detail: "full" } });
    }
    if (input.action.execution_risk_tier === ExecutionRiskTier.TIER_3_NON_REVERSIBLE_SAFETY_CRITICAL) {
      obligations.push({ type: "require_secondary_approval", parameters: {} });
      obligations.push({ type: "notify", parameters: { channel: "security_operations" } });
    }
    
    const allow = violations.filter(v => v.severity === "error").length === 0;
    
    return {
      allow,
      decision_id: `DEC-${crypto.randomUUID()}`,
      reason: allow ? "Policy evaluation passed" : "Policy evaluation failed",
      violations,
      obligations,
      evaluated_at: new Date().toISOString(),
      policy_version: this.policyVersion,
    };
  }
  
  private matchPattern(target: string, pattern: string): boolean {
    if (pattern === "*") return true;
    if (pattern.endsWith("*")) {
      return target.startsWith(pattern.slice(0, -1));
    }
    if (pattern.startsWith("*")) {
      return target.endsWith(pattern.slice(1));
    }
    return target === pattern;
  }
  
  private generateCacheKey(input: PolicyDecisionInput): string {
    const hash = createHash("sha256");
    hash.update(JSON.stringify({
      task_id: input.task_id,
      plan_digest: input.plan_digest_sha256,
      tool_id: input.action.tool_id,
      targets: input.action.target_identifiers.sort(),
      tier: input.action.execution_risk_tier,
    }));
    return hash.digest("hex").slice(0, 16);
  }
}

// Export singleton
export const opaProxy = new OPAEnforcementProxy();

// Pre-register robotics assets for IEC 62443 demo
opaProxy.registerAsset({
  asset_id: "robot-cell-04-ctrl-a",
  asset_type: "robot_controller",
  zone: "safety_zone_04",
  conduit: "conduit_safety_04",
  safety_critical: true,
  owner: "robotics_integration_team",
  classification: "CUI",
});

opaProxy.registerAsset({
  asset_id: "robot-cell-04-welder-psu",
  asset_type: "welding_power_supply",
  zone: "safety_zone_04",
  conduit: "conduit_safety_04",
  safety_critical: true,
  owner: "robotics_integration_team",
  classification: "CUI",
});
