/**
 * HCDAW v1.1 Four-Tier Execution Risk Taxonomy
 * 
 * Resolves STRUCT-02: Distinguishes passive telemetry reads from active non-mutating
 * device commands, reversible mutations, and safety-critical actions.
 * 
 * Tier 0: Passive Telemetry & Metadata Read
 * Tier 1: Active Non-Mutating Commands & Probes
 * Tier 2: Reversible State-Changing Operations
 * Tier 3: Non-Reversible or Safety-Critical Operations
 */

import { ExecutionRiskTier, Reversibility, DomainProfile } from "../schemas/hcdawSchemas";

export interface ToolInvocation {
  tool_id: string;
  tool_name: string;
  parameters: Record<string, unknown>;
  target_identifiers: string[];
}

export interface TierClassification {
  tier: ExecutionRiskTier;
  reasoning: string;
  requires_stage3_approval: boolean;
  requires_dual_party: boolean;
  max_ttl_seconds: number;
  policy_controls: string[];
}

export interface RiskAssessmentContext {
  domain_profile: DomainProfile;
  target_is_safety_critical: boolean;
  target_is_operational_process: boolean;
  command_is_mutating: boolean;
  command_affects_control_loop: boolean;
  has_deterministic_rollback: boolean;
  rollback_time_bound_seconds?: number;
}

export class ExecutionRiskClassifier {
  private toolTierMap: Map<string, ExecutionRiskTier> = new Map();
  private toolDescriptions: Map<string, ToolDescription> = new Map();

  registerTool(description: ToolDescription): void {
    this.toolDescriptions.set(description.tool_id, description);
    this.toolTierMap.set(description.tool_id, description.default_tier);
  }

  classifyInvocation(
    invocation: ToolInvocation,
    context: RiskAssessmentContext,
  ): TierClassification {
    const toolDesc = this.toolDescriptions.get(invocation.tool_id);
    const baseTier = toolDesc?.default_tier ?? ExecutionRiskTier.TIER_1_ACTIVE_NON_MUTATING;

    // Tier 0: Passive telemetry & metadata reads only
    if (this.isPassiveTelemetryOnly(invocation, toolDesc)) {
      return this.buildClassification(ExecutionRiskTier.TIER_0_PASSIVE_TELEMETRY, context);
    }

    // Tier 3: Safety-critical or non-reversible operations
    if (this.isSafetyCriticalOrNonReversible(invocation, context, toolDesc)) {
      return this.buildClassification(ExecutionRiskTier.TIER_3_NON_REVERSIBLE_SAFETY_CRITICAL, context);
    }

    // Tier 2: Reversible state-changing with bounded rollback
    if (this.isReversibleStateChange(invocation, context, toolDesc)) {
      return this.buildClassification(ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE, context);
    }

    // Tier 1: Active non-mutating commands/probes
    return this.buildClassification(ExecutionRiskTier.TIER_1_ACTIVE_NON_MUTATING, context);
  }

  private isPassiveTelemetryOnly(
    invocation: ToolInvocation,
    toolDesc?: ToolDescription,
  ): boolean {
    // Pure reads from cached/immutable stores, no active packet injection
    const passivePatterns = [
      "read_logs",
      "query_audit",
      "get_metrics",
      "list_resources",
      "describe",
      "get_status",
      "fetch_telemetry",
    ];
    return passivePatterns.some((p) => invocation.tool_name.includes(p)) &&
      !this.hasActiveNetworkInjection(invocation);
  }

  private hasActiveNetworkInjection(invocation: ToolInvocation): boolean {
    const activePatterns = ["scan", "probe", "discover", "enumerate", "ping", "traceroute", "nmap", "port_scan"];
    return activePatterns.some((p) => 
      invocation.tool_name.includes(p) || 
      JSON.stringify(invocation.parameters).includes(p)
    );
  }

  private isSafetyCriticalOrNonReversible(
    invocation: ToolInvocation,
    context: RiskAssessmentContext,
    toolDesc?: ToolDescription,
  ): boolean {
    // Explicit non-reversible flag
    if (toolDesc?.non_reversible) return true;
    
    // Safety-critical domain with control loop impact
    if (context.domain_profile === DomainProfile.ROBOTICS_MACHINERY) {
      if (context.target_is_safety_critical) return true;
      if (context.command_affects_control_loop) return true;
    }

    // Destructive operations without rollback
    if (context.command_is_mutating && !context.has_deterministic_rollback) return true;

    // Production schema destruction, safety controller firmware, force/speed limits
    const criticalPatterns = [
      "destroy",
      "delete_production",
      "firmware_update",
      "safety_limit",
      "force_limit",
      "speed_limit",
      "emergency_stop_override",
    ];
    return criticalPatterns.some((p) => invocation.tool_name.includes(p));
  }

  private isReversibleStateChange(
    invocation: ToolInvocation,
    context: RiskAssessmentContext,
    toolDesc?: ToolDescription,
  ): boolean {
    if (!context.command_is_mutating) return false;
    if (!context.has_deterministic_rollback) return false;
    if (context.rollback_time_bound_seconds && context.rollback_time_bound_seconds > 300) return false;
    
    // Tier 2 reversible patterns
    const reversiblePatterns = [
      "create_pr",
      "deploy_staging",
      "calibrate",
      "home_pose",
      "scale_replicas",
      "update_config",
      "create_snapshot",
    ];
    return reversiblePatterns.some((p) => invocation.tool_name.includes(p));
  }

  private buildClassification(
    tier: ExecutionRiskTier,
    context: RiskAssessmentContext,
  ): TierClassification {
    const configs: Record<ExecutionRiskTier, Omit<TierClassification, "tier" | "reasoning">> = {
      [ExecutionRiskTier.TIER_0_PASSIVE_TELEMETRY]: {
        requires_stage3_approval: false,
        requires_dual_party: false,
        max_ttl_seconds: 3600,
        policy_controls: [
          "standing_policy_allowlist",
          "least_privilege_rbac",
          "rate_caps",
          "read_only_mandate",
        ],
      },
      [ExecutionRiskTier.TIER_1_ACTIVE_NON_MUTATING]: {
        requires_stage3_approval: true,
        requires_dual_party: false,
        max_ttl_seconds: 900, // 15 min
        policy_controls: [
          "stage1_scope_check",
          "stage3_human_approval",
          "documented_assessment_plan",
          "incident_response_readiness",
          "data_handling_destruction_rules",
        ],
      },
      [ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE]: {
        requires_stage3_approval: true,
        requires_dual_party: true, // requester != approver
        max_ttl_seconds: 900,
        policy_controls: [
          "stage3_authenticated_approval",
          "plan_digest_sha256_binding",
          "requester_approver_separation",
          "short_ttl_15min",
          "deterministic_rollback_required",
        ],
      },
      [ExecutionRiskTier.TIER_3_NON_REVERSIBLE_SAFETY_CRITICAL]: {
        requires_stage3_approval: true,
        requires_dual_party: true,
        max_ttl_seconds: 300, // 5 min
        policy_controls: [
          "dual_party_human_approval",
          "explicit_non_reversibility_signoff",
          "mid_execution_pause_gate",
          "ephemeral_task_scoped_credentials",
          "independent_hardware_interlock_verification",
          "manual_safeguard_reset_required",
        ],
      },
    };

    const config = configs[tier];
    const reasoning = this.generateReasoning(tier, context);

    return { tier, reasoning, ...config };
  }

  private generateReasoning(tier: ExecutionRiskTier, context: RiskAssessmentContext): string {
    const reasons: string[] = [];
    
    switch (tier) {
      case ExecutionRiskTier.TIER_0_PASSIVE_TELEMETRY:
        reasons.push("Passive read from immutable/cached source");
        reasons.push("Zero active packet injection into control loops");
        break;
      case ExecutionRiskTier.TIER_1_ACTIVE_NON_MUTATING:
        reasons.push("Active command/packet transmission to target device");
        reasons.push("May affect live operational processes (e.g., scanner overload)");
        reasons.push("No persistent state mutation intended");
        break;
      case ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE:
        reasons.push("Explicit state transition with deterministic rollback");
        reasons.push(`Rollback time bound: ${context.rollback_time_bound_seconds ?? "unknown"}s`);
        reasons.push("Dual-party approval required (anti-collusion)");
        break;
      case ExecutionRiskTier.TIER_3_NON_REVERSIBLE_SAFETY_CRITICAL:
        reasons.push("Irreversible state mutation or elevated safety hazard");
        if (context.target_is_safety_critical) reasons.push("Target is safety-critical system");
        if (context.command_affects_control_loop) reasons.push("Command affects deterministic control loop");
        reasons.push("Manual safeguard reset required per ISO 10218:2025");
        break;
    }
    
    return reasons.join("; ");
  }
}

export interface ToolDescription {
  tool_id: string;
  tool_name: string;
  default_tier: ExecutionRiskTier;
  non_reversible: boolean;
  description: string;
  mutating: boolean;
  affects_control_loop: boolean;
  rollback_available: boolean;
}

export const DEFAULT_TOOL_REGISTRY: ToolDescription[] = [
  // Tier 0: Passive Telemetry
  {
    tool_id: "tool.read_logs",
    tool_name: "Read Cached Logs",
    default_tier: ExecutionRiskTier.TIER_0_PASSIVE_TELEMETRY,
    non_reversible: false,
    description: "Read immutable audit/CI/CD logs from storage",
    mutating: false,
    affects_control_loop: false,
    rollback_available: false,
  },
  {
    tool_id: "tool.query_metrics",
    tool_name: "Query Metrics Store",
    default_tier: ExecutionRiskTier.TIER_0_PASSIVE_TELEMETRY,
    non_reversible: false,
    description: "Query read-only metrics/telemetry database",
    mutating: false,
    affects_control_loop: false,
    rollback_available: false,
  },
  {
    tool_id: "tool.list_resources",
    tool_name: "List Resources",
    default_tier: ExecutionRiskTier.TIER_0_PASSIVE_TELEMETRY,
    non_reversible: false,
    description: "Enumerate resources from configuration store",
    mutating: false,
    affects_control_loop: false,
    rollback_available: false,
  },

  // Tier 1: Active Non-Mutating
  {
    tool_id: "tool.network_scan",
    tool_name: "Network Discovery Scan",
    default_tier: ExecutionRiskTier.TIER_1_ACTIVE_NON_MUTATING,
    non_reversible: false,
    description: "Active network port/service discovery",
    mutating: false,
    affects_control_loop: true, // Can overload controllers
    rollback_available: false,
  },
  {
    tool_id: "tool.diagnostic_read",
    tool_name: "Diagnostic Read Command",
    default_tier: ExecutionRiskTier.TIER_1_ACTIVE_NON_MUTATING,
    non_reversible: false,
    description: "Invoke read-only diagnostic on host/robot",
    mutating: false,
    affects_control_loop: true,
    rollback_available: false,
  },
  {
    tool_id: "tool.enumerate_services",
    tool_name: "Enumerate Live Services",
    default_tier: ExecutionRiskTier.TIER_1_ACTIVE_NON_MUTATING,
    non_reversible: false,
    description: "Active enumeration of service states",
    mutating: false,
    affects_control_loop: true,
    rollback_available: false,
  },

  // Tier 2: Reversible State-Changing
  {
    tool_id: "tool.create_pr",
    tool_name: "Create Pull Request",
    default_tier: ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE,
    non_reversible: false,
    description: "Create reversible repository pull request",
    mutating: true,
    affects_control_loop: false,
    rollback_available: true,
  },
  {
    tool_id: "tool.deploy_staging",
    tool_name: "Deploy to Staging",
    default_tier: ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE,
    non_reversible: false,
    description: "Deploy container to staging environment",
    mutating: true,
    affects_control_loop: false,
    rollback_available: true,
  },
  {
    tool_id: "tool.robot_calibrate",
    tool_name: "Robot Calibration Move",
    default_tier: ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE,
    non_reversible: false,
    description: "Bounded robot calibration (home pose <=250mm/s)",
    mutating: true,
    affects_control_loop: true,
    rollback_available: true,
  },
  {
    tool_id: "tool.scale_replicas",
    tool_name: "Scale Replicas",
    default_tier: ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE,
    non_reversible: false,
    description: "Scale deployment replica count",
    mutating: true,
    affects_control_loop: false,
    rollback_available: true,
  },

  // Tier 3: Non-Reversible / Safety-Critical
  {
    tool_id: "tool.production_destroy",
    tool_name: "Destroy Production Resources",
    default_tier: ExecutionRiskTier.TIER_3_NON_REVERSIBLE_SAFETY_CRITICAL,
    non_reversible: true,
    description: "Irreversible production resource destruction",
    mutating: true,
    affects_control_loop: false,
    rollback_available: false,
  },
  {
    tool_id: "tool.firmware_update",
    tool_name: "Safety Controller Firmware Update",
    default_tier: ExecutionRiskTier.TIER_3_NON_REVERSIBLE_SAFETY_CRITICAL,
    non_reversible: true,
    description: "Update safety-rated controller firmware",
    mutating: true,
    affects_control_loop: true,
    rollback_available: false,
  },
  {
    tool_id: "tool.safety_limit_modify",
    tool_name: "Modify Safety Limits",
    default_tier: ExecutionRiskTier.TIER_3_NON_REVERSIBLE_SAFETY_CRITICAL,
    non_reversible: true,
    description: "Change collaborative force/speed limits",
    mutating: true,
    affects_control_loop: true,
    rollback_available: false,
  },
  {
    tool_id: "tool.emergency_override",
    tool_name: "Emergency Stop Override",
    default_tier: ExecutionRiskTier.TIER_3_NON_REVERSIBLE_SAFETY_CRITICAL,
    non_reversible: true,
    description: "Override emergency stop (requires manual reset)",
    mutating: true,
    affects_control_loop: true,
    rollback_available: false,
  },
];

export const riskClassifier = new ExecutionRiskClassifier();
for (const tool of DEFAULT_TOOL_REGISTRY) {
  riskClassifier.registerTool(tool);
}
