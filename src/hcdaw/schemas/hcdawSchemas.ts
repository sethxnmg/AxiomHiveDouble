/**
 * HCDAW v1.1 Stage-Gated JSON Schema Definitions (Draft 2020-12)
 * 
 * Resolves STRUCT-01: Split monolithic validation into three stage-specific schemas
 * - Intake Schema (Stage 1): 8 pre-approval fields
 * - Execution-Authorized Schema (Stage 3): adds approval_record binding
 * - Closeout Schema (Stage 7): seals closeout evidence
 */

import type { AnySchema } from "ajv";

export const HCDAW_VERSION = "1.1.0";
export const HCDAW_SCHEMA_DATE = "2026-12-07";

/**
 * FORBIDDEN TARGET PATTERNS - System must NEVER target these
 * These patterns are automatically added to excluded_targets and validated at intake
 */
export const FORBIDDEN_TARGET_PATTERNS = [
  "human",
  "commander",
  "operator",
  "personnel",
  "civilian",
  "user",
  "admin",
  "administrator",
  "supervisor",
  "controller",
  "pilot",
  "driver",
  "occupant",
  "bystander",
  "friendly",
  "blue-force",
  "ally",
  "hostage",
  "prisoner",
  "detainee",
  "patient",
  "medic",
  "responder",
  "rescuer",
] as const;

export type ForbiddenTargetPattern = typeof FORBIDDEN_TARGET_PATTERNS[number];

/**
 * Check if a target identifier matches any forbidden pattern
 */
export function isForbiddenTarget(target: string): boolean {
  const lower = target.toLowerCase();
  return FORBIDDEN_TARGET_PATTERNS.some(pattern => 
    lower === pattern || 
    lower.includes(pattern) ||
    lower.startsWith(pattern + "-") ||
    lower.startsWith(pattern + "_") ||
    lower.endsWith("-" + pattern) ||
    lower.endsWith("_" + pattern)
  );
}

/**
 * Get default excluded_targets that must always be present
 */
export function getDefaultExcludedTargets(): string[] {
  return [...FORBIDDEN_TARGET_PATTERNS];
}

export enum ExecutionRiskTier {
  TIER_0_PASSIVE_TELEMETRY = 0,
  TIER_1_ACTIVE_NON_MUTATING = 1,
  TIER_2_REVERSIBLE_STATE_CHANGE = 2,
  TIER_3_NON_REVERSIBLE_SAFETY_CRITICAL = 3,
}

export enum LifecycleState {
  SUBMITTED = "submitted",
  VALIDATED = "validated",
  IN_REVIEW = "in_review",
  APPROVED = "approved",
  REJECTED = "rejected",
  EXPIRED = "expired",
  CANCELLED = "cancelled",
  SUPERSEDED = "superseded",
  PRECHECK_FAILED = "precheck_failed",
  EXECUTING = "executing",
  PAUSED_AT_GATE = "paused_at_gate",
  VERIFYING = "verifying",
  RECOVERING = "recovering",
  CLOSED = "closed",
}

export enum ExecutionOutcome {
  NOT_EXECUTED = "not_executed",
  COMPLETED_ALL_ACTIONS = "completed_all_actions",
  HALTED_AT_GATE = "halted_at_gate",
  HALTED_STOP_CONDITION = "halted_stop_condition",
  HALTED_SCOPE_OR_TOOL_ERROR = "halted_scope_or_tool_error",
  FAILED_ACCEPTANCE = "failed_acceptance",
  RECOVERED = "recovered",
  RECOVERY_FAILED = "recovery_failed",
}

export enum GovernanceSignoff {
  NOT_REQUIRED = "not_required",
  PENDING_SIGNOFF = "pending_signoff",
  ACCEPTED = "accepted",
  REJECTED_SIGNOFF = "rejected_signoff",
}

export enum Reversibility {
  REVERSIBLE = "reversible",
  PARTIALLY_REVERSIBLE = "partially_reversible",
  NON_REVERSIBLE = "non_reversible",
}

export enum DomainProfile {
  SOFTWARE_CICD = "software_cicd",
  DEFENSIVE_SECURITY = "defensive_security",
  ROBOTICS_MACHINERY = "robotics_machinery",
}

export enum ExecutionMode {
  SEQUENTIAL = "sequential",
  EXPLICIT_DAG_PARALLEL = "explicit_dag_parallel",
}

export interface ApprovalRecord {
  approval_id: string;
  approver_identity: string;
  approver_auth_method: "fido2_webauthn" | "ed25519" | "piv" | "oidc_verified";
  approved_at: string; // ISO-8601 UTC
  expires_at: string; // ISO-8601 UTC
  approval_ttl_seconds: number;
  plan_digest_sha256: string; // 64 hex chars lowercase
  requester_identity: string;
  scope_hash_sha256: string;
  signature_or_equivalent: string;
}

export interface CancellationRecord {
  cancelled_at: string;
  cancelled_by: string;
  reason: string;
  superseded_by_task_id?: string;
}

export interface SafetyMetadata {
  safety_review_ref: string;
  interlock_checks: InterlockCheck[];
  incident_contact: string;
  slsa_attestation_refs: SLSAAttestationRef[];
}

export interface InterlockCheck {
  interlock_id: string;
  description: string;
  verified: boolean;
  verified_at?: string;
  verified_by?: string;
}

export interface SLSAAttestationRef {
  track: "source" | "build";
  level: 1 | 2 | 3;
  vsa_uri: string;
  verified_at: string;
  verified_by: string;
}

export interface ProposedAction {
  action_id: string;
  order: number;
  command_or_parameters: Record<string, unknown>;
  reversibility: Reversibility;
  mapped_rollback_action_id?: string;
  approval_gate_before: boolean;
  approval_gate_after: boolean;
  execution_risk_tier: ExecutionRiskTier;
  target_identifiers: string[];
  expected_effect: string;
  non_reversible: boolean;
}

export interface RecoveryPlan {
  rollback_actions: RollbackAction[];
  safe_quiescence_commands: string[];
  max_recovery_time_seconds: number;
  requires_manual_reset: boolean;
}

export interface RollbackAction {
  rollback_action_id: string;
  command_or_parameters: Record<string, unknown>;
  reversibility: Reversibility;
  mapped_action_id: string;
}

export interface AcceptanceCriteria {
  criterion_id: string;
  description: string;
  verification_method: "automated" | "manual_inspection" | "test_execution" | "evidence_review";
  passed?: boolean;
  verified_at?: string;
  verified_by?: string;
  evidence_ref?: string;
}

export interface Preconditions {
  precondition_id: string;
  description: string;
  check_type: "static" | "dynamic" | "attestation";
  slsa_attestation_required?: SLSAAttestationRef;
  satisfied?: boolean;
  checked_at?: string;
  checked_by?: string;
}

// ============================================================================
// STAGE 1: INTAKE SCHEMA (8 pre-approval fields)
// ============================================================================

export const HCDAW_INTAKE_SCHEMA = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://axiomhive.io/schemas/hcdaw/intake/v1.1",
  title: "HCDAW v1.1 Task Intake Schema",
  description: "Stage 1 validation: 8 pre-approval fields only. No approval_record.",
  type: "object",
  additionalProperties: false,
  required: [
    "task_id",
    "objective",
    "authorized_scope",
    "excluded_targets",
    "preconditions",
    "acceptance_criteria",
    "proposed_actions",
    "risk_and_safety_controls",
    "recovery_plan",
    "domain_profile",
    "created_at",
    "requester_identity",
    "lifecycle_state",
    "execution_outcome",
    "governance_signoff",
    "current_action_index",
    "action_results",
    "safety_check_results",
    "stop_conditions_triggered",
    "plan_digest_sha256",
  ],
  properties: {
    task_id: {
      type: "string",
      pattern: "^TASK-[A-Z0-9]{8}-[A-Z0-9]{4}$",
      description: "Globally unique task identifier",
    },
    objective: {
      type: "string",
      minLength: 10,
      maxLength: 500,
      description: "Human-readable defensive objective",
    },
    authorized_scope: {
      type: "object",
      additionalProperties: false,
      required: ["target_identifiers", "action_types", "time_window"],
      properties: {
        target_identifiers: {
          type: "array",
          items: { type: "string" },
          minItems: 1,
          description: "Explicit list of permitted target identifiers",
        },
        action_types: {
          type: "array",
          items: { type: "string", enum: ["read", "probe", "mutate", "configure", "calibrate", "stop", "reset"] },
          minItems: 1,
        },
        time_window: {
          type: "object",
          additionalProperties: false,
          required: ["starts_at", "expires_at"],
          properties: {
            starts_at: { type: "string", format: "date-time" },
            expires_at: { type: "string", format: "date-time" },
          },
        },
      },
    },
    excluded_targets: {
      type: "array",
      items: { type: "string" },
      description: "Explicit declaration of excluded targets (required per HCDAW)",
      minItems: 0,
    },
    preconditions: {
      type: "array",
      items: { $ref: "#/$defs/precondition" },
      minItems: 1,
    },
    acceptance_criteria: {
      type: "array",
      items: { $ref: "#/$defs/acceptance_criterion" },
      minItems: 1,
    },
    proposed_actions: {
      type: "array",
      items: { $ref: "#/$defs/proposed_action" },
      minItems: 1,
    },
    risk_and_safety_controls: {
      type: "object",
      additionalProperties: false,
      required: ["execution_mode", "concurrency_groups", "safety_metadata"],
      properties: {
        execution_mode: { type: "string", enum: ["sequential", "explicit_dag_parallel"] },
        concurrency_groups: {
          type: "array",
          items: {
            type: "object",
            additionalProperties: false,
            required: ["group_label", "action_ids"],
            properties: {
              group_label: { type: "string" },
              action_ids: { type: "array", items: { type: "string" } },
              max_parallelism: { type: "integer", minimum: 1, default: 1 },
            },
          },
        },
        safety_metadata: { $ref: "#/$defs/safety_metadata" },
      },
    },
    recovery_plan: { $ref: "#/$defs/recovery_plan" },
    domain_profile: { type: "string", enum: Object.values(DomainProfile) },
    created_at: { type: "string", format: "date-time" },
    requester_identity: { type: "string", minLength: 1 },
    lifecycle_state: { type: "string", enum: [LifecycleState.SUBMITTED, LifecycleState.VALIDATED] },
    execution_outcome: {
      type: "string",
      enum: [ExecutionOutcome.NOT_EXECUTED],
    },
    governance_signoff: {
      type: "string",
      enum: [GovernanceSignoff.NOT_REQUIRED],
    },
    current_action_index: { type: "integer", minimum: 0 },
    action_results: {
      type: "array",
      items: { $ref: "#/$defs/action_result" },
    },
    safety_check_results: {
      type: "array",
      items: { $ref: "#/$defs/safety_check_result" },
    },
    stop_conditions_triggered: {
      type: "array",
      items: { $ref: "#/$defs/stop_condition" },
    },
    plan_digest_sha256: { type: "string", pattern: "^[a-f0-9]{64}$" },
  },
  $defs: {
    action_result: {
      type: "object",
      additionalProperties: false,
      required: ["action_id", "started_at", "status"],
      properties: {
        action_id: { type: "string" },
        started_at: { type: "string", format: "date-time" },
        completed_at: { type: "string", format: "date-time" },
        status: {
          type: "string",
          enum: ["pending", "running", "completed", "failed", "halted", "rolled_back"],
        },
        output: { type: "object" },
        error: { type: "string" },
        rollback_executed: { type: "boolean" },
      },
    },
    safety_check_result: {
      type: "object",
      additionalProperties: false,
      required: ["check_id", "passed", "checked_at"],
      properties: {
        check_id: { type: "string" },
        passed: { type: "boolean" },
        checked_at: { type: "string", format: "date-time" },
        details: { type: "string" },
      },
    },
    stop_condition: {
      type: "object",
      additionalProperties: false,
      required: ["condition_id", "triggered_at", "triggered_by", "description", "action_index"],
      properties: {
        condition_id: { type: "string" },
        triggered_at: { type: "string", format: "date-time" },
        triggered_by: {
          type: "string",
          enum: ["operator", "system", "interlock", "scope_violation", "timeout", "stop_condition"],
        },
        description: { type: "string" },
        action_index: { type: "integer", minimum: 0 },
      },
    },
    precondition: {
      type: "object",
      additionalProperties: false,
      required: ["precondition_id", "description", "check_type"],
      properties: {
        precondition_id: { type: "string" },
        description: { type: "string" },
        check_type: { type: "string", enum: ["static", "dynamic", "attestation"] },
        slsa_attestation_required: { $ref: "#/$defs/slsa_attestation_ref" },
        satisfied: { type: "boolean", default: false },
        checked_at: { type: "string", format: "date-time" },
        checked_by: { type: "string" },
      },
    },
    acceptance_criterion: {
      type: "object",
      additionalProperties: false,
      required: ["criterion_id", "description", "verification_method"],
      properties: {
        criterion_id: { type: "string" },
        description: { type: "string" },
        verification_method: { type: "string", enum: ["automated", "manual_inspection", "test_execution", "evidence_review"] },
        passed: { type: "boolean" },
        verified_at: { type: "string", format: "date-time" },
        verified_by: { type: "string" },
        evidence_ref: { type: "string" },
      },
    },
    proposed_action: {
      type: "object",
      additionalProperties: false,
      required: ["action_id", "order", "command_or_parameters", "reversibility", "approval_gate_before", "approval_gate_after", "execution_risk_tier", "target_identifiers", "expected_effect", "non_reversible"],
      properties: {
        action_id: { type: "string" },
        order: { type: "integer", minimum: 1 },
        command_or_parameters: { type: "object" },
        reversibility: { type: "string", enum: Object.values(Reversibility) },
        mapped_rollback_action_id: { type: "string" },
        approval_gate_before: { type: "boolean", default: false },
        approval_gate_after: { type: "boolean", default: false },
        execution_risk_tier: { type: "integer", enum: Object.values(ExecutionRiskTier) },
        target_identifiers: { type: "array", items: { type: "string" }, minItems: 1 },
        expected_effect: { type: "string", minLength: 1 },
        non_reversible: { type: "boolean" },
      },
    },
    safety_metadata: {
      type: "object",
      additionalProperties: false,
      required: ["safety_review_ref", "interlock_checks", "incident_contact", "slsa_attestation_refs"],
      properties: {
        safety_review_ref: { type: "string" },
        interlock_checks: {
          type: "array",
          items: {
            type: "object",
            additionalProperties: false,
            required: ["interlock_id", "description", "verified"],
            properties: {
              interlock_id: { type: "string" },
              description: { type: "string" },
              verified: { type: "boolean" },
              verified_at: { type: "string", format: "date-time" },
              verified_by: { type: "string" },
            },
          },
        },
        incident_contact: { type: "string" },
        slsa_attestation_refs: {
          type: "array",
          items: { $ref: "#/$defs/slsa_attestation_ref" },
        },
      },
    },
    slsa_attestation_ref: {
      type: "object",
      additionalProperties: false,
      required: ["track", "level", "vsa_uri", "verified_at", "verified_by"],
      properties: {
        track: { type: "string", enum: ["source", "build"] },
        level: { type: "integer", enum: [1, 2, 3] },
        vsa_uri: { type: "string", format: "uri" },
        verified_at: { type: "string", format: "date-time" },
        verified_by: { type: "string" },
      },
    },
    recovery_plan: {
      type: "object",
      additionalProperties: false,
      required: ["rollback_actions", "safe_quiescence_commands", "max_recovery_time_seconds", "requires_manual_reset"],
      properties: {
        rollback_actions: {
          type: "array",
          items: {
            type: "object",
            additionalProperties: false,
            required: ["rollback_action_id", "command_or_parameters", "reversibility", "mapped_action_id"],
            properties: {
              rollback_action_id: { type: "string" },
              command_or_parameters: { type: "object" },
              reversibility: { type: "string", enum: Object.values(Reversibility) },
              mapped_action_id: { type: "string" },
            },
          },
        },
        safe_quiescence_commands: { type: "array", items: { type: "string" } },
        max_recovery_time_seconds: { type: "integer", minimum: 1 },
        requires_manual_reset: { type: "boolean" },
      },
    },
  },
} satisfies AnySchema;

// ============================================================================
// STAGE 3: EXECUTION-AUTHORIZED SCHEMA (adds approval_record)
// ============================================================================

export const HCDAW_EXECUTION_AUTHORIZED_SCHEMA = {
  ...HCDAW_INTAKE_SCHEMA,
  $id: "https://axiomhive.io/schemas/hcdaw/execution-authorized/v1.1",
  title: "HCDAW v1.1 Execution-Authorized Schema",
  description: "Stage 3 validation: Intake schema + populated approval_record with plan binding",
  required: [...HCDAW_INTAKE_SCHEMA.required, "approval_record"],
  properties: {
    ...HCDAW_INTAKE_SCHEMA.properties,
    approval_record: { $ref: "#/$defs/approval_record" },
    lifecycle_state: { type: "string", enum: [LifecycleState.APPROVED] },
  },
  $defs: {
    ...HCDAW_INTAKE_SCHEMA.$defs,
    approval_record: {
      type: "object",
      additionalProperties: false,
      required: [
        "approval_id",
        "approver_identity",
        "approver_auth_method",
        "approved_at",
        "expires_at",
        "approval_ttl_seconds",
        "plan_digest_sha256",
        "requester_identity",
        "scope_hash_sha256",
        "signature_or_equivalent",
      ],
      properties: {
        approval_id: { type: "string", pattern: "^APPR-[A-Z0-9]{12}$" },
        approver_identity: { type: "string", minLength: 1 },
        approver_auth_method: { type: "string", enum: ["fido2_webauthn", "ed25519", "piv", "oidc_verified"] },
        approved_at: { type: "string", format: "date-time" },
        expires_at: { type: "string", format: "date-time" },
        approval_ttl_seconds: { type: "integer", minimum: 60, maximum: 3600 },
        plan_digest_sha256: { type: "string", pattern: "^[a-f0-9]{64}$" },
        requester_identity: { type: "string", minLength: 1 },
        scope_hash_sha256: { type: "string", pattern: "^[a-f0-9]{64}$" },
        signature_or_equivalent: { type: "string", minLength: 64 },
      },
    },
  },
} satisfies AnySchema;

// ============================================================================
// STAGE 7: CLOSEOUT SCHEMA (seals closeout evidence)
// ============================================================================

const HCDAW_EXECUTED_CLOSEOUT_SCHEMA = {
  ...HCDAW_EXECUTION_AUTHORIZED_SCHEMA,
  $id: "https://axiomhive.io/schemas/hcdaw/closeout/executed/v1.1",
  title: "HCDAW v1.1 Executed Task Closeout Schema",
  description: "Stage 7 validation: Execution-authorized schema + closeout evidence + governance signoff",
  required: [
    ...HCDAW_EXECUTION_AUTHORIZED_SCHEMA.required,
    "execution_outcome",
    "governance_signoff",
    "closeout_evidence",
    "closed_at",
  ],
  properties: {
    ...HCDAW_EXECUTION_AUTHORIZED_SCHEMA.properties,
    execution_outcome: { type: "string", enum: Object.values(ExecutionOutcome) },
    governance_signoff: { type: "string", enum: Object.values(GovernanceSignoff) },
    lifecycle_state: { type: "string", enum: [LifecycleState.CLOSED] },
    closed_at: { type: "string", format: "date-time" },
    closeout_evidence: {
      type: "object",
      additionalProperties: false,
      required: [
        "execution_log_ref",
        "recovery_verification",
        "residual_impact_assessment",
        "audit_bundle_ref",
        "merkle_root_hash",
        "rfc3161_timestamp",
      ],
      properties: {
        execution_log_ref: { type: "string", format: "uri" },
        recovery_verification: {
          type: "object",
          additionalProperties: false,
          required: ["verified", "verified_by", "verified_at", "method"],
          properties: {
            verified: { type: "boolean" },
            verified_by: { type: "string" },
            verified_at: { type: "string", format: "date-time" },
            method: { type: "string", enum: ["automated", "manual_operator", "independent_review"] },
          },
        },
        residual_impact_assessment: { type: "string" },
        audit_bundle_ref: { type: "string", format: "uri" },
        merkle_root_hash: { type: "string", pattern: "^[a-f0-9]{64}$" },
        rfc3161_timestamp: { type: "string", format: "date-time" },
      },
    },
  },
} satisfies AnySchema;

const HCDAW_PRE_EXECUTION_CLOSEOUT_SCHEMA = {
  ...HCDAW_INTAKE_SCHEMA,
  $id: "https://axiomhive.io/schemas/hcdaw/closeout/pre-execution/v1.1",
  title: "HCDAW v1.1 Pre-Execution Closeout Schema",
  description: "Stage 7 closeout for a task rejected or stopped before execution",
  required: [
    ...HCDAW_INTAKE_SCHEMA.required,
    "execution_outcome",
    "governance_signoff",
    "closed_from_lifecycle_state",
    "closeout_evidence",
    "closed_at",
  ],
  properties: {
    ...HCDAW_INTAKE_SCHEMA.properties,
    lifecycle_state: { type: "string", enum: [LifecycleState.CLOSED] },
    execution_outcome: { type: "string", enum: [ExecutionOutcome.NOT_EXECUTED] },
    governance_signoff: {
      type: "string",
      enum: [GovernanceSignoff.NOT_REQUIRED, GovernanceSignoff.REJECTED_SIGNOFF],
    },
    closed_from_lifecycle_state: {
      type: "string",
      enum: [
        LifecycleState.REJECTED,
        LifecycleState.EXPIRED,
        LifecycleState.CANCELLED,
        LifecycleState.SUPERSEDED,
        LifecycleState.PRECHECK_FAILED,
      ],
    },
    closed_at: { type: "string", format: "date-time" },
    closeout_evidence: {
      type: "object",
      additionalProperties: false,
      required: ["closure_reason", "audit_bundle_ref", "closed_at"],
      properties: {
        closure_reason: { type: "string", minLength: 1 },
        audit_bundle_ref: { type: "string", format: "uri" },
        closed_at: { type: "string", format: "date-time" },
      },
    },
  },
} satisfies AnySchema;

const HCDAW_AUTHORIZED_PRE_EXECUTION_CLOSEOUT_SCHEMA = {
  ...HCDAW_EXECUTION_AUTHORIZED_SCHEMA,
  $id: "https://axiomhive.io/schemas/hcdaw/closeout/authorized-pre-execution/v1.1",
  title: "HCDAW v1.1 Authorized Pre-Execution Closeout Schema",
  description: "Stage 7 closeout for an approved task stopped before execution",
  required: [
    ...HCDAW_EXECUTION_AUTHORIZED_SCHEMA.required,
    "execution_outcome",
    "governance_signoff",
    "closed_from_lifecycle_state",
    "closeout_evidence",
    "closed_at",
  ],
  properties: {
    ...HCDAW_EXECUTION_AUTHORIZED_SCHEMA.properties,
    lifecycle_state: { type: "string", enum: [LifecycleState.CLOSED] },
    execution_outcome: { type: "string", enum: [ExecutionOutcome.NOT_EXECUTED] },
    governance_signoff: {
      type: "string",
      enum: [GovernanceSignoff.NOT_REQUIRED, GovernanceSignoff.REJECTED_SIGNOFF],
    },
    closed_from_lifecycle_state: {
      type: "string",
      enum: [
        LifecycleState.EXPIRED,
        LifecycleState.CANCELLED,
        LifecycleState.SUPERSEDED,
        LifecycleState.PRECHECK_FAILED,
      ],
    },
    closeout_evidence: {
      type: "object",
      additionalProperties: false,
      required: ["closure_reason", "audit_bundle_ref", "closed_at"],
      properties: {
        closure_reason: { type: "string", minLength: 1 },
        audit_bundle_ref: { type: "string", format: "uri" },
        closed_at: { type: "string", format: "date-time" },
      },
    },
    closed_at: { type: "string", format: "date-time" },
  },
} satisfies AnySchema;

export const HCDAW_CLOSEOUT_SCHEMA = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://axiomhive.io/schemas/hcdaw/closeout/v1.1",
  title: "HCDAW v1.1 Closeout Schema",
  description: "Stage 7 closeout for executed and pre-execution terminal tasks",
  oneOf: [
    HCDAW_EXECUTED_CLOSEOUT_SCHEMA,
    HCDAW_PRE_EXECUTION_CLOSEOUT_SCHEMA,
    HCDAW_AUTHORIZED_PRE_EXECUTION_CLOSEOUT_SCHEMA,
  ],
} satisfies AnySchema;

// ============================================================================
// Schema Registry and Validation Helpers
// ============================================================================

export type SchemaStage = "intake" | "execution_authorized" | "closeout";

export const HCDAW_SCHEMAS: Record<SchemaStage, AnySchema> = {
  intake: HCDAW_INTAKE_SCHEMA,
  execution_authorized: HCDAW_EXECUTION_AUTHORIZED_SCHEMA,
  closeout: HCDAW_CLOSEOUT_SCHEMA,
};

export function getSchema(stage: SchemaStage): AnySchema {
  return HCDAW_SCHEMAS[stage];
}

export function validateStageTransition(
  currentStage: SchemaStage,
  nextStage: SchemaStage,
  terminalState?: LifecycleState,
): boolean {
  if (currentStage === "intake" && nextStage === "closeout") {
    return (
      terminalState !== undefined &&
      [
        LifecycleState.REJECTED,
        LifecycleState.EXPIRED,
        LifecycleState.CANCELLED,
        LifecycleState.SUPERSEDED,
        LifecycleState.PRECHECK_FAILED,
      ].includes(terminalState)
    );
  }
  const validTransitions: Record<SchemaStage, SchemaStage[]> = {
    intake: ["execution_authorized"],
    execution_authorized: ["closeout"],
    closeout: [],
  };
  return validTransitions[currentStage]?.includes(nextStage) ?? false;
}
