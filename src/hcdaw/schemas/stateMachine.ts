/**
 * HCDAW v1.1 Three-Orthogonal-State Task State Machine
 * 
 * Resolves STRUCT-04: Decouples task tracking into three independent dimensions:
 * - lifecycle_state: Position across 7-stage FSM
 * - execution_outcome: What transpired operationally during Stages 5-6
 * - governance_signoff: Stage 7 authorized operator attestation
 * 
 * Pre-execution rejections (rejected, expired, cancelled, superseded, precheck_failed)
 * transition directly to CLOSED without entering Stage 5.
 */

import {
  LifecycleState,
  ExecutionOutcome,
  GovernanceSignoff,
  DomainProfile,
  Reversibility,
  ExecutionRiskTier,
} from "./hcdawSchemas";

export interface HCDAWTask {
  // Core identifiers
  task_id: string;
  objective: string;
  
  // Three orthogonal state dimensions
  lifecycle_state: LifecycleState;
  execution_outcome: ExecutionOutcome;
  governance_signoff: GovernanceSignoff;
  
  // Stage 1: Intake (pre-approval)
  authorized_scope: AuthorizedScope;
  excluded_targets: string[];
  preconditions: Precondition[];
  acceptance_criteria: AcceptanceCriterion[];
  proposed_actions: ProposedAction[];
  risk_and_safety_controls: RiskAndSafetyControls;
  recovery_plan: RecoveryPlan;
  domain_profile: DomainProfile;
  created_at: string;
  requester_identity: string;
  plan_digest_sha256: string;
  
  // Stage 3: Execution-Authorized (adds approval_record)
  approval_record?: ApprovalRecord;
  
  // Stage 4-6: Execution tracking
  current_action_index: number;
  action_results: ActionResult[];
  safety_check_results: SafetyCheckResult[];
  stop_conditions_triggered: StopCondition[];
  
  // Stage 7: Closeout
  closeout_evidence?: CloseoutEvidence;
  closed_at?: string;
}

export interface AuthorizedScope {
  target_identifiers: string[];
  action_types: string[];
  time_window: {
    starts_at: string;
    expires_at: string;
  };
}

export interface Precondition {
  precondition_id: string;
  description: string;
  check_type: "static" | "dynamic" | "attestation";
  slsa_attestation_required?: SLSAAttestationRef;
  satisfied: boolean;
  checked_at?: string;
  checked_by?: string;
}

export interface AcceptanceCriterion {
  criterion_id: string;
  description: string;
  verification_method: "automated" | "manual_inspection" | "test_execution" | "evidence_review";
  passed?: boolean;
  verified_at?: string;
  verified_by?: string;
  evidence_ref?: string;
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

export interface RiskAndSafetyControls {
  execution_mode: "sequential" | "explicit_dag_parallel";
  concurrency_groups: ConcurrencyGroup[];
  safety_metadata: SafetyMetadata;
}

export interface ConcurrencyGroup {
  group_label: string;
  action_ids: string[];
  max_parallelism: number;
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

export interface ApprovalRecord {
  approval_id: string;
  approver_identity: string;
  approver_auth_method: "fido2_webauthn" | "ed25519" | "piv" | "oidc_verified";
  approved_at: string;
  expires_at: string;
  approval_ttl_seconds: number;
  plan_digest_sha256: string;
  requester_identity: string;
  scope_hash_sha256: string;
  signature_or_equivalent: string;
}

export interface ActionResult {
  action_id: string;
  started_at: string;
  completed_at?: string;
  status: "pending" | "running" | "completed" | "failed" | "halted" | "rolled_back";
  output?: Record<string, unknown>;
  error?: string;
  rollback_executed?: boolean;
}

export interface SafetyCheckResult {
  check_id: string;
  passed: boolean;
  checked_at: string;
  details?: string;
}

export interface StopCondition {
  condition_id: string;
  triggered_at: string;
  triggered_by: "operator" | "system" | "interlock" | "scope_violation" | "timeout" | "stop_condition";
  description: string;
  action_index: number;
}

export interface CloseoutEvidence {
  execution_log_ref: string;
  recovery_verification: RecoveryVerification;
  residual_impact_assessment: string;
  audit_bundle_ref: string;
  merkle_root_hash: string;
  rfc3161_timestamp: string;
}

export interface RecoveryVerification {
  verified: boolean;
  verified_by: string;
  verified_at: string;
  method: "automated" | "manual_operator" | "independent_review";
}

// ============================================================================
// State Machine Transitions
// ============================================================================

export type ValidLifecycleTransition = {
  from: LifecycleState;
  to: LifecycleState;
  stage: number;
  description: string;
};

export const LIFECYCLE_TRANSITIONS: ValidLifecycleTransition[] = [
  // Stage 1: Intake Validation
  { from: LifecycleState.SUBMITTED, to: LifecycleState.VALIDATED, stage: 1, description: "Intake schema validation passed" },
  { from: LifecycleState.SUBMITTED, to: LifecycleState.REJECTED, stage: 1, description: "Intake validation failed" },
  { from: LifecycleState.SUBMITTED, to: LifecycleState.PRECHECK_FAILED, stage: 1, description: "Pre-execution checks failed" },
  
  // Stage 2: Impact Review (no lifecycle change, stays VALIDATED)
  
  // Stage 3: Human Approval
  { from: LifecycleState.VALIDATED, to: LifecycleState.IN_REVIEW, stage: 3, description: "Entering operator review" },
  { from: LifecycleState.IN_REVIEW, to: LifecycleState.APPROVED, stage: 3, description: "Operator approved with plan binding" },
  { from: LifecycleState.IN_REVIEW, to: LifecycleState.REJECTED, stage: 3, description: "Operator rejected" },
  
  // Stage 4: Pre-Execution Checks
  { from: LifecycleState.APPROVED, to: LifecycleState.EXECUTING, stage: 4, description: "All pre-execution checks passed" },
  { from: LifecycleState.APPROVED, to: LifecycleState.EXPIRED, stage: 4, description: "Approval TTL expired" },
  { from: LifecycleState.APPROVED, to: LifecycleState.CANCELLED, stage: 4, description: "Cancelled by operator" },
  { from: LifecycleState.APPROVED, to: LifecycleState.SUPERSEDED, stage: 4, description: "Superseded by newer task" },
  { from: LifecycleState.APPROVED, to: LifecycleState.PRECHECK_FAILED, stage: 4, description: "Safety interlock or precondition failed" },
  
  // Stage 5: Execution
  { from: LifecycleState.EXECUTING, to: LifecycleState.PAUSED_AT_GATE, stage: 5, description: "Mid-execution approval gate" },
  { from: LifecycleState.PAUSED_AT_GATE, to: LifecycleState.EXECUTING, stage: 5, description: "Gate cleared, continuing execution" },
  { from: LifecycleState.EXECUTING, to: LifecycleState.VERIFYING, stage: 5, description: "All actions completed, verifying acceptance" },
  { from: LifecycleState.PAUSED_AT_GATE, to: LifecycleState.RECOVERING, stage: 5, description: "Stop condition triggered, initiating recovery" },
  { from: LifecycleState.EXECUTING, to: LifecycleState.RECOVERING, stage: 5, description: "Failure detected, initiating recovery" },
  
  // Stage 6: Recovery/Verification
  { from: LifecycleState.VERIFYING, to: LifecycleState.CLOSED, stage: 6, description: "Acceptance criteria satisfied" },
  { from: LifecycleState.RECOVERING, to: LifecycleState.CLOSED, stage: 6, description: "Recovery completed" },
  { from: LifecycleState.RECOVERING, to: LifecycleState.CLOSED, stage: 6, description: "Recovery failed" },
  
  // Pre-execution terminal states (direct to CLOSED)
  { from: LifecycleState.REJECTED, to: LifecycleState.CLOSED, stage: 7, description: "Rejected task closed" },
  { from: LifecycleState.EXPIRED, to: LifecycleState.CLOSED, stage: 7, description: "Expired task closed" },
  { from: LifecycleState.CANCELLED, to: LifecycleState.CLOSED, stage: 7, description: "Cancelled task closed" },
  { from: LifecycleState.SUPERSEDED, to: LifecycleState.CLOSED, stage: 7, description: "Superseded task closed" },
  { from: LifecycleState.PRECHECK_FAILED, to: LifecycleState.CLOSED, stage: 7, description: "Pre-check failed task closed" },
];

export function isValidLifecycleTransition(
  from: LifecycleState,
  to: LifecycleState,
): { valid: boolean; stage?: number; description?: string } {
  const transition = LIFECYCLE_TRANSITIONS.find(
    (t) => t.from === from && t.to === to,
  );
  return transition
    ? { valid: true, stage: transition.stage, description: transition.description }
    : { valid: false };
}

export function getValidNextStates(current: LifecycleState): LifecycleState[] {
  return LIFECYCLE_TRANSITIONS
    .filter((t) => t.from === current)
    .map((t) => t.to);
}

export function isTerminalState(state: LifecycleState): boolean {
  return state === LifecycleState.CLOSED;
}

export function isPreExecutionTerminalState(state: LifecycleState): boolean {
  return [
    LifecycleState.REJECTED,
    LifecycleState.EXPIRED,
    LifecycleState.CANCELLED,
    LifecycleState.SUPERSEDED,
    LifecycleState.PRECHECK_FAILED,
  ].includes(state);
}

export function isExecutionState(state: LifecycleState): boolean {
  return [
    LifecycleState.EXECUTING,
    LifecycleState.PAUSED_AT_GATE,
    LifecycleState.VERIFYING,
    LifecycleState.RECOVERING,
  ].includes(state);
}

// ============================================================================
// Execution Outcome Mapping
// ============================================================================

export function mapLifecycleToExecutionOutcome(
  lifecycleState: LifecycleState,
  stopConditions: StopCondition[],
  acceptanceCriteria: AcceptanceCriterion[],
): ExecutionOutcome {
  // Pre-execution terminal states
  if (isPreExecutionTerminalState(lifecycleState)) {
    return ExecutionOutcome.NOT_EXECUTED;
  }
  
  // During execution
  if (lifecycleState === LifecycleState.EXECUTING || lifecycleState === LifecycleState.PAUSED_AT_GATE) {
    return ExecutionOutcome.NOT_EXECUTED; // Still in progress
  }
  
  // Halted at gate
  if (lifecycleState === LifecycleState.PAUSED_AT_GATE && stopConditions.some(s => s.triggered_by === "operator")) {
    return ExecutionOutcome.HALTED_AT_GATE;
  }
  
  // Stop condition triggered
  if (stopConditions.length > 0) {
    const lastStop = stopConditions[stopConditions.length - 1];
    if (lastStop.triggered_by === "stop_condition" || lastStop.triggered_by === "system") {
      return ExecutionOutcome.HALTED_STOP_CONDITION;
    }
    if (lastStop.triggered_by === "scope_violation" || lastStop.triggered_by === "timeout") {
      return ExecutionOutcome.HALTED_SCOPE_OR_TOOL_ERROR;
    }
  }
  
  // Verification phase
  if (lifecycleState === LifecycleState.VERIFYING) {
    const allPassed = acceptanceCriteria.every(ac => ac.passed === true);
    return allPassed ? ExecutionOutcome.COMPLETED_ALL_ACTIONS : ExecutionOutcome.FAILED_ACCEPTANCE;
  }
  
  // Recovery phase
  if (lifecycleState === LifecycleState.RECOVERING) {
    // Would need recovery result to determine
    return ExecutionOutcome.RECOVERING; // Intermediate
  }
  
  // Closed - determine from evidence
  if (lifecycleState === LifecycleState.CLOSED) {
    // This would be set based on closeout evidence
    return ExecutionOutcome.NOT_EXECUTED; // Placeholder
  }
  
  return ExecutionOutcome.NOT_EXECUTED;
}

// ============================================================================
// Governance Signoff Rules
// ============================================================================

export function requiresGovernanceSignoff(
  executionOutcome: ExecutionOutcome,
): boolean {
  return [
    ExecutionOutcome.COMPLETED_ALL_ACTIONS,
    ExecutionOutcome.RECOVERED,
    ExecutionOutcome.HALTED_STOP_CONDITION,
    ExecutionOutcome.HALTED_AT_GATE,
  ].includes(executionOutcome);
}

export function isValidSignoffTransition(
  current: GovernanceSignoff,
  next: GovernanceSignoff,
): boolean {
  const validTransitions: Record<GovernanceSignoff, GovernanceSignoff[]> = {
    [GovernanceSignoff.NOT_REQUIRED]: [GovernanceSignoff.PENDING_SIGNOFF],
    [GovernanceSignoff.PENDING_SIGNOFF]: [GovernanceSignoff.ACCEPTED, GovernanceSignoff.REJECTED_SIGNOFF],
    [GovernanceSignoff.ACCEPTED]: [],
    [GovernanceSignoff.REJECTED_SIGNOFF]: [GovernanceSignoff.PENDING_SIGNOFF],
  };
  return validTransitions[current]?.includes(next) ?? false;
}

// ============================================================================
// Task Factory
// ============================================================================

export function createHCDAWTask(input: {
  task_id: string;
  objective: string;
  authorized_scope: AuthorizedScope;
  excluded_targets: string[];
  preconditions: Precondition[];
  acceptance_criteria: AcceptanceCriterion[];
  proposed_actions: ProposedAction[];
  risk_and_safety_controls: RiskAndSafetyControls;
  recovery_plan: RecoveryPlan;
  domain_profile: DomainProfile;
  requester_identity: string;
  plan_digest_sha256: string;
}): HCDAWTask {
  return {
    ...input,
    lifecycle_state: LifecycleState.SUBMITTED,
    execution_outcome: ExecutionOutcome.NOT_EXECUTED,
    governance_signoff: GovernanceSignoff.NOT_REQUIRED,
    created_at: new Date().toISOString(),
    current_action_index: 0,
    action_results: [],
    safety_check_results: [],
    stop_conditions_triggered: [],
  };
}
