import Ajv2020 from "ajv/dist/2020";
import addFormats from "ajv-formats";
import type { ErrorObject, ValidateFunction } from "ajv";
import {
  computePlanDigest,
  computeScopeHash,
} from "./schemas/planBinding";
import type { PlanBindingInput } from "./schemas/planBinding";
import {
  ExecutionOutcome,
  GovernanceSignoff,
  HCDAW_SCHEMAS,
  ExecutionRiskTier,
  SchemaStage,
  Reversibility,
  validateStageTransition,
  FORBIDDEN_TARGET_PATTERNS,
  isForbiddenTarget,
} from "./schemas/hcdawSchemas";

export interface ValidationIssue {
  path: string;
  message: string;
  keyword?: string;
}

export type StageValidationResult =
  | { valid: true; errors: [] }
  | { valid: false; errors: ValidationIssue[] };

export interface ValidationOptions {
  now?: Date;
}

const ajv = new Ajv2020({ allErrors: true, strict: true });
addFormats(ajv);

const validators: Record<SchemaStage, ValidateFunction> = {
  intake: ajv.compile(HCDAW_SCHEMAS.intake),
  execution_authorized: ajv.compile(HCDAW_SCHEMAS.execution_authorized),
  closeout: ajv.compile(HCDAW_SCHEMAS.closeout),
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isProposedAction(value: unknown): value is PlanBindingInput["proposed_actions"][number] {
  return (
    isRecord(value) &&
    typeof value.action_id === "string" &&
    Number.isInteger(value.order) &&
    isRecord(value.command_or_parameters) &&
    Object.values(Reversibility).includes(value.reversibility as Reversibility) &&
    typeof value.approval_gate_before === "boolean" &&
    typeof value.approval_gate_after === "boolean" &&
    Object.values(ExecutionRiskTier).includes(value.execution_risk_tier as ExecutionRiskTier) &&
    isStringArray(value.target_identifiers) &&
    typeof value.expected_effect === "string" &&
    typeof value.non_reversible === "boolean" &&
    (value.mapped_rollback_action_id === undefined ||
      typeof value.mapped_rollback_action_id === "string")
  );
}

function isRecoveryPlan(value: unknown): value is PlanBindingInput["recovery_plan"] {
  return (
    isRecord(value) &&
    Array.isArray(value.rollback_actions) &&
    value.rollback_actions.every(
      (action) =>
        isRecord(action) &&
        typeof action.rollback_action_id === "string" &&
        isRecord(action.command_or_parameters) &&
        Object.values(Reversibility).includes(action.reversibility as Reversibility) &&
        typeof action.mapped_action_id === "string",
    ) &&
    isStringArray(value.safe_quiescence_commands) &&
    Number.isInteger(value.max_recovery_time_seconds) &&
    typeof value.requires_manual_reset === "boolean"
  );
}

function isAcceptanceCriterion(
  value: unknown,
): value is PlanBindingInput["acceptance_criteria"][number] {
  return (
    isRecord(value) &&
    typeof value.criterion_id === "string" &&
    typeof value.description === "string" &&
    ["automated", "manual_inspection", "test_execution", "evidence_review"].includes(
      String(value.verification_method),
    ) &&
    (value.passed === undefined || typeof value.passed === "boolean") &&
    (value.verified_at === undefined || typeof value.verified_at === "string") &&
    (value.verified_by === undefined || typeof value.verified_by === "string") &&
    (value.evidence_ref === undefined || typeof value.evidence_ref === "string")
  );
}

function toPlanBindingInput(task: Record<string, unknown>): PlanBindingInput {
  const scope = task.authorized_scope;
  const proposedActions = task.proposed_actions;
  const recoveryPlan = task.recovery_plan;
  const acceptanceCriteria = task.acceptance_criteria;
  if (
    typeof task.task_id !== "string" ||
    !isRecord(scope) ||
    !isStringArray(scope.target_identifiers) ||
    !isStringArray(scope.action_types) ||
    !isRecord(scope.time_window) ||
    typeof scope.time_window.starts_at !== "string" ||
    typeof scope.time_window.expires_at !== "string" ||
    !Array.isArray(proposedActions) ||
    !proposedActions.every(isProposedAction) ||
    !isRecoveryPlan(recoveryPlan) ||
    !Array.isArray(acceptanceCriteria) ||
    !acceptanceCriteria.every(isAcceptanceCriterion)
  ) {
    throw new TypeError("Task does not contain the fields required for plan binding");
  }
  return {
    task_id: task.task_id,
    authorized_scope: {
      target_identifiers: scope.target_identifiers,
      action_types: scope.action_types,
      time_window: {
        starts_at: scope.time_window.starts_at,
        expires_at: scope.time_window.expires_at,
      },
    },
    proposed_actions: proposedActions,
    recovery_plan: recoveryPlan as unknown as PlanBindingInput["recovery_plan"],
    acceptance_criteria: acceptanceCriteria,
  };
}

export function computePlanDigestSha256(task: Record<string, unknown>): string {
  return computePlanDigest(toPlanBindingInput(task)).plan_digest_sha256;
}

export function computeScopeHashSha256(scope: unknown): string {
  if (
    !isRecord(scope) ||
    !isStringArray(scope.target_identifiers) ||
    !isStringArray(scope.action_types) ||
    !isRecord(scope.time_window) ||
    typeof scope.time_window.starts_at !== "string" ||
    typeof scope.time_window.expires_at !== "string"
  ) {
    throw new TypeError("Authorized scope does not contain the fields required for scope binding");
  }
  return computeScopeHash({
    target_identifiers: scope.target_identifiers,
    action_types: scope.action_types,
    time_window_starts_at: scope.time_window.starts_at,
    time_window_expires_at: scope.time_window.expires_at,
  }).scope_hash_sha256;
}

function toIssue(error: ErrorObject): ValidationIssue {
  return {
    path: error.instancePath || "/",
    message: error.message ?? "is invalid",
    keyword: error.keyword,
  };
}

function crossFieldIssues(
  stage: SchemaStage,
  task: Record<string, unknown>,
  now: Date,
): ValidationIssue[] {
  const issues: ValidationIssue[] = [];

  if (task.plan_digest_sha256 !== computePlanDigestSha256(task)) {
    issues.push({
      path: "/plan_digest_sha256",
      message: "must match the canonical SHA-256 digest of the task plan",
    });
  }

  const actions = task.proposed_actions;
  if (Array.isArray(actions)) {
    for (const [index, rawAction] of actions.entries()) {
    if (!isRecord(rawAction)) {
      continue;
    }
    const reversibility = rawAction.reversibility;
    if (rawAction.non_reversible !== (reversibility === "non_reversible")) {
      issues.push({
        path: `/proposed_actions/${index}/non_reversible`,
        message: "must agree with the action reversibility classification",
      });
    }
    }
  }

  if (stage === "intake") {
    // CRITICAL: Validate no target matches forbidden patterns (human, commander, etc.)
    // This is a hard safety constraint - system must NEVER target humans/commanders
    const scope = task.authorized_scope;
    if (isRecord(scope) && Array.isArray(scope.target_identifiers)) {
      for (const target of scope.target_identifiers) {
        if (typeof target === "string" && isForbiddenTarget(target)) {
          issues.push({
            path: "/authorized_scope/target_identifiers",
            message: `Target "${target}" matches forbidden pattern - system must never target humans, commanders, operators, or personnel`,
          });
        }
      }
    }
    
    return issues;
  }

  const approval = task.approval_record;
  if (!isRecord(approval)) {
    return issues;
  }

  if (approval.requester_identity !== task.requester_identity) {
    issues.push({
      path: "/approval_record/requester_identity",
      message: "must match the task requester_identity",
    });
  }
  if (approval.approver_identity === task.requester_identity) {
    issues.push({
      path: "/approval_record/approver_identity",
      message: "must be distinct from the requester",
    });
  }
  if (approval.plan_digest_sha256 !== task.plan_digest_sha256) {
    issues.push({
      path: "/approval_record/plan_digest_sha256",
      message: "must match the task plan_digest_sha256",
    });
  }
  if (
    isRecord(task.authorized_scope) &&
    approval.scope_hash_sha256 !== computeScopeHashSha256(task.authorized_scope)
  ) {
    issues.push({
      path: "/approval_record/scope_hash_sha256",
      message: "must match the canonical SHA-256 digest of authorized_scope",
    });
  }

  const approvedAt = Date.parse(String(approval.approved_at));
  const expiresAt = Date.parse(String(approval.expires_at));
  const ttlSeconds = Number(approval.approval_ttl_seconds);
  if (
    !Number.isFinite(approvedAt) ||
    !Number.isFinite(expiresAt) ||
    expiresAt <= approvedAt ||
    expiresAt > approvedAt + ttlSeconds * 1000
  ) {
    issues.push({
      path: "/approval_record/expires_at",
      message: "must be after approval and no later than its declared TTL",
    });
  } else if (
    stage === "execution_authorized" &&
    (approvedAt > now.getTime() || expiresAt <= now.getTime())
  ) {
    issues.push({
      path: "/approval_record/expires_at",
      message: "approval must be current and not expired",
    });
  }

  if (
    stage === "closeout" &&
    task.execution_outcome === ExecutionOutcome.NOT_EXECUTED &&
    task.governance_signoff === GovernanceSignoff.ACCEPTED
  ) {
    issues.push({
      path: "/governance_signoff",
      message: "a task with no execution cannot receive accepted signoff",
    });
  }

  return issues;
}

export function validateHcdawStage(
  stage: SchemaStage,
  input: unknown,
  options: ValidationOptions = {},
): StageValidationResult {
  const validator = validators[stage];
  if (!validator) {
    throw new RangeError(`Unsupported HCDAW schema stage: ${stage}`);
  }

  if (!validator(input)) {
    return { valid: false, errors: (validator.errors ?? []).map(toIssue) };
  }
  if (!isRecord(input)) {
    return {
      valid: false,
      errors: [{ path: "/", message: "must be an object" }],
    };
  }

  const now = options.now ?? new Date();
  const errors = crossFieldIssues(stage, input, now);
  return errors.length > 0
    ? { valid: false, errors }
    : { valid: true, errors: [] };
}

export { validateStageTransition };
