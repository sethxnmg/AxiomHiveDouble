import { createHash } from "node:crypto";
import Ajv2020 from "ajv/dist/2020";
import addFormats from "ajv-formats";
import type { ErrorObject, ValidateFunction } from "ajv";
import {
  ExecutionOutcome,
  GovernanceSignoff,
  HCDAW_SCHEMAS,
  SchemaStage,
  validateStageTransition,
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

const PLAN_FIELDS = [
  "task_id",
  "objective",
  "authorized_scope",
  "excluded_targets",
  "proposed_actions",
  "risk_and_safety_controls",
  "recovery_plan",
  "domain_profile",
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (!isRecord(value)) {
    return value;
  }
  return Object.fromEntries(
    Object.keys(value)
      .sort()
      .map((key) => [key, canonicalize(value[key])]),
  );
}

function sha256(value: unknown): string {
  const serialized = JSON.stringify(canonicalize(value));
  if (serialized === undefined) {
    throw new TypeError("Value cannot be represented as JSON");
  }
  return createHash("sha256").update(serialized).digest("hex");
}

function pickFields(
  value: Record<string, unknown>,
  fields: readonly string[],
): Record<string, unknown> {
  return Object.fromEntries(fields.filter((field) => field in value).map((field) => [field, value[field]]));
}

export function computePlanDigestSha256(task: Record<string, unknown>): string {
  const plan: Record<string, unknown> = {};
  for (const field of PLAN_FIELDS) {
    if (!(field in task)) {
      throw new TypeError(`Task is missing plan field: ${field}`);
    }
    plan[field] = task[field];
  }
  if (!Array.isArray(task.preconditions) || !Array.isArray(task.acceptance_criteria)) {
    throw new TypeError("Task preconditions and acceptance_criteria must be arrays");
  }
  plan.preconditions = task.preconditions.map((precondition) =>
    isRecord(precondition)
      ? pickFields(precondition, [
          "precondition_id",
          "description",
          "check_type",
          "slsa_attestation_required",
        ])
      : precondition,
  );
  plan.acceptance_criteria = task.acceptance_criteria.map((criterion) =>
    isRecord(criterion)
      ? pickFields(criterion, ["criterion_id", "description", "verification_method"])
      : criterion,
  );
  const controls = task.risk_and_safety_controls;
  if (isRecord(controls) && isRecord(controls.safety_metadata)) {
    const safety = controls.safety_metadata;
    plan.risk_and_safety_controls = {
      ...pickFields(controls, ["execution_mode", "concurrency_groups"]),
      safety_metadata: {
        ...pickFields(safety, ["safety_review_ref", "incident_contact"]),
        interlock_checks: Array.isArray(safety.interlock_checks)
          ? safety.interlock_checks.map((check) =>
              isRecord(check) ? pickFields(check, ["interlock_id", "description"]) : check,
            )
          : safety.interlock_checks,
        slsa_attestation_refs: Array.isArray(safety.slsa_attestation_refs)
          ? safety.slsa_attestation_refs.map((reference) =>
              isRecord(reference)
                ? pickFields(reference, ["track", "level", "vsa_uri"])
                : reference,
            )
          : safety.slsa_attestation_refs,
      },
    };
  }
  return sha256(plan);
}

export function computeScopeHashSha256(scope: unknown): string {
  if (!isRecord(scope)) {
    throw new TypeError("Authorized scope must be an object");
  }
  return sha256(scope);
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
