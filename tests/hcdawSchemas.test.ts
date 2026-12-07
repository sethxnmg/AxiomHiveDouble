import assert from "node:assert/strict";
import test from "node:test";
import {
  ExecutionOutcome,
  GovernanceSignoff,
  LifecycleState,
} from "../src/hcdaw/schemas/hcdawSchemas";
import {
  computePlanDigestSha256,
  computeScopeHashSha256,
  validateHcdawStage,
  validateStageTransition,
} from "../src/hcdaw/validation";

const now = new Date("2026-12-07T00:01:00.000Z");

function makeIntakeTask(): Record<string, unknown> {
  const task: Record<string, unknown> = {
    task_id: "TASK-AB12CD34-EF56",
    objective: "Validate a defensive workflow schema",
    authorized_scope: {
      target_identifiers: ["synthetic-lab"],
      action_types: ["read"],
      time_window: {
        starts_at: "2026-12-07T00:00:00.000Z",
        expires_at: "2026-12-07T01:00:00.000Z",
      },
    },
    excluded_targets: ["production"],
    preconditions: [
      {
        precondition_id: "PRE-1",
        description: "Use synthetic data only",
        check_type: "static",
      },
    ],
    acceptance_criteria: [
      {
        criterion_id: "ACC-1",
        description: "Validation rejects unapproved data",
        verification_method: "test_execution",
      },
    ],
    proposed_actions: [
      {
        action_id: "ACT-1",
        order: 1,
        command_or_parameters: { operation: "inspect" },
        reversibility: "reversible",
        approval_gate_before: false,
        approval_gate_after: false,
        execution_risk_tier: 0,
        target_identifiers: ["synthetic-lab"],
        expected_effect: "No state changes",
        non_reversible: false,
      },
    ],
    risk_and_safety_controls: {
      execution_mode: "sequential",
      concurrency_groups: [],
      safety_metadata: {
        safety_review_ref: "review://synthetic",
        interlock_checks: [],
        incident_contact: "lab-operator",
        slsa_attestation_refs: [],
      },
    },
    recovery_plan: {
      rollback_actions: [],
      safe_quiescence_commands: [],
      max_recovery_time_seconds: 60,
      requires_manual_reset: false,
    },
    domain_profile: "defensive_security",
    created_at: "2026-12-07T00:00:00.000Z",
    requester_identity: "requester-1",
    lifecycle_state: LifecycleState.SUBMITTED,
  };
  task.plan_digest_sha256 = computePlanDigestSha256(task);
  return task;
}

function makeExecutionTask(): Record<string, unknown> {
  const task = makeIntakeTask();
  task.lifecycle_state = LifecycleState.APPROVED;
  const approvalTime = "2026-12-07T00:00:00.000Z";
  task.approval_record = {
    approval_id: "APPR-AB12CD34EF56",
    approver_identity: "approver-1",
    approver_auth_method: "fido2_webauthn",
    approved_at: approvalTime,
    expires_at: "2026-12-07T00:15:00.000Z",
    approval_ttl_seconds: 900,
    plan_digest_sha256: task.plan_digest_sha256,
    requester_identity: task.requester_identity,
    scope_hash_sha256: computeScopeHashSha256(task.authorized_scope),
    signature_or_equivalent: "a".repeat(64),
  };
  return task;
}

function makeCloseoutTask(): Record<string, unknown> {
  return {
    ...makeExecutionTask(),
    lifecycle_state: LifecycleState.CLOSED,
    execution_outcome: ExecutionOutcome.COMPLETED_ALL_ACTIONS,
    governance_signoff: GovernanceSignoff.ACCEPTED,
    closeout_evidence: {
      execution_log_ref: "https://example.test/audit/execution",
      recovery_verification: {
        verified: true,
        verified_by: "reviewer-1",
        verified_at: "2026-12-07T00:20:00.000Z",
        method: "independent_review",
      },
      residual_impact_assessment: "No residual impact identified in the synthetic exercise.",
      audit_bundle_ref: "https://example.test/audit/bundle",
      merkle_root_hash: "b".repeat(64),
      rfc3161_timestamp: "2026-12-07T00:21:00.000Z",
    },
  };
}

test("intake validates without an approval record", () => {
  const result = validateHcdawStage("intake", makeIntakeTask(), { now });
  assert.equal(result.valid, true);
});

test("intake rejects approval fields before the approval stage", () => {
  const task = makeIntakeTask();
  task.approval_record = {};
  const result = validateHcdawStage("intake", task, { now });
  assert.equal(result.valid, false);
});

test("execution approval must be separate and bound to the task and scope", () => {
  const task = makeExecutionTask();
  const approval = task.approval_record as Record<string, unknown>;
  approval.approver_identity = task.requester_identity;
  approval.scope_hash_sha256 = "0".repeat(64);

  const result = validateHcdawStage("execution_authorized", task, { now });
  assert.equal(result.valid, false);
  if (!result.valid) {
    assert.ok(result.errors.some((issue) => issue.path === "/approval_record/approver_identity"));
    assert.ok(result.errors.some((issue) => issue.path === "/approval_record/scope_hash_sha256"));
  }
});

test("plan digest changes when immutable plan content changes", () => {
  const task = makeIntakeTask();
  task.objective = "A materially different defensive objective";
  const result = validateHcdawStage("intake", task, { now });
  assert.equal(result.valid, false);
  if (!result.valid) {
    assert.ok(result.errors.some((issue) => issue.path === "/plan_digest_sha256"));
  }
});

test("closeout requires its evidence and valid approval binding", () => {
  const task = makeCloseoutTask();
  delete task.closeout_evidence;
  const result = validateHcdawStage("closeout", task, { now });
  assert.equal(result.valid, false);
});

test("closeout validation does not expire an already completed approval", () => {
  const task = makeCloseoutTask();
  const result = validateHcdawStage("closeout", task, {
    now: new Date("2026-12-08T00:00:00.000Z"),
  });
  assert.equal(result.valid, true);
});

test("schema stages transition only in order", () => {
  assert.equal(validateStageTransition("intake", "execution_authorized"), true);
  assert.equal(validateStageTransition("execution_authorized", "closeout"), true);
  assert.equal(validateStageTransition("intake", "closeout"), false);
  assert.equal(validateStageTransition("closeout", "intake"), false);
});
