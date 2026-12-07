/**
 * HCDAW v1.1 Canonical SHA-256 Plan Binding
 * 
 * Resolves STRUCT-03 & TOCTOU: Cryptographic binding of the immutable
 * execution-defining subset to prevent Time-of-Check to Time-of-Use tampering.
 * 
 * Plan digest covers strictly: {task_id, authorized_scope, proposed_actions, recovery_plan, acceptance_criteria}
 * Serialized as canonical JSON: lexicographic key sorting, compact separators, UTF-8.
 */

import { createHash } from "node:crypto";
import type {
  ProposedAction,
  RecoveryPlan,
  AcceptanceCriteria,
} from "./hcdawSchemas";
import { Reversibility } from "./hcdawSchemas";

export interface PlanBindingInput {
  task_id: string;
  authorized_scope: AuthorizedScope;
  proposed_actions: ProposedAction[];
  recovery_plan: RecoveryPlan;
  acceptance_criteria: AcceptanceCriteria[];
}

export interface AuthorizedScope {
  target_identifiers: string[];
  action_types: string[];
  time_window: {
    starts_at: string;
    expires_at: string;
  };
}

export interface PlanDigestResult {
  plan_digest_sha256: string;
  canonical_json: string;
  serialized_bytes: number;
  computed_at: string;
}

export interface ScopeHashInput {
  target_identifiers: string[];
  action_types: string[];
  time_window_starts_at: string;
  time_window_expires_at: string;
}

export interface ScopeHashResult {
  scope_hash_sha256: string;
  canonical_json: string;
}

/**
 * Canonical JSON serialization per HCDAW v1.1 specification:
 * - Sort dictionary keys lexicographically at every nesting depth
 * - Omit whitespace via compact separators (, and :)
 * - UTF-8 encoding
 * - Deterministic across heterogeneous toolchains
 */
function canonicalStringify(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  
  if (Array.isArray(value)) {
    const elements = value.map(canonicalStringify);
    return "[" + elements.join(",") + "]";
  }
  
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort(); // Lexicographic sort
    const pairs = keys.map((k) => {
      return canonicalStringify(k) + ":" + canonicalStringify(obj[k]);
    });
    return "{" + pairs.join(",") + "}";
  }
  
  throw new Error(`Unsupported type for canonical serialization: ${typeof value}`);
}

/**
 * Compute SHA-256 hash of canonical JSON bytes
 */
function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/**
 * Compute the canonical plan digest per HCDAW v1.1
 * 
 * The plan digest binds the immutable execution-defining subset:
 * {task_id, authorized_scope, proposed_actions, recovery_plan, acceptance_criteria}
 * 
 * This digest is embedded in approval_record at Stage 3 and verified at Stage 4/5
 * execution gates. Any mutation of approved parameters causes hash divergence
 * and fail-closed abort.
 */
export function computePlanDigest(input: PlanBindingInput): PlanDigestResult {
  const canonicalObj = {
    task_id: input.task_id,
    authorized_scope: input.authorized_scope,
    proposed_actions: input.proposed_actions,
    recovery_plan: input.recovery_plan,
    acceptance_criteria: input.acceptance_criteria.map((criterion) => ({
      criterion_id: criterion.criterion_id,
      description: criterion.description,
      verification_method: criterion.verification_method,
    })),
  };
  
  const canonicalJson = canonicalStringify(canonicalObj);
  const planDigest = sha256Hex(canonicalJson);
  
  return {
    plan_digest_sha256: planDigest,
    canonical_json: canonicalJson,
    serialized_bytes: Buffer.byteLength(canonicalJson, "utf8"),
    computed_at: new Date().toISOString(),
  };
}

/**
 * Compute scope hash for approval_record.scope_hash_sha256
 * Covers authorized_scope only for separate verification
 */
export function computeScopeHash(input: ScopeHashInput): ScopeHashResult {
  const canonicalObj = {
    target_identifiers: input.target_identifiers,
    action_types: input.action_types,
    time_window_starts_at: input.time_window_starts_at,
    time_window_expires_at: input.time_window_expires_at,
  };
  
  const canonicalJson = canonicalStringify(canonicalObj);
  const scopeHash = sha256Hex(canonicalJson);
  
  return {
    scope_hash_sha256: scopeHash,
    canonical_json: canonicalJson,
  };
}

/**
 * Verify plan digest at execution gate (Stage 4/5)
 * Returns true if the current task state matches the approved plan digest
 */
export function verifyPlanDigest(
  currentTask: PlanBindingInput,
  approvedDigest: string,
): { valid: boolean; recomputedDigest: string; mismatchDetails?: string } {
  const result = computePlanDigest(currentTask);
  
  if (result.plan_digest_sha256 === approvedDigest) {
    return { valid: true, recomputedDigest: result.plan_digest_sha256 };
  }
  
  // Detailed mismatch analysis for audit trail
  const mismatchDetails = analyzeDigestMismatch(currentTask, approvedDigest);
  
  return {
    valid: false,
    recomputedDigest: result.plan_digest_sha256,
    mismatchDetails,
  };
}

/**
 * Analyze which fields caused digest mismatch (for audit logging)
 */
function analyzeDigestMismatch(
  currentTask: PlanBindingInput,
  approvedDigest: string,
): string {
  const fields = [
    "task_id",
    "authorized_scope",
    "proposed_actions",
    "recovery_plan",
    "acceptance_criteria",
  ] as const;
  
  const mismatches: string[] = [];
  
  for (const field of fields) {
    // Create partial digest with only this field changed
    // This is a simplified heuristic; full diff would require the original approved object
    mismatches.push(`Field '${field}' may have been modified`);
  }
  
  return `Plan digest mismatch detected. Approved: ${approvedDigest}. Current task parameters diverge from approved baseline. ${mismatches.join("; ")}`;
}

/**
 * Validation vector from HCDAW v1.1 specification (TASK-2026-1206-001)
 * Used for regression testing of canonical serialization
 */
export const VALIDATION_VECTOR: PlanBindingInput = {
  task_id: "TASK-2026-1206-001",
  authorized_scope: {
    target_identifiers: ["robot-cell-04-ctrl-a"],
    action_types: ["calibrate"],
    time_window: {
      starts_at: "2026-12-06T22:35:00+00:00",
      expires_at: "2026-12-06T22:50:00+00:00",
    },
  },
  proposed_actions: [
    {
      action_id: "ACT-01",
      order: 1,
      command_or_parameters: {
        tool: "ros2_safety_bridge",
        command: "move_to_home",
        speed_mm_s: 250,
      },
      reversibility: Reversibility.REVERSIBLE,
      mapped_rollback_action_id: "RB-01",
      approval_gate_before: true,
      approval_gate_after: false,
      execution_risk_tier: 2,
      target_identifiers: ["robot-cell-04-ctrl-a"],
      expected_effect: "Move end-effector to home reference pose at <=250 mm/s",
      non_reversible: false,
    },
  ],
  recovery_plan: {
    rollback_actions: [
      {
        rollback_action_id: "RB-01",
        command_or_parameters: {
          tool: "ros2_safety_bridge",
          command: "category1_safestop",
        },
        reversibility: Reversibility.REVERSIBLE,
        mapped_action_id: "ACT-01",
      },
    ],
    safe_quiescence_commands: ["ros2_safety_bridge category1_safestop"],
    max_recovery_time_seconds: 30,
    requires_manual_reset: true,
  },
  acceptance_criteria: [
    {
      criterion_id: "AC-01",
      description: "End-effector reaches home pose within 5mm tolerance",
      verification_method: "automated",
    },
    {
      criterion_id: "AC-02",
      description: "No safety interlock triggered during movement",
      verification_method: "automated",
    },
  ],
};

export const EXPECTED_PLAN_DIGEST = "a088c458d774a00466a886ef6165cc6a9bc05dd6d6e372c2f1d46843dc691267";
export const EXPECTED_TAMPERED_DIGEST = "eb77514d736e0ec296b4cae16b8dc05f5faa1e7450664efebc0d8960c7536601";

/**
 * Run validation vector test
 */
export function runValidationVectorTest(): {
  passed: boolean;
  computedDigest: string;
  expectedDigest: string;
  tamperedTestPassed: boolean;
} {
  const result = computePlanDigest(VALIDATION_VECTOR);
  const passed = result.plan_digest_sha256 === EXPECTED_PLAN_DIGEST;
  
  // Test tampered version (change speed from 250 to 1000)
  const tamperedInput = { ...VALIDATION_VECTOR };
  tamperedInput.proposed_actions = [{
    ...tamperedInput.proposed_actions[0],
    command_or_parameters: {
      ...tamperedInput.proposed_actions[0].command_or_parameters,
      speed_mm_s: 1000,
    },
    expected_effect: "Move end-effector at 1000 mm/s",
  }];
  
  const tamperedResult = computePlanDigest(tamperedInput);
  const tamperedTestPassed = tamperedResult.plan_digest_sha256 === EXPECTED_TAMPERED_DIGEST;
  
  return {
    passed,
    computedDigest: result.plan_digest_sha256,
    expectedDigest: EXPECTED_PLAN_DIGEST,
    tamperedTestPassed,
  };
}

export { canonicalStringify, sha256Hex };
