# HCDAW v1.1 Stage Schemas

The `src/hcdaw/` module provides locally validated task records for three HCDAW
stages:

1. **Intake**: validates the task plan without requiring approval to exist.
2. **Execution authorized**: requires a separate approver and binds the
   approval record to the plan digest and authorized-scope hash.
3. **Closeout**: requires execution outcome, governance signoff, and closeout
   evidence. It supports both executed tasks and tasks closed before execution.

The schemas use JSON Schema Draft 2020-12. Runtime checks are provided by
`validateHcdawStage`; `validateStageTransition` restricts schema-stage movement
to intake → execution authorized → closeout.

## Example

```ts
import {
  computePlanDigestSha256,
  validateHcdawStage,
} from "../src/hcdaw/validation";

task.plan_digest_sha256 = computePlanDigestSha256(task);
const result = validateHcdawStage("intake", task);
if (!result.valid) {
  console.error(result.errors);
}
```

`computePlanDigestSha256` uses the canonical binding implementation in
`schemas/planBinding.ts`: the digest covers `task_id`, `authorized_scope`,
`proposed_actions`, `recovery_plan`, and the immutable identity/description/
verification-method fields of `acceptance_criteria`. It excludes mutable
acceptance results and workflow state. A changed bound field therefore requires
a new digest and approval. The execution validator checks
that the approval's requester matches the task, the approver is a different
identity, the digest and scope hash match, and the approval window is current
and within its declared TTL.

Pre-execution terminal records close rejected, expired, cancelled, superseded,
or pre-check-failed tasks without requiring a fictitious approval or execution
record. They carry the prior terminal state, a closure reason, and an audit
bundle reference.

## Limits

These are structural and consistency checks, not an authorization service.
The module does not authenticate identities, verify signatures, establish
attestation provenance, execute tools, enforce interlocks, or prove that
evidence is accurate. The `signature_or_equivalent` field is only checked for
schema shape and is **not** cryptographically verified. Human review remains
necessary for claims, source credibility, uncertainty, competing hypotheses,
and final signoff. It does not infer that a claim is factual or that intent
establishes impact.

Axiom Hive remains a synthetic, single-node lab demonstration and is not
authorized or production-ready. These schemas do not close the broader
Section 10–11 findings or provide operational approval.
