# HCDAW v1.1 Stage Schemas

The `src/hcdaw/` module provides locally validated task records for three HCDAW
stages:

1. **Intake**: validates the task plan without requiring approval to exist.
2. **Execution authorized**: requires a separate approver and binds the
   approval record to the plan digest and authorized-scope hash.
3. **Closeout**: requires execution outcome, governance signoff, and closeout
   evidence.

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

`computePlanDigestSha256` hashes canonical JSON for the declared plan fields,
excluding mutable verification results and workflow state. A changed plan
therefore requires a new digest and approval. The execution validator checks
that the approval's requester matches the task, the approver is a different
identity, the digest and scope hash match, and the approval window is current
and within its declared TTL.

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
