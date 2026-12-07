# Axiom Hive Defensive Operations and MCP Requirements

## Purpose

Axiom Hive is a defensive mission-support framework for authorized threat analysis,
protective operations, repository and source review, coordination, and evidence
handling. It must reduce the risk of harm and preserve mission, civilian, and
personnel safety through bounded analysis, accountable human oversight, and
non-escalatory action.

This document defines the engineering and operational requirements for an
authorized deployment. It does not grant authorization. Deployment, collection,
access, and consequential action require separate authority under applicable law,
policy, classification rules, and mission constraints.

## 1. Mission and authorization boundaries

Every deployment must record:

- Mission purpose and authorized objectives.
- System owner and authorizing authority.
- Approved users, services, endpoints, and repositories.
- Permitted tools, resources, data sources, and egress paths.
- Classification, tenant, mission, privacy, and retention boundaries.
- Minimum degraded service level and tolerable interruption.
- Escalation, stop, rollback, and incident authority.
- Required human approval for consequential or service-interrupting actions.

The system must pause or escalate when mission objectives change, evidence is
insufficient, requirements conflict, or an action exceeds approved authority.
Model output, tool descriptions, interface guidance, or client-side validation
must not redefine task scope or authorization.

## 2. Evidence and analytical integrity

The system must distinguish observations, source statements, interpretations,
assumptions, and unresolved questions. Every significant conclusion must retain:

- Source identity and acquisition context.
- Timestamp and data freshness.
- Applied transformations and query or model context.
- Corroboration or conflict.
- Reliability and credibility assessments.
- Confidence and material uncertainty.
- Impact and limitations.

Analytical conclusions must be traceable to supporting evidence. Unsupported
inferences must not be presented as facts or used as the sole basis for a
consequential recommendation.

The project may use structured intelligence practices such as ICD 203,
source-versus-information assessments used by the Admiralty System, or GRADE,
but only through documented tailoring and accountable review. Standards mapping
is not operational authorization.

## 3. Identity and authorization

Production deployments must:

- Authenticate users and services with approved identity mechanisms.
- Bind tenant and mission context to the authenticated identity.
- Authorize every protected tool, resource, configuration, and administrative
  operation on the server.
- Validate MCP token audience and scope.
- Use secure authorization endpoints and required redirect and PKCE controls.
- Enforce expiry, revocation, and token protection.
- Do not forward MCP access tokens as upstream authorization.
- Apply least privilege to users, tools, services, keys, and network paths.
- Separate policy, system, security, audit, backup, and recovery duties.
- Revoke compromised identities promptly.
- Fail closed when authentication or authorization cannot be established.
- Log policy version and decision context for consequential operations.

Tenant context must not be accepted solely from request fields or client
supplied identifiers. Cross-tenant access must be prevented server-side and
verified with negative tests.

## 4. MCP tools and resources

An approved tool registry must identify each MCP server and tool, version,
schema, owner, privilege, data scope, network scope, signing state, and approval
status. Registry changes require accountable review and an integrity baseline.

Tool and resource handling must:

- Reject values that do not satisfy strict schemas.
- Validate resource identity and URI scope.
- Treat tool descriptions, resource content, prompts, and outputs as untrusted.
- Prevent untrusted content from changing task scope, authorization, recipients,
  network policy, or high-impact actions.
- Reject shell interpretation and executable content in tool inputs.
- Require explicit server-side authorization for every invocation.
- Gate mutating or externally consequential actions.
- Preserve audit evidence for calls, denials, approvals, and outcomes.

Tool output must not bypass the system's evidence and authorization controls.
If provenance, integrity, or authorization is uncertain, the operation must stop
or require human review.

## 5. Deployment zones and network boundaries

The deployment package must define:

- External, administrative, application, data, identity, and audit zones.
- Trust boundaries and approved interconnections.
- Ingress, egress, cache, queue, log, backup, and replication paths.
- Service identities and minimum network permissions.
- DNS, time, key, identity, and dependency endpoints.
- Failure domains and unavailable dependencies.
- Tenant, mission, and classification boundaries.

Network policy must default deny. Administrative access must use separately
authorized identities and paths. Management and production operations must not
share unapproved identities or credentials.

Encryption must use approved algorithms and configurations in transit and at rest.
Key handling must include separation of duties, lifecycle, rotation, revocation,
backup, recovery, and verified deletion.

## 6. Data protection and lifecycle

The approved data inventory must identify:

- Data type, classification, owner, purpose, and source.
- Storage, cache, queue, log, telemetry, backup, and export locations.
- Retention, legal hold, deletion, and verified destruction controls.
- Approved transfer paths and cross-domain restrictions.
- Encryption, key, access, and audit requirements.

The system must minimize collected and retained data, enforce purpose limitation,
protect controlled transfers, and prevent sensitive values from appearing in
prompts, outputs, telemetry, traces, alerts, or error messages.

Retention and deletion enforcement must be tested. Backup copies and restored
data remain subject to the same classification, access, and lifecycle controls.

## 7. Capacity and resilience

Workload profiles, capacity assumptions, service objectives, and thresholds must
be derived from mission requirements and measured testing. Testing must cover:

- Representative authorized workloads.
- Expected and peak throughput.
- Saturation and resource exhaustion.
- Queue growth and backpressure.
- Timeout and bounded retry behavior.
- Graceful degradation.
- Security-control overhead.
- Dependency failure and unavailable alternate paths.
- Data freshness and integrity indicators.

The system must not bypass authorization, audit, isolation, or data-protection
controls to maintain throughput.

Availability design must define failure domains, bounded retries, circuit behavior,
idempotency, fault isolation, primary and alternate paths, backup and restoration,
RTO and RPO, failover, and failback. Recovery may use only approved endpoints and
security configurations. If no approved alternate exists, the limitation must be
reported.

## 8. Supply chain and configuration integrity

The deployment must maintain:

- Component, runtime, library, tool, server, and hardware inventories.
- Owners, suppliers, support status, versions, provenance, and SBOM records.
- Vulnerability, exception, remediation, and unsupported-component records.
- Signed release and artifact verification.
- Approved build, promotion, rollback, and acquisition sources.
- Configuration baselines and drift detection.
- Change approvals and review records.
- Compromised or unsupported dependency response procedures.

Provenance is evidence of origin and chain integrity, not proof of suitability or
safety. New components require security, supply-chain, and operational review.

## 9. Monitoring and incident response

Telemetry must cover only authorized boundaries and dependencies. Protected
telemetry must correlate identity, policy, client, server, tool, data, network,
configuration, audit, and administrative events.

Detections must:

- Derive thresholds from validated baselines and mission requirements.
- Be version-controlled and tested.
- Link to accountable response procedures.
- Separate observation, inference, uncertainty, and assessment.
- Avoid exposing credentials or unrelated sensitive payloads.
- Record policy and configuration versions and outcome context.

Incident response uses the following approved tiers:

1. Observe and verify.
2. Apply bounded rate or access controls.
3. Contain the affected identity, component, session, protocol, route, or segment.
4. Enter an owner-approved degraded mode.
5. Recover after validation, rollback assessment, and post-action checks.

Controls must record scope, trigger, duration, expected effects, adverse effects,
approval, notification, audit trail, rollback, and verification. Broad shutdown
or route withdrawal is not the default. Human approval is required for actions
that may interrupt command-critical services unless narrowly pre-authorized.

Loss of contact does not authorize broader action. Teams must follow delegated
authority and pre-approved continuity procedures.

## 10. Command connectivity continuity

Primary and alternate paths must be documented and tested. The system must identify:

- Critical communications and protected dependencies.
- Data freshness and integrity indicators.
- Approved degraded modes.
- Manual procedures and responsible operators.
- Switching, rollback, and recovery conditions.
- Information-handling constraints for each path.

The system must never silently fail open, route sensitive information to an
unapproved endpoint, or weaken security controls to restore connectivity. If no
approved alternate exists, the system must report the limitation and remain
within the approved continuity procedure.

The human commander retains authority over operational priorities and
consequential command decisions. Automated controls may recommend or apply only
narrow actions within approved pre-delegation boundaries.

## 11. Acceptance and sustainment

Before operational use, an accountable acceptance process must review:

- System architecture and data flows.
- Threat and risk assessments.
- Control implementation.
- Capacity and resilience test evidence.
- Security and tenant-separation test evidence.
- MCP authorization and token test evidence.
- Supply-chain and configuration evidence.
- Monitoring and incident procedures.
- Residual risks, exceptions, and compensating controls.
- Procedure ownership and training.
- Disposition of findings.
- Approval conditions and review dates.

Artifact existence is not evidence of control effectiveness. Acceptance requires
demonstrated behavior, reproducible evidence, named accountable owners, and
explicit authority.

Sustainment requires access reviews, vulnerability and change management,
resilience reassessment, exercises, audits, evidence preservation, and secure
retirement. Operational records must remain current, protected, versioned, and
available to the accountable authority.

## 12. Deployment records

Each production deployment must maintain:

- Architecture and data-flow package.
- Asset, identity, and dependency inventory.
- Authorization and policy package.
- Threat and risk assessment.
- Data protection and key-management package.
- Operations, recovery, and continuity package.
- Monitoring and incident package.
- Configuration and change records.
- Verification and assurance evidence.
- Supply-chain and provenance records.
- Authorization and accountability record.
- Standards tailoring and exception register.

Compliance with an MCP interface or standards mapping alone does not establish
operational suitability or authorization.
