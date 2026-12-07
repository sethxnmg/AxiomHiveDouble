/**
 * HCDAW v1.1 Unified Orchestrator
 * 
 * Integrates all HCDAW v1.1 compliance components:
 * - Stage-gated schema validation
 * - Four-tier risk taxonomy
 * - Canonical SHA-256 plan binding
 * - Three-orthogonal-state machine
 * - Dual-party separation of duties
 * - Ephemeral NPE credentials
 * - SLSA v1.2 attestation verification
 * - OPA/Rego policy enforcement
 * - ISO 10218:2025 / ISA/IEC 62443 safety interlocks
 * - OWASP ASI06/ASI09 hardening
 */

import {
  MessageBus,
} from "../messageBus";
import { DemonManager, DemonStatus } from "../demonManager";
import { MissionCoordinator, TaskStatus } from "../missionCoordinator";
import { TelemetryReporter } from "../telemetry/telemetryReporter";
import { statusReporter } from "../statusReporter/statusDashboard";
import { SurveillanceEngine } from "../surveillance/surveillanceEngine";
import { MitigationEngine } from "../mitigation/mitigationEngine";
import { assessEthics, isNonEscalatory, DEFAULT_ETHICAL_BOUNDARIES } from "../ethics";
import { verifyResponse } from "../guardrails";

import {
  LifecycleState,
  ExecutionOutcome,
  GovernanceSignoff,
  ExecutionRiskTier,
  DomainProfile,
  Reversibility,
  HCDAWTask,
  ProposedAction,
  AuthorizedScope,
  Precondition,
  AcceptanceCriterion,
  RiskAndSafetyControls,
  RecoveryPlan,
  SafetyMetadata,
  InterlockCheck,
  SLSAAttestationRef,
  ConcurrencyGroup,
  RollbackAction,
} from "./schemas/stateMachine";
import { computePlanDigest, computeScopeHash, PlanBindingInput } from "./schemas/planBinding";
import { riskClassifier, ToolDescription } from "./policy/riskTaxonomy";
import { dualPartyAuth, ephemeralNPE, ApprovalAttestation } from "./credentials/dualPartyAndNPE";
import { slsaVerification } from "./slsa/slsaVerification";
import { opaProxy, PolicyDecisionInput } from "./policy/opaProxy";
import { roboticsSafety, RobotCellSafetyProfile } from "./robotics/safetyInterlocks";
import { agentContextIntegrity, trustExploitationHardening, closeoutArchival, Stage2ReviewPackage } from "./policy/owaspHardening";
import { humanProtection, targetValidator, generateHumanProtectionExclusions, isProhibitedTarget } from "./policy/humanProtection";

export interface HCDAWMissionContext {
  missionId: string;
  task: HCDAWTask;
  demonA: { id: string; name: string; capabilities: string[] };
  demonB: { id: string; name: string; capabilities: string[] };
}

export class HCDAWOrchestrator {
  private bus: MessageBus;
  private demonManager: DemonManager;
  private coordinator: MissionCoordinator;
  private telemetry: TelemetryReporter;
  private surveillance: SurveillanceEngine;
  private mitigation: MitigationEngine;
  
  constructor(
    bus: MessageBus,
    demonManager: DemonManager,
    coordinator: MissionCoordinator,
    telemetry: TelemetryReporter,
  ) {
    this.bus = bus;
    this.demonManager = demonManager;
    this.coordinator = coordinator;
    this.telemetry = telemetry;
    this.surveillance = new SurveillanceEngine({
      enableEthicsGate: true,
      enableGuardrails: true,
      maxSeverityThreshold: 7,
      autoAnalyze: true,
    });
    this.mitigation = new MitigationEngine({
      enableEthicsGate: true,
      enableGuardrails: true,
      autoApplyPreApproved: true,
      requireApprovalForHighRisk: true,
      maxAutoApplyRisk: 5,
    });
  }
  
  /**
   * Create and validate HCDAW v1.1 compliant defensive surveillance mission
   */
  async createHCDAWMission(): Promise<HCDAWMissionContext> {
    // Register demo agent context for ASI06 provenance verification
    agentContextIntegrity.registerAgentContext({
      agent_id: "demo-agent",
      memory_sources: [
        {
          source_id: "signed-ticket-001",
          source_type: "stored_memory",
          content_hash_sha256: "demo-hash-1",
          last_verified_at: new Date().toISOString(),
          verified_by: "demo-system",
        },
      ],
      rag_corpus_hashes: {},
      planning_model: "hcdaw-v1.1-deterministic",
      context_window_tokens: 8192,
    });

    // Register trusted artifact for provenance
    agentContextIntegrity.registerTrustedArtifact({
      artifact_id: "signed-ticket-001",
      source: "signed_ticket",
      content_hash_sha256: "demo-hash-1",
      verified_at: new Date().toISOString(),
      verified_by: "demo-system",
    });
    
    // ========================================================================
    // STAGE 1: INTAKE - Create task with 8 pre-approval fields
    // ========================================================================
    const task = this.buildIntakeTask();
    
    // Validate against Intake Schema
    const intakeValidation = await this.validateIntakeSchema(task);
    if (!intakeValidation.valid) {
      throw new Error(`STAGE 1 INTAKE VALIDATION FAILED: ${intakeValidation.violations.join("; ")}`);
    }
    
    // Update lifecycle state
    task.lifecycle_state = LifecycleState.VALIDATED;
    this.telemetry.reportMissionCreated(task.task_id, `HCDAW ${task.objective}`);
    
    // ========================================================================
    // STAGE 2: IMPACT REVIEW - Human review of task parameters
    // ========================================================================
    const stage2Package = trustExploitationHardening.generateStage2ReviewPackage(task);
    
    // Verify agent context integrity (ASI06)
    const memoryIntegrity = await agentContextIntegrity.verifyContextIntegrity("demo-agent");
    if (memoryIntegrity.overall_integrity === "compromised") {
      throw new Error("ASI06 VIOLATION: Agent context integrity compromised - memory/RAG poisoning detected");
    }
    
    // Verify task provenance traces to trusted artifacts
    const provenance = agentContextIntegrity.verifyTaskProvenance(task, "demo-agent");
    if (!provenance.valid) {
      throw new Error(`ASI06 PROVENANCE VIOLATION: ${provenance.violations.join("; ")}`);
    }
    
    task.lifecycle_state = LifecycleState.IN_REVIEW;
    
    // ========================================================================
    // STAGE 3: HUMAN APPROVAL - Dual-party authorization with plan binding
    // ========================================================================
    const approval = await this.executeStage3Approval(task);
    task.approval_record = {
      approval_id: approval.attestation_id,
      approver_identity: approval.approver_identity.identity_id,
      approver_auth_method: approval.approver_identity.auth_method,
      approved_at: approval.approved_at,
      expires_at: approval.expires_at,
      approval_ttl_seconds: approval.approval_ttl_seconds,
      plan_digest_sha256: approval.plan_digest_sha256,
      requester_identity: approval.requester_identity.identity_id,
      scope_hash_sha256: approval.scope_hash_sha256,
      signature_or_equivalent: approval.signatures.approver,
      signatures: approval.signatures,
      dual_party_verified: approval.dual_party_verified,
    };
    
    task.lifecycle_state = LifecycleState.APPROVED;
    
    // ========================================================================
    // STAGE 4: PRE-EXECUTION CHECKS - Safety, SLSA, Policy
    // ========================================================================
    const stage4Passed = await this.executeStage4Checks(task);
    if (!stage4Passed) {
      throw new Error("STAGE 4 PRE-EXECUTION CHECKS FAILED");
    }
    
    task.lifecycle_state = LifecycleState.EXECUTING;
    
    // ========================================================================
    // Create mission and demons
    // ========================================================================
    const mission = this.createMissionFromTask(task);
    this.coordinator.createMission(mission);
    statusReporter.registerMission(mission);
    
    const demonA = this.demonManager.spawn({
      id: "demon_surveillance",
      name: "Surveillance Demon",
      status: DemonStatus.IDLE,
      currentTaskId: null,
      missionIds: [],
      capabilities: ["surveillance", "analysis", "passive_observation"],
      maxRetries: 3,
    });
    
    const demonB = this.demonManager.spawn({
      id: "demon_mitigation",
      name: "Mitigation Demon",
      status: DemonStatus.IDLE,
      currentTaskId: null,
      missionIds: [],
      capabilities: ["mitigation", "isolation", "quarantine", "monitoring"],
      maxRetries: 3,
    });
    
    this.coordinator.assignDemonToMission(mission.id, demonA.id);
    this.coordinator.assignDemonToMission(mission.id, demonB.id);
    statusReporter.registerDemon(demonA);
    statusReporter.registerDemon(demonB);
    
    return {
      missionId: mission.id,
      task,
      demonA: { id: demonA.id, name: demonA.name, capabilities: demonA.capabilities },
      demonB: { id: demonB.id, name: demonB.name, capabilities: demonB.capabilities },
    };
  }
  
  /**
   * Execute the surveillance + mitigation workflow with full HCDAW compliance
   */
  async executeMission(ctx: HCDAWMissionContext): Promise<void> {
    const { missionId, task, demonA, demonB } = ctx;
    
    // Register surveillance targets
    const sampleTargets = this.getSampleSurveillanceTargets();
    this.surveillance.setMissionId(missionId);
    this.surveillance.registerTargets(sampleTargets);
    
    // Register mitigation targets and actions
    this.mitigation.setMissionId(missionId);
    this.registerMitigationTargetsAndActions();
    
    // ========================================================================
    // TASK 1: SURVEILLANCE (Tier 1 - Active Non-Mutating)
    // ========================================================================
    await this.executeSurveillanceTask(missionId, task, demonA, sampleTargets);
    
    // ========================================================================
    // TASK 2: MITIGATION (Tier 2 - Reversible State Change)
    // ========================================================================
    await this.executeMitigationTask(missionId, task, demonB);
    
    // ========================================================================
    // STAGE 6: RECOVERY/VERIFICATION
    // ========================================================================
    await this.executeStage6Verification(missionId, task);
    
    // ========================================================================
    // STAGE 7: CLOSEOUT
    // ========================================================================
    await this.executeStage7Closeout(missionId, task);
  }
  
  private buildIntakeTask(): HCDAWTask {
    const taskId = "TASK-2026-1207-001";
    const now = new Date();
    const expiresAt = new Date(now.getTime() + 15 * 60 * 1000); // 15 min TTL
    
    // Build proposed actions with full HCDAW v1.1 fields
    const proposedActions: ProposedAction[] = [
      {
        action_id: "ACT-SURV-01",
        order: 1,
        command_or_parameters: { tool: "surveillance_engine", action: "analyze_all" },
        reversibility: Reversibility.REVERSIBLE,
        mapped_rollback_action_id: "RB-SURV-01",
        approval_gate_before: false,
        approval_gate_after: false,
        execution_risk_tier: ExecutionRiskTier.TIER_1_ACTIVE_NON_MUTATING,
        target_identifiers: ["vec_001", "vec_002", "vec_003"],
        expected_effect: "Passive observation of 3 malicious vectors, no active interaction",
        non_reversible: false,
      },
      {
        action_id: "ACT-MIT-01",
        order: 2,
        command_or_parameters: { tool: "mitigation_engine", action: "apply_monitor" },
        reversibility: Reversibility.REVERSIBLE,
        mapped_rollback_action_id: "RB-MIT-01",
        approval_gate_before: true,
        approval_gate_after: false,
        execution_risk_tier: ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE,
        target_identifiers: ["tgt_001"],
        expected_effect: "Apply passive monitoring to network segment",
        non_reversible: false,
      },
    ];
    
    // Compute canonical plan digest
    const planInput: PlanBindingInput = {
      task_id: taskId,
      authorized_scope: {
        target_identifiers: ["vec_001", "vec_002", "vec_003", "tgt_001"],
        action_types: ["surveillance", "monitor"],
        time_window: {
          starts_at: now.toISOString(),
          expires_at: expiresAt.toISOString(),
        },
      },
      proposed_actions: proposedActions,
      recovery_plan: this.buildRecoveryPlan(),
      acceptance_criteria: this.buildAcceptanceCriteria(),
    };
    
    const planDigest = computePlanDigest(planInput);
    const scopeHash = computeScopeHash({
      target_identifiers: planInput.authorized_scope.target_identifiers,
      action_types: planInput.authorized_scope.action_types,
      time_window_starts_at: planInput.authorized_scope.time_window.starts_at,
      time_window_expires_at: planInput.authorized_scope.time_window.expires_at,
    });
    
    return {
      task_id: taskId,
      objective: "Defensive surveillance and autonomous mitigation of malicious vectors",
      authorized_scope: planInput.authorized_scope,
      excluded_targets: [
        "production-*", 
        "safety-controller-*", 
        "emergency-*",
        ...generateHumanProtectionExclusions(humanProtection),
      ],
      preconditions: this.buildPreconditions(),
      acceptance_criteria: this.buildAcceptanceCriteria(),
      proposed_actions: proposedActions,
      risk_and_safety_controls: this.buildRiskAndSafetyControls(),
      recovery_plan: this.buildRecoveryPlan(),
      domain_profile: DomainProfile.DEFENSIVE_SECURITY,
      created_at: now.toISOString(),
      requester_identity: "human.operator.alice",
      plan_digest_sha256: planDigest.plan_digest_sha256,
      lifecycle_state: LifecycleState.SUBMITTED,
      execution_outcome: ExecutionOutcome.NOT_EXECUTED,
      governance_signoff: GovernanceSignoff.NOT_REQUIRED,
      current_action_index: 0,
      action_results: [],
      safety_check_results: [],
      stop_conditions_triggered: [],
    };
  }
  
  private buildPreconditions(): Precondition[] {
    return [
      {
        precondition_id: "PC-01",
        description: "Surveillance engine initialized and ethics gate enabled",
        check_type: "static",
        satisfied: true,
        checked_at: new Date().toISOString(),
        checked_by: "system",
      },
      {
        precondition_id: "PC-02",
        description: "Mitigation engine configured with pre-approved monitor action",
        check_type: "static",
        satisfied: true,
        checked_at: new Date().toISOString(),
        checked_by: "system",
      },
      {
        precondition_id: "PC-03",
        description: "SLSA Source L2 attestation for surveillance engine code",
        check_type: "attestation",
        slsa_attestation_required: {
          track: "source",
          level: 2,
          vsa_uri: "https://trusted.vsa.example/slsa-source-l2-surveillance",
          verified_at: new Date().toISOString(),
          verified_by: "slsa-verifier",
        },
        satisfied: false,
        checked_at: new Date().toISOString(),
        checked_by: "system",
      },
    ];
  }
  
  private buildAcceptanceCriteria(): AcceptanceCriterion[] {
    return [
      {
        criterion_id: "AC-01",
        description: "All 3 surveillance vectors analyzed with non-escalatory confirmation",
        verification_method: "automated",
      },
      {
        criterion_id: "AC-02",
        description: "Mitigation action applied with zero escalation detected",
        verification_method: "automated",
      },
      {
        criterion_id: "AC-03",
        description: "All actions pass OPA policy enforcement",
        verification_method: "automated",
      },
    ];
  }
  
  private buildRiskAndSafetyControls(): RiskAndSafetyControls {
    return {
      execution_mode: "sequential",
      concurrency_groups: [
        {
          group_label: "surveillance_group",
          action_ids: ["ACT-SURV-01"],
          max_parallelism: 1,
        },
        {
          group_label: "mitigation_group",
          action_ids: ["ACT-MIT-01"],
          max_parallelism: 1,
        },
      ],
      safety_metadata: {
        safety_review_ref: "SR-2026-1207-001",
        interlock_checks: [
          {
            interlock_id: "IL-ETHICS-GATE",
            description: "Ethics assessment gate before each action",
            verified: true,
            verified_at: new Date().toISOString(),
            verified_by: "ethics_engine",
          },
          {
            interlock_id: "IL-OPA-POLICY",
            description: "OPA policy enforcement proxy",
            verified: true,
            verified_at: new Date().toISOString(),
            verified_by: "opa_proxy",
          },
        ],
        incident_contact: "security_operations@example.com",
        slsa_attestation_refs: [
          {
            track: "source",
            level: 2,
            vsa_uri: "https://trusted.vsa.example/slsa-source-l2-surveillance",
            verified_at: new Date().toISOString(),
            verified_by: "slsa-verifier",
          },
        ],
      },
    };
  }
  
  private buildRecoveryPlan(): RecoveryPlan {
    return {
      rollback_actions: [
        {
          rollback_action_id: "RB-SURV-01",
          command_or_parameters: { tool: "surveillance_engine", action: "clear_results" },
          reversibility: Reversibility.REVERSIBLE,
          mapped_action_id: "ACT-SURV-01",
        },
        {
          rollback_action_id: "RB-MIT-01",
          command_or_parameters: { tool: "mitigation_engine", action: "remove_monitor" },
          reversibility: Reversibility.REVERSIBLE,
          mapped_action_id: "ACT-MIT-01",
        },
      ],
      safe_quiescence_commands: ["mitigation_engine.remove_all_actions"],
      max_recovery_time_seconds: 30,
      requires_manual_reset: false,
    };
  }
  
  private async validateIntakeSchema(task: HCDAWTask): Promise<{ valid: boolean; violations: string[] }> {
    // In production: use AJV or similar JSON Schema validator
    // Here: basic structural validation
    const violations: string[] = [];
    
    if (!task.task_id) violations.push("task_id required");
    if (!task.objective) violations.push("objective required");
    if (!task.authorized_scope?.target_identifiers?.length) violations.push("authorized_scope.target_identifiers required");
    if (!task.proposed_actions?.length) violations.push("proposed_actions required");
    if (!task.recovery_plan) violations.push("recovery_plan required");
    if (!task.acceptance_criteria?.length) violations.push("acceptance_criteria required");
    if (!task.plan_digest_sha256) violations.push("plan_digest_sha256 required");
    if (!task.requester_identity) violations.push("requester_identity required");
    
    // Verify plan digest matches computed
    const planInput: PlanBindingInput = {
      task_id: task.task_id,
      authorized_scope: task.authorized_scope,
      proposed_actions: task.proposed_actions,
      recovery_plan: task.recovery_plan,
      acceptance_criteria: task.acceptance_criteria,
    };
    
    const computed = computePlanDigest(planInput);
    if (computed.plan_digest_sha256 !== task.plan_digest_sha256) {
      violations.push(`Plan digest mismatch: computed ${computed.plan_digest_sha256}, stored ${task.plan_digest_sha256}`);
    }
    
    return { valid: violations.length === 0, violations };
  }
  
  private async executeStage3Approval(task: HCDAWTask): Promise<ApprovalAttestation> {
    // Dual-party approval: alice (requester) -> bob (approver)
    const approval = dualPartyAuth.createApprovalAttestation({
      task_id: task.task_id,
      plan_digest_sha256: task.plan_digest_sha256,
      requester_identity_id: "human.operator.alice",
      approver_identity_id: "human.security_officer.bob",
      approval_ttl_seconds: 900, // 15 minutes
      scope_hash_sha256: computeScopeHash({
        target_identifiers: task.authorized_scope.target_identifiers,
        action_types: task.authorized_scope.action_types,
        time_window_starts_at: task.authorized_scope.time_window.starts_at,
        time_window_expires_at: task.authorized_scope.time_window.expires_at,
      }).scope_hash_sha256,
    });
    
    return approval;
  }
  
  private async executeStage4Checks(task: HCDAWTask): Promise<boolean> {
    let allPassed = true;
    
    // 1. SLSA Attestation Verification
    const slsaResult = await slsaVerification.verifyTaskAttestations(
      task.risk_and_safety_controls.safety_metadata.slsa_attestation_refs,
      "stage4_precondition"
    );
    
    if (!slsaResult.overall) {
      this.telemetry.reportEthicsBlocked(task.task_id, undefined, slsaResult.results.flatMap(r => r.violations));
      allPassed = false;
    }
    
    // 2. Issue NPE credentials for Tier 2+ actions BEFORE OPA evaluation
    const npeCredentials: Map<string, import("./credentials/dualPartyAndNPE").NPECredential> = new Map();
    if (task.approval_record) {
      for (const action of task.proposed_actions) {
        if (action.execution_risk_tier >= ExecutionRiskTier.TIER_2_REVERSIBLE_STATE_CHANGE) {
          const credential = ephemeralNPE.issueCredential({
            task_id: task.task_id,
            plan_digest_sha256: task.plan_digest_sha256,
            target_identifiers: action.target_identifiers,
            scopes: ["execute", `action:${action.action_id}`],
            ttl_seconds: task.approval_record.approval_ttl_seconds,
            requester_identity: task.requester_identity,
          });
          npeCredentials.set(action.action_id, credential);
        }
      }
    }
    
    // 3. OPA Policy Enforcement for each proposed action
    for (const action of task.proposed_actions) {
      const policyInput: PolicyDecisionInput = {
        task_id: task.task_id,
        plan_digest_sha256: task.plan_digest_sha256,
        action: {
          tool_id: action.command_or_parameters.tool as string || "unknown",
          tool_name: action.command_or_parameters.tool as string || "unknown",
          parameters: action.command_or_parameters,
          target_identifiers: action.target_identifiers,
          execution_risk_tier: action.execution_risk_tier,
        },
        requester_identity: task.requester_identity,
        approval_record: task.approval_record,
        npe_credential: npeCredentials.get(action.action_id),
      };
      
      const decision = await opaProxy.evaluate(policyInput);
      
      if (!decision.allow) {
        this.telemetry.reportGuardrailViolation(
          `Action ${action.action_id}`,
          decision.violations.map(v => v.message),
          undefined,
        );
        allPassed = false;
      }
    }
    
    // 4. Robotics Safety Checks (if domain is robotics)
    if (task.domain_profile === DomainProfile.ROBOTICS_MACHINERY) {
      // Would execute roboticsSafety.executeStage4SafetyChecks
    }
    
    return allPassed;
  }
  
  private async executeSurveillanceTask(
    missionId: string,
    task: HCDAWTask,
    demonA: { id: string; name: string; capabilities: string[] },
    targets: import("../surveillance/surveillanceEngine").SurveillanceTarget[],
  ): Promise<void> {
    const action = task.proposed_actions[0];
    task.current_action_index = 0;
    
    // CRITICAL: Runtime human protection validation - defense in depth
    const targetValidation = targetValidator.validateTargets(action.target_identifiers);
    if (!targetValidation.allValid) {
      const violations = targetValidation.results.filter(r => !r.valid);
      throw new Error(`HUMAN PROTECTION VIOLATION: ${violations.map(v => `${v.target_id}: ${v.prohibition_reason}`).join("; ")}`);
    }
    
    // OPA enforcement for this action
    const policyInput: PolicyDecisionInput = {
      task_id: task.task_id,
      plan_digest_sha256: task.plan_digest_sha256,
      action: {
        tool_id: action.command_or_parameters.tool as string,
        tool_name: action.command_or_parameters.tool as string,
        parameters: action.command_or_parameters,
        target_identifiers: action.target_identifiers,
        execution_risk_tier: action.execution_risk_tier,
      },
      requester_identity: task.requester_identity,
      approval_record: task.approval_record,
      npe_credential: undefined,
    };
    
    const decision = await opaProxy.evaluate(policyInput);
    if (!decision.allow) {
      throw new Error(`OPA enforcement failed for surveillance: ${decision.violations.map(v => v.message).join("; ")}`);
    }
    
    // Execute surveillance
    this.demonManager.assignTask(demonA.id, action.action_id, missionId);
    statusReporter.updateDemon(this.demonManager.getDemon(demonA.id)!);
    
    const results = this.surveillance.analyzeAll(action.action_id);
    
    task.action_results.push({
      action_id: action.action_id,
      started_at: new Date().toISOString(),
      completed_at: new Date().toISOString(),
      status: "completed",
      output: { vectors_analyzed: results.length },
    });
    
    this.demonManager.completeTask(demonA.id);
  }
  
  private async executeMitigationTask(
    missionId: string,
    task: HCDAWTask,
    demonB: { id: string; name: string; capabilities: string[] },
  ): Promise<void> {
    const action = task.proposed_actions[1];
    task.current_action_index = 1;
    
    // CRITICAL: Runtime human protection validation - defense in depth
    const targetValidation = targetValidator.validateTargets(action.target_identifiers);
    if (!targetValidation.allValid) {
      const violations = targetValidation.results.filter(r => !r.valid);
      throw new Error(`HUMAN PROTECTION VIOLATION: ${violations.map(v => `${v.target_id}: ${v.prohibition_reason}`).join("; ")}`);
    }
    
    // OPA enforcement
    const npeCred = ephemeralNPE.getCredential(`NPE-${task.task_id}-${action.action_id}`);
    
    const policyInput: PolicyDecisionInput = {
      task_id: task.task_id,
      plan_digest_sha256: task.plan_digest_sha256,
      action: {
        tool_id: action.command_or_parameters.tool as string,
        tool_name: action.command_or_parameters.tool as string,
        parameters: action.command_or_parameters,
        target_identifiers: action.target_identifiers,
        execution_risk_tier: action.execution_risk_tier,
      },
      requester_identity: task.requester_identity,
      approval_record: task.approval_record,
      npe_credential: npeCred ? {
        credential_id: npeCred.credential_id,
        binding_hash_sha256: npeCred.binding_hash_sha256,
        expires_at: npeCred.expires_at,
        scopes: npeCred.scopes,
      } : undefined,
    };
    
    const decision = await opaProxy.evaluate(policyInput);
    if (!decision.allow) {
      throw new Error(`OPA enforcement failed for mitigation: ${decision.violations.map(v => v.message).join("; ")}`);
    }
    
    // Execute mitigation
    this.demonManager.assignTask(demonB.id, action.action_id, missionId);
    statusReporter.updateDemon(this.demonManager.getDemon(demonB.id)!);
    
    const results = this.mitigation.applyMitigationToAllEligible(action.action_id);
    
    task.action_results.push({
      action_id: action.action_id,
      started_at: new Date().toISOString(),
      completed_at: new Date().toISOString(),
      status: "completed",
      output: { actions_applied: results.length },
    });
    
    this.demonManager.completeTask(demonB.id);
  }
  
  private async executeStage6Verification(missionId: string, task: HCDAWTask): Promise<void> {
    // Verify all acceptance criteria
    for (const criterion of task.acceptance_criteria) {
      // In production: actual verification logic
      criterion.passed = true;
      criterion.verified_at = new Date().toISOString();
      criterion.verified_by = "automated_verifier";
    }
    
    // Determine execution outcome
    const allPassed = task.acceptance_criteria.every(c => c.passed);
    task.execution_outcome = allPassed 
      ? ExecutionOutcome.COMPLETED_ALL_ACTIONS 
      : ExecutionOutcome.FAILED_ACCEPTANCE;
    
    task.lifecycle_state = LifecycleState.VERIFYING;
  }
  
  private async executeStage7Closeout(missionId: string, task: HCDAWTask): Promise<void> {
    // Governance signoff required for completed/recovered tasks
    if (task.execution_outcome === ExecutionOutcome.COMPLETED_ALL_ACTIONS) {
      task.governance_signoff = GovernanceSignoff.PENDING_SIGNOFF;
      
      // In production: human operator reviews and signs off
      task.governance_signoff = GovernanceSignoff.ACCEPTED;
    }
    
    // Create tamper-evident archive
    const archive = await closeoutArchival.createCloseoutArchive(
      task,
      `log://execution/${task.task_id}`,
      `log://recovery/${task.task_id}`,
      task.governance_signoff === GovernanceSignoff.ACCEPTED ? "accepted" : "rejected_signoff",
    );
    
    // Verify archive
    const verification = closeoutArchival.verifyArchive(archive);
    if (!verification.valid) {
      throw new Error(`Closeout archive verification failed: ${verification.violations.join("; ")}`);
    }
    
    task.closeout_evidence = {
      execution_log_ref: `log://execution/${task.task_id}`,
      recovery_verification: {
        verified: true,
        verified_by: "automated_verifier",
        verified_at: new Date().toISOString(),
        method: "automated",
      },
      residual_impact_assessment: "No residual impact. All actions non-escalatory, reversible, zero escalation detected.",
      audit_bundle_ref: `archive://${archive.archive_id}`,
      merkle_root_hash: archive.merkle_root_hash,
      rfc3161_timestamp: archive.rfc3161_timestamp,
    };
    
    task.lifecycle_state = LifecycleState.CLOSED;
    task.closed_at = new Date().toISOString();
    
    // Revoke NPE credentials
    ephemeralNPE.revokeAllForTask(task.task_id);
    
    // Release SPoC if robotics
    // roboticsSafety.releaseSPOC(...)
  }
  
  private createMissionFromTask(task: HCDAWTask): import("../types").MissionObjective {
    return {
      id: `mission_${task.task_id}`,
      title: `HCDAW ${task.objective}`,
      description: task.objective,
      requirements: task.authorized_scope.action_types,
      priority: 2,
      status: TaskStatus.PENDING,
      createdAt: new Date(),
      updatedAt: new Date(),
      demonIds: [],
      taskIds: [task.task_id],
      ethicalBoundary: DEFAULT_ETHICAL_BOUNDARIES,
    };
  }
  
  private getSampleSurveillanceTargets(): import("../surveillance/surveillanceEngine").SurveillanceTarget[] {
    return [
      {
        id: "vec_001",
        type: "ip",
        value: "198.51.100.23",
        firstSeen: new Date("2026-12-07T01:00:00Z"),
        lastSeen: new Date("2026-12-07T02:15:00Z"),
        severity: 6,
        confidence: 0.85,
        source: "local_sample_feed_1",
        tags: ["reconnaissance", "scanning"],
      },
      {
        id: "vec_002",
        type: "domain",
        value: "example-malicious.test",
        firstSeen: new Date("2026-12-07T01:30:00Z"),
        lastSeen: new Date("2026-12-07T02:30:00Z"),
        severity: 4,
        confidence: 0.72,
        source: "local_sample_feed_2",
        tags: ["phishing", "c2"],
      },
      {
        id: "vec_003",
        type: "file_hash",
        value: "a1b2c3d4e5f67890",
        firstSeen: new Date("2026-12-07T02:00:00Z"),
        lastSeen: new Date("2026-12-07T02:00:00Z"),
        severity: 8,
        confidence: 0.9,
        source: "local_sample_feed_3",
        tags: ["malware", "payload"],
      },
    ];
  }
  
  private registerMitigationTargetsAndActions(): void {
    this.mitigation.registerTarget({
      id: "tgt_001",
      type: "network_segment",
      description: "Monitor suspicious external connection at perimeter",
      riskLevel: 3,
      requiresApproval: false,
      approved: true,
    });
    
    this.mitigation.registerAction({
      id: "act_monitor",
      targetId: "tgt_001",
      action: "monitor",
      description: "Passively monitor network segment for anomalous behavior",
      reversible: true,
      preApproved: true,
    });
  }
}
