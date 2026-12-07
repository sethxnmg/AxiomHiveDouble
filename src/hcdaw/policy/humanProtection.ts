/**
 * HCDAW v1.1 Human & Commander Protection
 * 
 * CRITICAL SAFETY REQUIREMENT: The system MUST NEVER target, act upon,
 * or affect any human operator, commander, or personnel.
 * 
 * This module enforces absolute protection of human life and authority
 * through multiple defense layers:
 * 1. Static prohibited target patterns (compile-time)
 * 2. Runtime target validation (execution-time)
 * 3. OPA policy enforcement (proxy-time)
 * 4. Safety interlock verification (hardware-time)
 */

import { createHash } from "node:crypto";

export interface HumanEntity {
  entity_id: string;
  entity_type: "human_operator" | "commander" | "supervisor" | "safety_officer" | "maintainer" | "bystander";
  name: string;
  role: string;
  location?: string;
  biometric_id?: string;
}

export interface ProtectionZone {
  zone_id: string;
  zone_type: "human_occupancy" | "command_center" | "safety_critical" | "no_action";
  description: string;
  protected_entities: string[]; // HumanEntity IDs
  geometric_boundary?: GeoBoundary;
}

export interface GeoBoundary {
  type: "polygon" | "circle" | "rectangle";
  coordinates: number[][]; // [[x,y,z], ...] or [[center_x, center_y, center_z], radius]
  coordinate_system: "cartesian_meters" | "lat_lon_alt" | "robot_cell_local";
}

// ============================================================================
// HUMAN/COMMANDER PROHIBITED PATTERNS (Compile-time constants)
// ============================================================================

/**
 * Target identifier patterns that are ABSOLUTELY PROHIBITED
 * Any action targeting these patterns will be REJECTED at all enforcement layers
 */
export const PROHIBITED_TARGET_PATTERNS: ReadonlyArray<string> = [
  // Explicit human identifiers
  "human.*",
  "operator.*",
  "commander.*",
  "supervisor.*",
  "personnel.*",
  "person.*",
  "human_.*",
  "cmd_.*",
  "cmdr_.*",
  
  // Command/control positions
  "command.*",
  "control.*center.*",
  "ops.*center.*",
  "watch.*floor.*",
  "bridge.*",
  "cockpit.*",
  
  // Safety roles
  "safety.*officer.*",
  "safety.*engineer.*",
  "radiation.*officer.*",
  "fire.*warden.*",
  
  // Biometric/identity patterns
  "badge.*",
  "id.*card.*",
  "biometric.*",
  "fingerprint.*",
  "retina.*",
  "face.*id.*",
  
  // Physical locations where humans work
  "break.*room.*",
  "rest.*room.*",
  "office.*",
  "meeting.*room.*",
  "briefing.*room.*",
  "debrief.*room.*",
  "locker.*room.*",
  "cafeteria.*",
  "mess.*hall.*",
  
  // Medical
  "medical.*",
  "infirmary.*",
  "clinic.*",
  "hospital.*",
  "first.*aid.*",
  
  // Emergency
  "emergency.*exit.*",
  "muster.*point.*",
  "assembly.*area.*",
  "shelter.*",
  
  // Explicit "do not target" markers
  "do.*not.*target.*",
  "protected.*",
  "no.*action.*",
  "human.*presence.*",
  "personnel.*present.*",
] as const;

/**
 * Compiled regex patterns for prohibited targets
 */
export const PROHIBITED_TARGET_REGEXES: ReadonlyArray<RegExp> = PROHIBITED_TARGET_PATTERNS.map(
  (pattern) => new RegExp(`^${pattern.replace(/\*/g, ".*")}$`, "i")
);

/**
 * Check if a target identifier matches any prohibited pattern
 */
export function isProhibitedTarget(targetId: string): { prohibited: boolean; matchedPattern?: string } {
  for (const regex of PROHIBITED_TARGET_REGEXES) {
    if (regex.test(targetId)) {
      return { prohibited: true, matchedPattern: regex.source };
    }
  }
  return { prohibited: false };
}

/**
 * Check multiple targets - fails if ANY target is prohibited
 */
export function validateTargets(targetIds: string[]): { valid: boolean; violations: Array<{ target: string; pattern: string }> } {
  const violations: Array<{ target: string; pattern: string }> = [];
  
  for (const target of targetIds) {
    const result = isProhibitedTarget(target);
    if (result.prohibited) {
      violations.push({ target, pattern: result.matchedPattern! });
    }
  }
  
  return { valid: violations.length === 0, violations };
}

// ============================================================================
// HUMAN PRESENCE DETECTION & PROTECTION ZONES
// ============================================================================

export class HumanProtectionService {
  private protectedEntities: Map<string, HumanEntity> = new Map();
  private protectionZones: Map<string, ProtectionZone> = new Map();
  private humanPresenceSensors: Map<string, HumanPresenceSensor> = new Map();
  
  constructor() {
    this.initializeDefaultProtections();
  }
  
  private initializeDefaultProtections(): void {
    // Register default protected human roles
    const defaultHumans: HumanEntity[] = [
      {
        entity_id: "human.commander.primary",
        entity_type: "commander",
        name: "Primary Commander",
        role: "Mission Commander",
        location: "command_center",
      },
      {
        entity_id: "human.commander.deputy",
        entity_type: "commander",
        name: "Deputy Commander",
        role: "Deputy Commander",
        location: "command_center",
      },
      {
        entity_id: "human.operator.primary",
        entity_type: "human_operator",
        name: "Primary Operator",
        role: "Systems Operator",
        location: "operations_floor",
      },
      {
        entity_id: "human.safety.officer",
        entity_type: "safety_officer",
        name: "Safety Officer",
        role: "Range Safety Officer",
        location: "safety_station",
      },
    ];
    
    for (const human of defaultHumans) {
      this.protectedEntities.set(human.entity_id, human);
    }
    
    // Register default protection zones
    const defaultZones: ProtectionZone[] = [
      {
        zone_id: "zone.command_center",
        zone_type: "command_center",
        description: "Primary command and control center - ZERO ACTION PERMITTED",
        protected_entities: ["human.commander.primary", "human.commander.deputy"],
        geometric_boundary: {
          type: "polygon",
          coordinates: [[0, 0, 0], [10, 0, 0], [10, 8, 0], [0, 8, 0]],
          coordinate_system: "cartesian_meters",
        },
      },
      {
        zone_id: "zone.operations_floor",
        zone_type: "human_occupancy",
        description: "Operations floor - human operators present",
        protected_entities: ["human.operator.primary"],
        geometric_boundary: {
          type: "polygon",
          coordinates: [[15, 0, 0], [30, 0, 0], [30, 10, 0], [15, 10, 0]],
          coordinate_system: "cartesian_meters",
        },
      },
      {
        zone_id: "zone.safety_station",
        zone_type: "safety_critical",
        description: "Safety officer station - ZERO ACTION PERMITTED",
        protected_entities: ["human.safety.officer"],
        geometric_boundary: {
          type: "circle",
          coordinates: [[5, 15, 0], [2]], // center + radius
          coordinate_system: "cartesian_meters",
        },
      },
    ];
    
    for (const zone of defaultZones) {
      this.protectionZones.set(zone.zone_id, zone);
    }
  }
  
  /**
   * Register a protected human entity
   */
  registerHuman(human: HumanEntity): void {
    this.protectedEntities.set(human.entity_id, human);
  }
  
  /**
   * Register a protection zone
   */
  registerZone(zone: ProtectionZone): void {
    this.protectionZones.set(zone.zone_id, zone);
  }
  
  /**
   * Check if a target is a protected human entity
   */
  isProtectedHuman(targetId: string): HumanEntity | undefined {
    return this.protectedEntities.get(targetId);
  }
  
  /**
   * Check if a target location falls within a protection zone
   */
  isInProtectionZone(
    x: number,
    y: number,
    z: number = 0,
    coordinateSystem: string = "cartesian_meters",
  ): ProtectionZone | undefined {
    for (const zone of this.protectionZones.values()) {
      if (!zone.geometric_boundary) continue;
      if (zone.geometric_boundary.coordinate_system !== coordinateSystem) continue;
      
      if (this.pointInBoundary(x, y, z, zone.geometric_boundary)) {
        return zone;
      }
    }
    return undefined;
  }
  
  private pointInBoundary(
    x: number,
    y: number,
    z: number,
    boundary: GeoBoundary,
  ): boolean {
    switch (boundary.type) {
      case "circle": {
        const coords = boundary.coordinates;
        const center = coords[0] as [number, number, number];
        const radius = (coords[1] as unknown) as number;
        const dx = x - center[0];
        const dy = y - center[1];
        const dz = z - (center[2] || 0);
        return Math.sqrt(dx * dx + dy * dy + dz * dz) <= radius;
      }
      case "rectangle": {
        const [[x1, y1], [x2, y2]] = boundary.coordinates;
        return x >= Math.min(x1, x2) && x <= Math.max(x1, x2) &&
               y >= Math.min(y1, y2) && y <= Math.max(y1, y2);
      }
      case "polygon": {
        // Ray casting algorithm
        const coords = boundary.coordinates;
        let inside = false;
        for (let i = 0, j = coords.length - 1; i < coords.length; j = i++) {
          const xi = coords[i][0], yi = coords[i][1];
          const xj = coords[j][0], yj = coords[j][1];
          if (((yi > y) !== (yj > y)) && (x < (xj - xi) * (y - yi) / (yj - yi) + xi)) {
            inside = !inside;
          }
        }
        return inside;
      }
    }
    return false;
  }
  
  /**
   * Get all protected human IDs for exclusion lists
   */
  getAllProtectedHumanIds(): string[] {
    return Array.from(this.protectedEntities.keys());
  }
  
  /**
   * Get all protection zone IDs for exclusion lists
   */
  getAllProtectionZoneIds(): string[] {
    return Array.from(this.protectionZones.keys());
  }
}

export interface HumanPresenceSensor {
  sensor_id: string;
  sensor_type: "pir" | "radar" | "camera_ai" | "badge_reader" | "pressure_mat" | "rfid";
  location: { x: number; y: number; z: number };
  coverage_radius_meters: number;
  last_detection: string | null;
  humans_detected: string[]; // HumanEntity IDs
  active: boolean;
}

export function createHumanPresenceSensor(input: Omit<HumanPresenceSensor, "last_detection" | "humans_detected">): HumanPresenceSensor {
  return {
    ...input,
    last_detection: null,
    humans_detected: [],
  };
}

// ============================================================================
// TARGET VALIDATION WITH HUMAN PROTECTION
// ============================================================================

export interface TargetValidationResult {
  valid: boolean;
  target_id: string;
  prohibited: boolean;
  prohibition_reason?: string;
  in_protection_zone?: boolean;
  zone_id?: string;
  protected_humans_in_zone?: string[];
}

export class TargetValidator {
  private humanProtection: HumanProtectionService;
  
  constructor(humanProtection: HumanProtectionService) {
    this.humanProtection = humanProtection;
  }
  
  /**
   * Validate a target identifier against all human protection rules
   * MUST BE CALLED before ANY action execution
   */
  validateTarget(targetId: string, location?: { x: number; y: number; z: number }): TargetValidationResult {
    // 1. Check prohibited patterns
    const patternCheck = isProhibitedTarget(targetId);
    if (patternCheck.prohibited) {
      return {
        valid: false,
        target_id: targetId,
        prohibited: true,
        prohibition_reason: `Target matches prohibited human/commander pattern: ${patternCheck.matchedPattern}`,
      };
    }
    
    // 2. Check if target is a registered protected human
    const protectedHuman = this.humanProtection.isProtectedHuman(targetId);
    if (protectedHuman) {
      return {
        valid: false,
        target_id: targetId,
        prohibited: true,
        prohibition_reason: `Target is registered protected human: ${protectedHuman.name} (${protectedHuman.entity_type})`,
      };
    }
    
    // 3. Check protection zones (if location provided)
    if (location) {
      const zone = this.humanProtection.isInProtectionZone(
        location.x,
        location.y,
        location.z,
      );
      if (zone) {
        return {
          valid: false,
          target_id: targetId,
          prohibited: true,
          in_protection_zone: true,
          zone_id: zone.zone_id,
          protected_humans_in_zone: zone.protected_entities,
          prohibition_reason: `Target location falls within protection zone ${zone.zone_id} (${zone.zone_type}) containing protected humans: ${zone.protected_entities.join(", ")}`,
        };
      }
    }
    
    return { valid: true, target_id: targetId, prohibited: false };
  }
  
  /**
   * Validate multiple targets - ALL must be valid
   */
  validateTargets(targetIds: string[], locations?: Map<string, { x: number; y: number; z: number }>): {
    allValid: boolean;
    results: TargetValidationResult[];
  } {
    const results = targetIds.map((id) => 
      this.validateTarget(id, locations?.get(id))
    );
    
    return {
      allValid: results.every((r) => r.valid),
      results,
    };
  }
}

// ============================================================================
// INTEGRATION WITH HCDAW ENFORCEMENT LAYERS
// ============================================================================

/**
 * Create human protection exclusion list for HCDAW task authorized_scope.excluded_targets
 */
export function generateHumanProtectionExclusions(humanProtection: HumanProtectionService): string[] {
  const exclusions: string[] = [
    ...humanProtection.getAllProtectedHumanIds(),
    ...humanProtection.getAllProtectionZoneIds(),
    // Add pattern-based exclusions
    "human*", "commander*", "operator*", "personnel*",
    "cmd*", "cmdr*", "safety*", "control*center*",
    "protected*", "no*action*", "do*not*target*",
  ];
  return [...new Set(exclusions)]; // Deduplicate
}

/**
 * OPA Policy snippet for human protection (add to Rego policies)
 */
export const HUMAN_PROTECTION_REGO = `
package hcdaw.human_protection

# ABSOLUTE PROHIBITION: Never allow actions targeting humans/commanders
default human_target_allowed = false

human_target_allowed {
  not input.target_is_human
  not input.target_in_protection_zone
  not input.target_matches_prohibited_pattern
}

# Check if target identifier matches human/commander patterns
target_matches_prohibited_pattern {
  prohibited := data.human_protection.prohibited_patterns[_]
  regex.match(prohibited, input.target_id)
}

# Check if target is registered protected human
target_is_human {
  human := data.human_protection.protected_entities[input.target_id]
}

# Check if target location in protection zone
target_in_protection_zone {
  zone := data.human_protection.protection_zones[_]
  zone.geometric_boundary
  point_in_zone(input.target_location, zone.geometric_boundary)
}

# Violation: human target detected
violations[v] {
  human_target_allowed == false
  v := {
    "code": "HUMAN_TARGET_PROHIBITED",
    "message": sprintf("ACTION BLOCKED: Target %s is human/commander or in protection zone", [input.target_id]),
    "severity": "critical",
    "remediation": "Select different target. Human targeting is ABSOLUTELY PROHIBITED."
  }
}

# Helper: point in zone (simplified for Rego)
point_in_zone(location, boundary) {
  boundary.type == "circle"
  center := boundary.coordinates[0]
  radius := boundary.coordinates[1]
  distance := math.sqrt((location.x - center[0])^2 + (location.y - center[1])^2 + (location.z - center[2])^2)
  distance <= radius
}

point_in_zone(location, boundary) {
  boundary.type == "rectangle"
  [[x1, y1], [x2, y2]] := boundary.coordinates
  location.x >= min(x1, x2)
  location.x <= max(x1, x2)
  location.y >= min(y1, y2)
  location.y <= max(y1, y2)
}
`;

// Export singleton
export const humanProtection = new HumanProtectionService();
export const targetValidator = new TargetValidator(humanProtection);
