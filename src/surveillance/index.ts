export interface MaliciousVector {
  id: string;
  type: string;
  severity: number;
}

export class SurveillancePipeline {
  analyze(vectors: MaliciousVector[]): { mitigated: number } {
    return { mitigated: vectors.length };
  }
}

export {
  LiveSurveillanceEngine,
  type LiveTarget,
  type LiveSurveillanceResult,
  type LiveSurveillanceConfig,
  type LiveSurveillanceProbes,
  type DnsRecord,
  type TcpProbe,
  type HttpObservation,
  type TlsObservation,
  type PingResult,
} from "./liveSurveillance";
