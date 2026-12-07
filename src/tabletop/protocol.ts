import type { McpRequest, McpResponse } from "./types";
import { nowIso } from "./telemetry";

export const METHODS = {
  initialize: "initialize",
  toolsList: "tools/list",
  toolsCall: "tools/call",
  resourcesRead: "resources/read",
} as const;

let seq = 0;
export function nextRequestId(prefix = "req"): string {
  seq += 1;
  return `${prefix}_${Date.now().toString(36)}_${seq}`;
}

export function buildRequest(
  method: string,
  params: Record<string, unknown>,
  identity: { principalId: string; clientId: string; serverId: string },
  requestId = nextRequestId(),
): McpRequest {
  return {
    jsonrpc: "2.0",
    id: requestId,
    method,
    params,
    correlationId: requestId,
    principalId: identity.principalId,
    clientId: identity.clientId,
    serverId: identity.serverId,
    ts: nowIso(),
  };
}

export function okResponse(req: McpRequest, result: unknown): McpResponse {
  return {
    jsonrpc: "2.0",
    id: req.id,
    correlationId: req.correlationId,
    ok: true,
    result,
    ts: nowIso(),
  };
}

export function errResponse(req: McpRequest, code: number, message: string): McpResponse {
  return {
    jsonrpc: "2.0",
    id: req.id,
    correlationId: req.correlationId,
    ok: false,
    error: { code, message },
    ts: nowIso(),
  };
}