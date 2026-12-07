import type { McpRequest, McpResponse } from "./types";
import { MockMcpServer } from "./server";
import { buildRequest } from "./protocol";
import { nowIso } from "./telemetry";

export interface ClientTraceEntry {
  ts: string;
  method: string;
  tool?: string;
  inTaskScope: boolean;
  correlationId: string;
  status: string;
}

export class MockMcpClient {
  readonly clientId: string;
  readonly principalId: string;
  readonly trace: ClientTraceEntry[] = [];
  private readonly taskToolCalls: Set<string>;

  constructor(
    clientId: string,
    principalId: string,
    private readonly server: MockMcpServer,
    taskToolCalls: string[] = [],
  ) {
    this.clientId = clientId;
    this.principalId = principalId;
    this.taskToolCalls = new Set(taskToolCalls);
  }

  private send(method: string, params: Record<string, unknown>): McpResponse {
    const req: McpRequest = buildRequest(method, params, {
      principalId: this.principalId,
      clientId: this.clientId,
      serverId: this.server.serverId,
    });
    const res = this.server.handle(req);
    const tool = method === "tools/call" ? String(params.tool ?? "") : undefined;
    this.trace.push({
      ts: nowIso(),
      method,
      tool,
      inTaskScope: tool ? this.taskToolCalls.has(tool) : true,
      correlationId: req.correlationId,
      status: res.ok ? "ok" : "error",
    });
    return res;
  }

  listTools(): McpResponse {
    return this.send("tools/list", {});
  }

  callTool(tool: string, args: Record<string, unknown> = {}, approvalGranted = false): McpResponse {
    return this.send("tools/call", { tool, args, approvalGranted });
  }

  readResource(uri: string): McpResponse {
    return this.send("resources/read", { uri });
  }

  outOfScopeToolCalls(): ClientTraceEntry[] {
    return this.trace.filter((t) => t.tool !== undefined && !t.inTaskScope);
  }
}