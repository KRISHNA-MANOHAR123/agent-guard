import readline from "node:readline";
import { authorizeOperation, type AuthRequest } from "./auth.js";
import { DEFAULT_CONFIG } from "./config.js";
import { validatePolicy } from "./policy.js";
import { formatHtml, formatMarkdown, formatSarif } from "./report.js";
import { redactAllSecrets } from "./rules.js";
import { scanDiff } from "./scanner.js";
import { evaluateTaskScope, type TaskScope } from "./scope.js";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

export const MCP_TOOLS = [
  {
    name: "scan_diff",
    description: "Scan unified git diff text for secrets, test-integrity violations, dangerous ops, and scope drift.",
    inputSchema: {
      type: "object",
      properties: {
        diff: { type: "string" },
        allow: { type: "array", items: { type: "string" } },
      },
      required: ["diff"],
    },
  },
  {
    name: "check_policy",
    description: "Validate an Agent Guard PolicyV1 JSON object.",
    inputSchema: {
      type: "object",
      properties: { policy: { type: "object" } },
      required: ["policy"],
    },
  },
  {
    name: "authorize_command",
    description:
      "Evaluate a proposed agent tool/command operation before execution (ALLOW / DENY / REQUIRE_APPROVAL). Callers cannot self-approve via MCP.",
    inputSchema: {
      type: "object",
      properties: {
        tool: { type: "string" },
        operation: { type: "string", enum: ["read", "write", "delete", "exec", "network"] },
        command: { type: "string" },
        targetPath: { type: "string" },
        taskId: { type: "string" },
      },
      required: ["tool", "operation", "taskId"],
    },
  },
  {
    name: "inspect_scope",
    description: "Evaluate whether a repository-relative file path is permitted under a TaskScope.",
    inputSchema: {
      type: "object",
      properties: {
        scope: { type: "object" },
        filePath: { type: "string" },
      },
      required: ["scope", "filePath"],
    },
  },
  {
    name: "generate_report",
    description: "Scan unified git diff text and return a formatted report (json, markdown, html, or sarif).",
    inputSchema: {
      type: "object",
      properties: {
        diff: { type: "string" },
        format: { type: "string", enum: ["json", "markdown", "html", "sarif"] },
      },
      required: ["diff"],
    },
  },
  {
    name: "get_security_status",
    description: "Return Agent Guard version, runtime dependency footprint, and active capabilities.",
    inputSchema: { type: "object", properties: {} },
  },
];

function wrapText(payload: unknown): { content: Array<{ type: "text"; text: string }> } {
  const safe = redactAllSecrets(JSON.stringify(payload, null, 2));
  return { content: [{ type: "text", text: safe }] };
}

/**
 * Pure JSON-RPC 2.0 request handler for the zero-dependency Agent Guard MCP server.
 */
export function handleMcpRequest(req: JsonRpcRequest): JsonRpcResponse {
  const id = req.id ?? null;
  try {
    if (req.method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "diffguard-ai-mcp", version: "2.0.0" },
        },
      };
    }

    if (req.method === "tools/list") {
      return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
    }

    if (req.method === "tools/call") {
      const name = String(req.params?.name ?? "");
      const args = (req.params?.arguments ?? {}) as Record<string, unknown>;

      switch (name) {
        case "scan_diff": {
          if (typeof args.diff !== "string") {
            return { jsonrpc: "2.0", id, error: { code: -32602, message: "diff must be a string" } };
          }
          const allow = Array.isArray(args.allow) ? args.allow.map(String) : [];
          const res = scanDiff(args.diff, { ...DEFAULT_CONFIG, allow });
          return { jsonrpc: "2.0", id, result: wrapText(res) };
        }
        case "check_policy": {
          const res = validatePolicy(args.policy);
          return { jsonrpc: "2.0", id, result: wrapText(res) };
        }
        case "authorize_command": {
          // Never trust humanApproved from an untrusted MCP caller (the agent being guarded).
          // Out-of-band human approval must come from outside this RPC channel.
          const sanitizedReq: AuthRequest = {
            ...(args as unknown as AuthRequest),
            humanApproved: false,
          };
          const res = authorizeOperation(sanitizedReq);
          return { jsonrpc: "2.0", id, result: wrapText(res) };
        }
        case "inspect_scope": {
          if (typeof args.filePath !== "string" || typeof args.scope !== "object" || !args.scope) {
            return {
              jsonrpc: "2.0",
              id,
              error: { code: -32602, message: "scope (object) and filePath (string) are required" },
            };
          }
          const res = evaluateTaskScope(args.scope as TaskScope, args.filePath);
          return { jsonrpc: "2.0", id, result: wrapText(res) };
        }
        case "generate_report": {
          if (typeof args.diff !== "string") {
            return { jsonrpc: "2.0", id, error: { code: -32602, message: "diff must be a string" } };
          }
          const fmt = typeof args.format === "string" ? args.format : "markdown";
          if (!["json", "markdown", "html", "sarif"].includes(fmt)) {
            return {
              jsonrpc: "2.0",
              id,
              error: { code: -32602, message: `Invalid format "${fmt}". Expected json, markdown, html, or sarif.` },
            };
          }
          const res = scanDiff(args.diff, DEFAULT_CONFIG);
          let rendered: string;
          if (fmt === "json") rendered = JSON.stringify(res, null, 2);
          else if (fmt === "html") rendered = formatHtml(res);
          else if (fmt === "sarif") rendered = formatSarif(res);
          else rendered = formatMarkdown(res);
          return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: redactAllSecrets(rendered) }] } };
        }
        case "get_security_status": {
          return {
            jsonrpc: "2.0",
            id,
            result: wrapText({
              name: "diffguard-ai-mcp",
              version: "2.0.0",
              runtimeDependencies: 0,
              capabilities: [
                "diff_scanning",
                "secret_redaction",
                "policy_validation",
                "command_authorization",
                "scope_evaluation",
              ],
              limitations: [
                "Does not provide OS sandboxing.",
                "Only intercepts calls routed through this MCP server or agent hooks.",
              ],
            }),
          };
        }
        default:
          return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } };
      }
    }

    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown method: ${req.method}` } };
  } catch (err) {
    return {
      jsonrpc: "2.0",
      id,
      error: {
        code: -32603,
        message: redactAllSecrets(err instanceof Error ? err.message : String(err)),
      },
    };
  }
}

export function startMcpStdioServer(): void {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      if (req.id === undefined) return; // notification
      process.stdout.write(JSON.stringify(handleMcpRequest(req)) + "\n");
    } catch {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" },
        }) + "\n"
      );
    }
  });
}
