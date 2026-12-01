/**
 * The policy types this pack needs, copied from failproofai's
 * `src/hooks/policy-types.ts`. failproofai publishes no type declarations, so
 * they are restated here; `PolicyContext`, `PolicyResult` and `PolicyFunction`
 * are the same shapes the public `failproofai` module exports at runtime.
 */

/** The canonical hook events a policy can match. */
export type HookEventType =
  | "SessionStart"
  | "SessionEnd"
  | "UserPromptSubmit"
  | "PreToolUse"
  | "PostToolUse"
  | "PermissionRequest"
  | "Notification"
  | "Stop"
  | "SubagentStop"
  | "PreCompact";

export interface SessionMetadata {
  sessionId?: string;
  transcriptPath?: string;
  cwd?: string;
  permissionMode?: string;
  hookEventName?: string;
  cli?: string;
}

export type PolicyDecision = "allow" | "deny" | "instruct";

export interface PolicyContext {
  eventType: HookEventType;
  payload: Record<string, unknown>;
  toolName?: string;
  toolInput?: Record<string, unknown>;
  session?: SessionMetadata;
  params?: Record<string, unknown>;
  cli?: string;
}

export interface PolicyResult {
  decision: PolicyDecision;
  reason?: string;
  message?: string;
}

export type PolicyFunction = (ctx: PolicyContext) => PolicyResult | Promise<PolicyResult>;

export interface PolicyMatcher {
  events?: HookEventType[];
  toolNames?: string[];
}

export interface PolicyParamsSchema {
  [paramName: string]: {
    type: "string" | "number" | "boolean" | "string[]" | "pattern[]";
    description: string;
    default: unknown;
  };
}

export type PolicyAuthority = "hard" | "reviewable";

/** One manifest entry: everything about a policy except its function. */
export interface CatalogEntry {
  name: string;
  description: string;
  match: PolicyMatcher;
  defaultEnabled: boolean;
  category: string;
  beta?: boolean;
  params?: PolicyParamsSchema;
  displayTitle?: string;
  impact?: string;
  authority?: PolicyAuthority;
  reviewedBy?: string[];
}

export interface PolicyDefinition extends CatalogEntry {
  fn: PolicyFunction;
}
