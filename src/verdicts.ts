/**
 * `allow` / `deny` / `instruct`, identical to the helpers the public `failproofai`
 * module exports. Kept local so the policies and their tests run without the CLI
 * installed; the registration entry is the one file that imports `failproofai`.
 */
import type { PolicyResult } from "./types";

export function allow(reason?: string): PolicyResult {
  return reason ? { decision: "allow", reason } : { decision: "allow" };
}

export function deny(reason: string): PolicyResult {
  return { decision: "deny", reason };
}

export function instruct(reason: string): PolicyResult {
  return { decision: "instruct", reason };
}
