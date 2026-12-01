/**
 * Where a policy reports something it could not use (today: an `additionalPatterns`
 * regex that does not compile). Inside failproofai this went to the hook log; a
 * pack has no access to that, so it goes to stderr, which every agent CLI either
 * ignores on an allow or shows as a warning. It never changes a verdict.
 */
export function warn(message: string): void {
  process.stderr.write(`[FailproofAI/policies] ${message}\n`);
}
