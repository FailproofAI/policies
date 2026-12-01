/**
 * Types for the one runtime import from `failproofai` (in `src/entry.ts`), which
 * publishes no declarations. Resolved only by `tsc` (see tsconfig `paths`); at
 * runtime the CLI that loads the pack provides the real module.
 */
import type { CatalogEntry, PolicyFunction } from "../src/types";

export declare const customPolicies: {
  add(policy: Omit<CatalogEntry, "displayTitle" | "impact" | "beta"> & { fn: PolicyFunction }): void;
};
