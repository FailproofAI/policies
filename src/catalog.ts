/**
 * The pack's catalog: name, description, match, params, category, defaults and
 * authority for every policy, in the order `failproofai policies` lists them.
 *
 * This is the manifest's `policies` array verbatim (`build.mjs` writes it out
 * unchanged), so what a machine reviews before installing is exactly what this
 * file says. Edit `catalog.json`; the authority values are already resolved
 * (`reviewable` only where a FailproofAI/jev-policies check may clear it).
 */
import catalog from "./catalog.json" with { type: "json" };
import type { CatalogEntry } from "./types";

export const CATALOG: CatalogEntry[] = catalog as CatalogEntry[];
