/**
 * The equivalent-domain settings, as sync and GET /settings/domains return
 * them.
 *
 * Upstream builds the object in `get_eq_domains` (src/api/core/mod.rs:84): the
 * user's own groups, plus the global list from src/static/global_domains.json
 * with the groups the user excluded marked (or removed, inside sync).
 */
import type { users } from '../db/schema';
import globalDomains from '../static/global_domains.json';

/** One row of the global equivalent-domain list. */
export interface GlobalDomain {
  type: number;
  domains: string[];
  excluded: boolean;
}

/** The global list, as it is bundled. */
export function loadGlobalDomains(): GlobalDomain[] {
  return globalDomains.map((domain) => ({
    type: domain.type,
    domains: domain.domains,
    excluded: domain.excluded,
  }));
}

/** The user's own equivalent-domain groups, from the stored JSON. */
export function userEquivalentDomains(user: Pick<typeof users.$inferSelect, 'equivalentDomains'>): string[][] {
  try {
    const parsed: unknown = JSON.parse(user.equivalentDomains);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((group): group is string[] =>
      Array.isArray(group) && group.every((domain) => typeof domain === 'string')
    );
  } catch {
    return [];
  }
}

/** The global group types the user has excluded, from the stored JSON. */
export function userExcludedGlobals(user: Pick<typeof users.$inferSelect, 'excludedGlobals'>): number[] {
  try {
    const parsed: unknown = JSON.parse(user.excludedGlobals);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((type): type is number => typeof type === 'number');
  } catch {
    return [];
  }
}

/**
 * The domains object.
 *
 * `noExcluded` is true for sync, where the groups the user excluded are left
 * out entirely; GET /settings/domains keeps them and flips their `excluded`
 * flag instead.
 */
export function equivalentDomainsResponse(
  user: Pick<typeof users.$inferSelect, 'equivalentDomains' | 'excludedGlobals'>,
  globals: GlobalDomain[],
  noExcluded: boolean,
): Record<string, unknown> {
  const excluded = new Set(userExcludedGlobals(user));
  let globalEquivalentDomains = globals.map((domain) => ({
    type: domain.type,
    domains: domain.domains,
    excluded: excluded.has(domain.type),
  }));
  if (noExcluded) {
    globalEquivalentDomains = globalEquivalentDomains.filter((domain) => !domain.excluded);
  }

  return {
    equivalentDomains: userEquivalentDomains(user),
    globalEquivalentDomains,
    object: 'domains',
  };
}
