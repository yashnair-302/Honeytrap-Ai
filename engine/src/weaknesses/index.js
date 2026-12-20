import { idor } from './idor.js';
import { injection } from './injection.js';
import { role } from './role.js';
import { traversal } from './traversal.js';

/**
 * Every weakness that can be followed from a suspicion to a tested patch.
 *
 * inspect    reads the code: is there a rule, where is the mistake, how could it be attacked
 * suites     the tests that attack an isolated copy, and those that describe correct behaviour
 * regression a test that stays in the repository
 * guidance   what a language model needs to know to propose a change
 *
 * How to fix it is not part of a weakness: the repair planner in ../repair
 * works that out from what the attack reached and what the project does.
 */
export const WEAKNESSES = { IDOR: idor, SQL_INJECTION: injection, MISSING_ROLE: role, PATH_TRAVERSAL: traversal };

export function weaknessOf(category = 'IDOR') {
  const found = WEAKNESSES[category];
  if (!found) throw new Error(`There is no audit for ${category}`);
  return found;
}

export const suitesOf = (weakness, context) => (typeof weakness.suites === 'function' ? weakness.suites(context) : weakness.suites);

/** Whether another endpoint could have the same weakness at all, so that the search stays to the point. */
export function concerns(category, analyzer, route) {
  const about = analyzer.describe(route);
  if (['login', 'logout', 'register', 'session'].includes(about.kind) && category !== 'SQL_INJECTION') return false;
  if (category === 'IDOR') return route.path.includes(':') && Boolean(about.authorizationRequirement) && !about.requiredRole;
  if (category === 'MISSING_ROLE') return about.administrative && !about.requiredRole;
  return true;
}
