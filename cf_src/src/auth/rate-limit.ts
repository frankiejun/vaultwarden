import type { Context, Next } from 'hono';
import type { Env, Variables } from '../env';
import { getClientIp } from '../util';

const bindings = {
  login: 'LOGIN_RATE_LIMITER',
  unauthenticated: 'UNAUTHENTICATED_RATE_LIMITER',
  admin: 'ADMIN_RATE_LIMITER',
} as const;

export type RateLimitScope = keyof typeof bindings;

export function rateLimitMiddleware(scope: RateLimitScope) {
  return async (c: Context<{ Bindings: Env; Variables: Variables }, string>, next: Next) => {
    const binding = c.env[bindings[scope]];
    c.set('clientIp', getClientIp(c));

    try {
      const { success } = await binding.limit({ key: c.get('clientIp')! });
      if (!success) {
        return c.json({ error: 'Rate limit exceeded' }, 429);
      }
    } catch (error) {
      console.error(JSON.stringify({ event: 'rate_limit_unavailable', scope }));
      return c.json({ error: 'Rate limiting unavailable' }, 503);
    }

    await next();
  };
}
