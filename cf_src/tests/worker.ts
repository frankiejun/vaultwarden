import worker from '../src/index';
import { splitSqlStatements, schemaStatements } from '../src/db/init';
import { schema } from '../src/db/schema';
import { getTableConfig, SQLiteTable } from 'drizzle-orm/sqlite-core';
import { obscureEmail, generateEmailToken } from '../src/auth/email-two-factor';
import { notificationFrame, anonymousNotificationFrame, timestamp } from '../src/api/notifications';

/**
 * Mail capture. The worker would call Resend over fetch, which Miniflare turns
 * into a real network request. Installing this hook makes sendMail record the
 * message here instead, and answer with the status the pending stub asked for,
 * so the suite stays offline. The module-level objects outlive the isolated
 * worker, so tests read them back over __test/mail-log.
 */
const mailLog: Array<Record<string, unknown>> = [];
const mailStubs = new Map<string, number>();

function responseFor(url: string): number {
  for (const [pattern, status] of mailStubs) {
    if (url.includes(pattern)) return status;
  }
  return 200;
}

globalThis.__VAULTWARDEN_MAIL_CAPTURE__ = (entry: Record<string, unknown>) => {
  mailLog.push(entry);
  return responseFor('emails');
};

globalThis.__MAIL__ = {
  log: () => mailLog,
  clear: () => { mailLog.length = 0; mailStubs.clear(); },
  stub: (pattern: string, status: number) => { mailStubs.set(pattern, status); },
  responseFor,
};

/**
 * Counts the statements the worker sends to D1, so a test can check that a
 * request's queries do not grow with the amount of data it returns. Wrapping
 * `prepare` as well as `batch` covers both the single statements Drizzle
 * issues through `prepare().run()` and any batches.
 */
let queryCount = 0;
function counted(db: D1Database): D1Database {
  const counter = new Proxy(db, {
    get(target, property) {
      if (property === 'prepare') {
        return (sql: string) => {
          queryCount += 1;
          return target.prepare(sql);
        };
      }
      if (property === 'batch') {
        return (statements: D1PreparedStatement[]) => {
          queryCount += statements.length;
          return target.batch(statements);
        };
      }
      const value = Reflect.get(target, property, target);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  return counter;
}

export { NotificationDO, AnonymousNotificationDO } from '../src/api/notifications';

export default {
  async fetch(request: Request, env: any, ctx: ExecutionContext) {
    const url = new URL(request.url);

    if (url.pathname === '/__test/query') {
      const { sql, params } = await request.json();
      const result = await env.DB.prepare(sql).bind(...(params || [])).run();
      return Response.json(result);
    }

    // The schema, as the SQL file defines it and as Drizzle describes it, so
    // a test can compare the two without importing them itself.
    if (url.pathname === '/__test/schema') {
      const tables = await env.DB.prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf%' ORDER BY name",
      ).all();

      const built = {};
      for (const { name } of tables.results) {
        const info = await env.DB.prepare(`PRAGMA table_info(${name})`).all();
        built[name] = info.results.map((column) => ({
          name: column.name,
          type: column.type,
          notNull: column.notnull === 1,
          default: column.dflt_value,
          primaryKey: column.pk > 0,
        }));
      }

      return Response.json({ built, statements: schemaStatements });
    }

    // The statement splitter, so a test can check it on SQL of its own.
    if (url.pathname === '/__test/split-sql') {
      const { sql } = await request.json();
      return Response.json({ statements: splitSqlStatements(sql) });
    }

    // The email helpers, so a test can check them directly.
    if (url.pathname === '/__test/email-helpers') {
      const { email, length } = await request.json();
      return Response.json({ obscured: obscureEmail(email), token: generateEmailToken(length) });
    }

    // Whether a batch that fails part way through rolls back the statements
    // that already ran. The deletion of a user is one batch, so this is what
    // keeps an account from being half deleted.
    if (url.pathname === '/__test/batch') {
      const { table } = await request.json();
      try {
        await env.DB.batch([
          env.DB.prepare(`INSERT INTO ${table} (user_id, cipher_id) VALUES ('batch-probe', 'batch-probe')`),
          // The same pair again, which the primary key refuses.
          env.DB.prepare(`INSERT INTO ${table} (user_id, cipher_id) VALUES ('batch-probe', 'batch-probe')`),
        ]);
        return Response.json({ ok: true, rolledBack: false });
      } catch {
        const left = await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE user_id = 'batch-probe'`).first();
        return Response.json({ ok: false, rolledBack: (left?.n ?? 0) === 0 });
      }
    }

    // The Drizzle table definitions, read from the same schema object the
    // application uses.
    if (url.pathname === '/__test/drizzle-schema') {
      const tables = {};
      for (const [exportName, table] of Object.entries(schema)) {
        if (!(table instanceof SQLiteTable)) continue;
        const config = getTableConfig(table);
        tables[exportName] = {
          name: config.name,
          columns: config.columns.map((column) => ({
            name: column.name,
            notNull: column.notNull,
            hasDefault: column.hasDefault,
            default: column.default,
            columnType: column.columnType,
            primaryKey: column.primary,
          })),
        };
      }
      return Response.json({ tables });
    }

    if (url.pathname === '/__test/mail-log') {
      const stub = new URL(request.url).searchParams.get('stub');
      if (stub) {
        const [pattern, status] = stub.split('=');
        mailStubs.set(pattern, Number(status));
      }
      if (request.method === 'DELETE') { mailLog.length = 0; mailStubs.clear(); }
      return Response.json({ sent: mailLog });
    }

    // The SignalR frame bytes for a notification, so a test can decode the
    // encoding without a WebSocket.
    if (url.pathname === '/__test/notification-frame') {
      const { message, anonymous } = await request.json();
      // Dates arrive as `{ __timestamp: seconds }` so the caller controls which
      // fields are timestamps without the wrapper guessing.
      const payload = {};
      for (const [key, value] of Object.entries(message.Payload ?? {})) {
        payload[key] = value && typeof value === 'object' && typeof value.__timestamp === 'number'
          ? timestamp(value.__timestamp)
          : value;
      }
      const sample = {
        Type: message.Type,
        Payload: payload,
        ContextId: message.ContextId ?? null,
        UserId: message.UserId ?? null,
      };
      const bytes = anonymous ? anonymousNotificationFrame(sample) : notificationFrame(sample);
      return Response.json({ bytes: [...bytes] });
    }

    if (url.pathname === '/__test/kv-keys') {
      const result = await env.KV.list();
      return Response.json(result);
    }

    // R2 objects, so a test can check that an upload actually stored bytes
    // and that a deletion removed them. `key` names one object; without it the
    // whole bucket is listed.
    if (url.pathname === '/__test/r2') {
      const key = new URL(request.url).searchParams.get('key');
      if (request.method === 'DELETE') {
        await env.R2.delete(key);
        return Response.json({ ok: true });
      }
      if (key) {
        const object = await env.R2.get(key);
        if (!object) return Response.json({ found: false });
        const bytes = new Uint8Array(await object.arrayBuffer());
        return Response.json({
          found: true,
          size: object.size,
          body: new TextDecoder().decode(bytes),
        });
      }
      const list = await env.R2.list();
      return Response.json({ keys: list.objects.map((object: { key: string }) => object.key) });
    }

    // Run one request with the database queries counted. Tests use this to
    // check that the number of queries behind a response does not grow with
    // the amount of data in it.
    if (url.pathname === '/__test/count-queries') {
      const { path, authorization } = await request.json();
      queryCount = 0;
      const inner = new Request(new URL(path, url.origin).toString(), {
        method: 'GET',
        headers: {
          'cf-connecting-ip': '203.0.113.250',
          ...(authorization ? { authorization } : {}),
        },
      });
      const response = await worker.fetch(inner, { ...env, DB: counted(env.DB) }, ctx);
      await response.arrayBuffer();
      return Response.json({ status: response.status, queries: queryCount });
    }

    if (url.pathname === '/__test/seed-jwt') {
      const keys = await request.json();
      await worker.fetch(new Request('http://localhost/alive'), env, ctx);
      await env.KV.put('jwt_rsa_key_public', JSON.stringify(keys.publicJwk));
      await env.KV.put('jwt_rsa_key_private', JSON.stringify(keys.privateJwk));
      return Response.json({ ok: true });
    }

    if (env.FAIL_RATE_LIMIT === '1') {
      const failingEnv = {
        ...env,
        LOGIN_RATE_LIMITER: unavailableLimiter(),
        UNAUTHENTICATED_RATE_LIMITER: unavailableLimiter(),
        ADMIN_RATE_LIMITER: unavailableLimiter(),
      };
      return worker.fetch(request, failingEnv, ctx);
    }

    // The JWT keys are seeded with the worker's own KV, then every request
    // goes through the counting wrapper so the counter is always current.
    return worker.fetch(request, { ...env, DB: counted(env.DB) }, ctx);
  },
  scheduled: worker.scheduled,
};

function unavailableLimiter(): RateLimit {
  return {
    limit: async () => { throw new Error('Rate limiting unavailable'); },
  };
}
