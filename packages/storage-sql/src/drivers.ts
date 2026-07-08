// SPDX-License-Identifier: AGPL-3.0-or-later
// Thin, structural driver interface so this package hard-depends on NOTHING.
// The consumer passes their own D1 binding / sqlite Database instance; we adapt
// its native API to three async methods. That keeps a Workers bundle free of
// node:sqlite and a Node bundle free of the Workers runtime.

export interface SqlDriver {
  run(sql: string, params?: unknown[]): Promise<void>;
  get<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T | null>;
  all<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  /** Execute the multi-statement schema DDL. */
  exec(sql: string): Promise<void>;
}

// ---- Cloudflare D1 ---------------------------------------------------------

interface D1Like {
  prepare(sql: string): {
    bind(...values: unknown[]): {
      run(): Promise<unknown>;
      first<T>(): Promise<T | null>;
      all<T>(): Promise<{ results: T[] }>;
    };
    run(): Promise<unknown>;
    first<T>(): Promise<T | null>;
    all<T>(): Promise<{ results: T[] }>;
  };
  exec(sql: string): Promise<unknown>;
}

export function d1Driver(db: D1Like): SqlDriver {
  const stmt = (sql: string, params?: unknown[]) => {
    const p = db.prepare(sql);
    return params && params.length ? p.bind(...params) : p;
  };
  return {
    async run(sql, params) {
      await stmt(sql, params).run();
    },
    async get<T>(sql: string, params?: unknown[]) {
      return stmt(sql, params).first<T>();
    },
    async all<T>(sql: string, params?: unknown[]) {
      return (await stmt(sql, params).all<T>()).results;
    },
    async exec(sql) {
      // D1's exec runs multiple statements separated by newlines.
      await db.exec(sql.replace(/\n\s*\n/g, "\n"));
    },
  };
}

// ---- node:sqlite (Node 22+, built-in) and bun:sqlite -----------------------

interface SyncStmtLike {
  run(...params: unknown[]): unknown;
  get(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
}
interface SyncDbLike {
  prepare(sql: string): SyncStmtLike;
  exec(sql: string): void;
}

/** Works with Node's built-in `node:sqlite` DatabaseSync and `bun:sqlite`. */
export function sqliteDriver(db: SyncDbLike): SqlDriver {
  return {
    async run(sql, params = []) {
      db.prepare(sql).run(...params);
    },
    async get<T>(sql: string, params: unknown[] = []) {
      return (db.prepare(sql).get(...params) as T) ?? null;
    },
    async all<T>(sql: string, params: unknown[] = []) {
      return db.prepare(sql).all(...params) as T[];
    },
    async exec(sql) {
      db.exec(sql);
    },
  };
}

// ---- Postgres --------------------------------------------------------------

interface PgLike {
  query(text: string, values?: unknown[]): Promise<{ rows: Record<string, unknown>[] }>;
}

/** Works with `node-postgres` (a `pg.Pool`/`Client`) or any client exposing
 *  `query(text, values)`. Rewrites `?` placeholders to Postgres `$1..$n`. Our
 *  queries never contain a literal `?`, so the sequential rewrite is safe. */
export function pgDriver(client: PgLike): SqlDriver {
  const toPg = (sql: string): string => {
    let i = 0;
    return sql.replace(/\?/g, () => `$${++i}`);
  };
  return {
    async run(sql, params = []) {
      await client.query(toPg(sql), params);
    },
    async get<T>(sql: string, params: unknown[] = []) {
      const { rows } = await client.query(toPg(sql), params);
      return ((rows[0] as T) ?? null);
    },
    async all<T>(sql: string, params: unknown[] = []) {
      const { rows } = await client.query(toPg(sql), params);
      return rows as T[];
    },
    async exec(sql) {
      // DDL has no bound params; run as-is.
      await client.query(sql);
    },
  };
}