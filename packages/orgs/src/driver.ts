// SPDX-License-Identifier: AGPL-3.0-or-later
// Structural SQL driver interface — identical in shape to the one exported by
// @fullstacktechnyc/passwordless-storage-sql. Declared locally so this package
// hard-depends on NOTHING: the consumer passes the same `d1Driver(env.DB)` /
// `sqliteDriver(db)` instance they already built for the auth store, and TS
// accepts it structurally. One D1 database, `pa_*` (auth) + `org_*` (this) tables.

export interface SqlDriver {
  run(sql: string, params?: unknown[]): Promise<void>;
  get<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T | null>;
  all<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  /** Execute the multi-statement schema DDL. */
  exec(sql: string): Promise<void>;
}
