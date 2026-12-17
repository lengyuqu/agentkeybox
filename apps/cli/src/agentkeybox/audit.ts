import { appendFileSync, mkdirSync, renameSync, statSync } from "node:fs";
import { join } from "node:path";
import { performance } from "node:perf_hooks";

import { lockSync } from "proper-lockfile";

/** One line per access to a credential. Values, passwords and command arguments never appear. */
export interface AuditTarget {
  /** The reference the caller asked for, as `ref:<name>` or `id:<uuid>`. */
  ref?: string;
  /** The vault item that answered it. */
  id?: string;
  /** The created or destination folder ID. Null means unfiled. */
  folder_id?: string | null;
  field?: string;
  /** For `assert`: the site the sign-in was for, reduced to its origin. */
  origin?: string;
  /** For `run`: the environment variable the value was given to. */
  env?: string;
}

export interface AuditRecord {
  op: string;
  outcome: "ok" | "error";
  code?: string;
  targets?: AuditTarget[];
  /** For `run`: the program's file name only. Arguments can carry secrets. */
  command?: string;
  exit_code?: number;
  /** For `proxy`: the route name, the method and the path only (never the query string). */
  route?: string;
  method?: string;
  path?: string;
  /** For `proxy`: the upstream origin the credential was attached to. */
  upstream?: string;
  /** For `proxy`: how long the request took, in milliseconds. */
  duration_ms?: number;
}

export type AuditSink = (record: AuditRecord) => void;

export const AUDIT_FILE = "audit.log";
const MAX_BYTES = 5 * 1024 * 1024;
// eslint-disable-next-line no-control-regex
const SELECTOR = /^(id:[0-9A-Za-z-]{1,64}|ref:[^\u0000-\u001f]{1,200})$/;

export const noAudit: AuditSink = () => {};

/** Keep what the caller typed only when it has the shape of a reference. */
export function auditSelector(text: string | undefined): string | undefined {
  return text !== undefined && SELECTOR.test(text) ? text : undefined;
}

const FIELD =
  // eslint-disable-next-line no-control-regex
  /^(password|username|notes|private_key|public_key|totp|passkey|purpose|custom:[^\u0000-\u001f]{1,200})$/;

/** Keep the field name only when it is one the vault understands. */
export function auditField(text: string | undefined): string | undefined {
  return text !== undefined && FIELD.test(text) ? text : undefined;
}

/** `C:\tools\gh.exe` and `/usr/bin/gh` are both recorded as `gh`. */
export function auditCommand(command: string | undefined): string | undefined {
  const name = command?.split(/[\\/]/).pop();
  // eslint-disable-next-line no-control-regex
  return name && name.length <= 100 && !/[\u0000-\u001f]/.test(name) ? name : undefined;
}

export function auditEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.AKB_AUDIT?.toLowerCase() !== "off";
}

/** Synchronous, bounded acquisition of the audit-only cross-process lock. */
function lockAudit(file: string): () => void {
  const end = performance.now() + 5000;
  const sleeper = new Int32Array(new SharedArrayBuffer(4));
  for (;;) {
    try {
      // Dedicated lock: run completion can audit outside both the profile and run locks.
      // The critical section is synchronous, so no async heartbeat/retry can run here.
      // A generous stale interval recovers crashed writers; bounded waiting fails closed.
      return lockSync(file, { realpath: false, stale: 60_000, retries: 0 });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ELOCKED" || performance.now() >= end) {
        throw error;
      }
      Atomics.wait(sleeper, 0, 0, 10);
    }
  }
}

/**
 * Append records to `<profile>/audit.log`. The log is rotated once at 5 MiB, keeping one
 * older file. Throws when the record cannot be written, so callers can decide what to do.
 */
export function fileAudit(dir: string, now: () => Date = () => new Date()): AuditSink {
  const file = join(dir, AUDIT_FILE);
  return (record) => {
    if (!auditEnabled()) {
      return;
    }
    // Evaluate caller-provided serialization/clock code before taking the lock.
    const line = JSON.stringify({ ts: now().toISOString(), ...record }) + "\n";
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const release = lockAudit(file);
    try {
      try {
        if (statSync(file).size >= MAX_BYTES) {
          renameSync(file, `${file}.1`);
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
          throw error;
        }
      }
      appendFileSync(file, line, { mode: 0o600 });
    } finally {
      release();
    }
  };
}
