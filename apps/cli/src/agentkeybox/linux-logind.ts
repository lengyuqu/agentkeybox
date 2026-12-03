import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";

import type { ScreenState } from "./screen";

/**
 * Linux screen lock follows the caller's systemd-logind session, the counterpart of the
 * Windows process session and the macOS console session. `LockedHint` is the desktop's
 * own report (GNOME and KDE set it). A process with no graphical session — SSH, a TTY,
 * a container, or a host without logind — stays outside this gate.
 */

const SESSION_ID = /^[A-Za-z0-9-]{1,64}$/;
const TOKEN = /^[a-z0-9-]{1,32}$/;
const BOOT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SESSION_PATH = /^\/org\/freedesktop\/login1\/session\/[A-Za-z0-9_]+$/;

export interface LinuxBinding {
  uid: number;
  sessionId: string;
  /** logind TimestampMonotonic, microseconds. Identifies this login, not the lease clock. */
  startedUs: number;
}

export interface SessionFields {
  id: string;
  uid: number;
  active: boolean;
  state: string;
  remote: boolean;
  type: string;
  className: string;
  locked: boolean;
  startedUs: number;
}

export type LinuxObservation =
  | { kind: "absent" }
  | { kind: "ignored" }
  | { kind: "unreadable" }
  | {
      kind: "graphical";
      remote: boolean;
      /** Active on its seat and in the `active` state. */
      foreground: boolean;
      locked: boolean;
      binding: LinuxBinding;
    };

export function parseBootId(text: string): string | undefined {
  const value = text.endsWith("\n") ? text.slice(0, -1) : text;
  return BOOT_ID.test(value) ? value : undefined;
}

/** Kernel `/proc/uptime`: seconds.centiseconds, including time spent suspended. */
export function parseBoottimeUs(text: string): number | undefined {
  const match = /^(\d+)\.(\d{2}) \d+\.\d{2}\n$/.exec(text);
  if (!match) {
    return undefined;
  }
  const seconds = Number(match[1]);
  const centiseconds = Number(match[2]);
  if (!Number.isSafeInteger(seconds) || seconds < 0 || centiseconds > 99) {
    return undefined;
  }
  const us = seconds * 1_000_000 + centiseconds * 10_000;
  return Number.isSafeInteger(us) && us > 0 ? us : undefined;
}

export function readBootId(): string | undefined {
  try {
    return parseBootId(readFileSync("/proc/sys/kernel/random/boot_id", "utf8"));
  } catch {
    return undefined;
  }
}

export function readBoottimeUs(): number | undefined {
  try {
    return parseBoottimeUs(readFileSync("/proc/uptime", "utf8"));
  } catch {
    return undefined;
  }
}

function whole(data: unknown): number | undefined {
  if (typeof data === "number" && Number.isSafeInteger(data) && data >= 0) {
    return data;
  }
  if (typeof data === "string" && /^\d{1,16}$/.test(data)) {
    const value = Number(data);
    if (Number.isSafeInteger(value)) {
      return value;
    }
  }
  return undefined;
}

function variant(value: unknown): { type: string; data: unknown } | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return undefined;
  }
  const record = value as { type?: unknown; data?: unknown };
  if (typeof record.type !== "string" || !Object.prototype.hasOwnProperty.call(record, "data")) {
    return undefined;
  }
  return { type: record.type, data: record.data };
}

function entries(data: unknown): Array<[string, unknown]> | undefined {
  if (Array.isArray(data)) {
    const pairs: Array<[string, unknown]> = [];
    for (const entry of data) {
      if (!Array.isArray(entry) || entry.length !== 2 || typeof entry[0] !== "string") {
        return undefined;
      }
      pairs.push([entry[0], entry[1]]);
    }
    return pairs;
  }
  if (data && typeof data === "object") {
    return Object.keys(data).map((key) => [key, (data as Record<string, unknown>)[key]]);
  }
  return undefined;
}

/** Accept busctl's array-of-pairs dictionaries and object dictionaries. */
export function sessionFields(payload: unknown): SessionFields | undefined {
  const top = variant(payload);
  if (!top || top.type !== "a{sv}") {
    return undefined;
  }
  const pairs = entries(top.data);
  if (!pairs) {
    return undefined;
  }
  const map = new Map<string, { type: string; data: unknown }>();
  for (const [key, value] of pairs) {
    const item = variant(value);
    if (!item || map.has(key)) {
      return undefined;
    }
    map.set(key, item);
  }
  const text = (name: string, pattern: RegExp): string | undefined => {
    const item = map.get(name);
    return item?.type === "s" && typeof item.data === "string" && pattern.test(item.data)
      ? item.data
      : undefined;
  };
  const flag = (name: string): boolean | undefined => {
    const item = map.get(name);
    return item?.type === "b" && typeof item.data === "boolean" ? item.data : undefined;
  };
  const uidField = map.get("UID");
  const userField = map.get("User");
  const uid =
    uidField?.type === "u"
      ? whole(uidField.data)
      : userField?.type === "(uo)" && Array.isArray(userField.data)
        ? whole(userField.data[0])
        : undefined;
  const started = map.get("TimestampMonotonic");
  const id = text("Id", SESSION_ID);
  const state = text("State", TOKEN);
  const type = text("Type", TOKEN);
  const className = text("Class", TOKEN);
  const active = flag("Active");
  const remote = flag("Remote");
  const locked = flag("LockedHint");
  const startedUs = started && (started.type === "t" || started.type === "u") ? whole(started.data) : undefined;
  if (
    id === undefined ||
    uid === undefined ||
    state === undefined ||
    type === undefined ||
    className === undefined ||
    active === undefined ||
    remote === undefined ||
    locked === undefined ||
    startedUs === undefined
  ) {
    return undefined;
  }
  return { id, uid, active, state, remote, type, className, locked, startedUs };
}

export function sessionPath(payload: unknown): string | undefined {
  const top = variant(payload);
  if (!top || top.type !== "o" || typeof top.data !== "string" || !SESSION_PATH.test(top.data)) {
    return undefined;
  }
  return top.data;
}

export function classifySession(fields: SessionFields | undefined, processUid: number): LinuxObservation {
  if (!fields || fields.uid !== processUid) {
    return { kind: "unreadable" };
  }
  if ((fields.type !== "x11" && fields.type !== "wayland") || fields.className !== "user") {
    return { kind: "ignored" };
  }
  return {
    kind: "graphical",
    remote: fields.remote,
    foreground: fields.active && fields.state === "active",
    locked: fields.locked,
    binding: { uid: fields.uid, sessionId: fields.id, startedUs: fields.startedUs },
  };
}

/** Ordinary gate: a known graphical session that is not both in front and unlocked. */
export function legacyScreen(observed: LinuxObservation): ScreenState {
  if (observed.kind === "absent" || observed.kind === "ignored") {
    return "not_applicable";
  }
  if (observed.kind === "unreadable") {
    return "unavailable";
  }
  return observed.foreground && !observed.locked ? "unlocked" : "locked";
}

/**
 * Positive lock signal for the time-limited grant. Remote desktops and a session that
 * has been switched away are never a confirmed local lock.
 */
export function leaseScreen(observed: LinuxObservation): "unlocked" | "locked" | "unavailable" {
  if (observed.kind !== "graphical" || observed.remote || !observed.foreground) {
    return "unavailable";
  }
  return observed.locked ? "locked" : "unlocked";
}

function runBusctl(args: string[]): Promise<{ status: number; stdout: string } | "missing"> {
  const env: NodeJS.ProcessEnv = {};
  for (const name of ["PATH", "DBUS_SYSTEM_BUS_ADDRESS"]) {
    if (process.env[name] !== undefined) {
      env[name] = process.env[name];
    }
  }
  return new Promise((resolve) => {
    execFile(
      "busctl",
      ["--system", "--json=short", ...args],
      { env, maxBuffer: 65_536, timeout: 5000 },
      (error, stdout) => {
        if (error && (error as NodeJS.ErrnoException).code === "ENOENT") {
          resolve("missing");
          return;
        }
        const status = error ? (typeof error.code === "number" ? error.code : -1) : 0;
        resolve({ status, stdout: status === 0 ? stdout : "" });
      },
    );
  });
}

function parseJson(stdout: string): unknown {
  const text = stdout.trim();
  if (!text || text.length > 65_536 || text.includes("\0")) {
    return undefined;
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

export async function observeLinuxSession(): Promise<LinuxObservation> {
  const uid = process.getuid?.();
  if (uid === undefined || uid !== process.geteuid?.()) {
    return { kind: "unreadable" };
  }
  const located = await runBusctl([
    "call",
    "org.freedesktop.login1",
    "/org/freedesktop/login1",
    "org.freedesktop.login1.Manager",
    "GetSessionByPID",
    "u",
    String(process.pid),
  ]);
  // No logind, no session for this process, or busctl itself is missing. Servers stay
  // on the historical path instead of failing closed.
  if (located === "missing" || located.status !== 0) {
    return { kind: "absent" };
  }
  const path = sessionPath(parseJson(located.stdout));
  if (!path) {
    return { kind: "unreadable" };
  }
  const described = await runBusctl([
    "call",
    "org.freedesktop.login1",
    path,
    "org.freedesktop.DBus.Properties",
    "GetAll",
    "s",
    "org.freedesktop.login1.Session",
  ]);
  if (described === "missing" || described.status !== 0) {
    return { kind: "unreadable" };
  }
  return classifySession(sessionFields(parseJson(described.stdout)), uid);
}

export async function linuxScreenState(): Promise<ScreenState> {
  return legacyScreen(await observeLinuxSession());
}

export async function linuxLockedUseScreen(): Promise<"unlocked" | "locked" | "unavailable"> {
  return leaseScreen(await observeLinuxSession());
}
