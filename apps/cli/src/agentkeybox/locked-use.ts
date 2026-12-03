import { createHash, randomUUID } from "node:crypto";
import { readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { linuxLease, linuxLockedUseSupported } from "./linux-locked-use";
import { linuxLockedUseScreen } from "./linux-logind";
import { runNativeHelper } from "./native-helper";
import { AkbError } from "./protocol";
import { requireActiveScreen } from "./screen";
import { isSessionKey } from "./session-key";
import { loadSessionState } from "./session-state";

const MINUTE_MS = 60_000;
const MAX_MINUTES = 24 * 60;
const FILE = "locked-use.json";

export function lockedUseMinutes(input: string | undefined): number {
  const minutes = Number(input);
  if (!input || input.length > 4 || /[^0-9]/.test(input) || minutes < 1 || minutes > MAX_MINUTES) {
    throw new AkbError("INVALID_ARGUMENT", "Specify --minutes from 1 to 1440.", 2);
  }
  return minutes;
}

export async function lockedUseSupported(): Promise<boolean> {
  if (process.platform === "linux") {
    return linuxLockedUseSupported();
  }
  if (process.platform !== "win32" && process.platform !== "darwin") {
    return false;
  }
  return (await runNativeHelper(["locked-use-supported"])).status === 0;
}

export async function requireLockedUseSupport() {
  if (!(await lockedUseSupported())) {
    throw new AkbError(
      "LOCKED_USE_UNSUPPORTED",
      "Locked-screen use is not enabled in this build.",
      4,
    );
  }
}

/** This is deliberately separate from legacy `screen`: exit 4 there is not a positive lock. */
export async function lockedUseScreen(): Promise<"unlocked" | "locked" | "unavailable"> {
  if (process.platform === "linux") {
    return linuxLockedUseScreen();
  }
  if (process.platform !== "win32" && process.platform !== "darwin") {
    return "unavailable";
  }
  const { status } = await runNativeHelper(["screen-v2"]);
  return status === 0 ? "unlocked" : status === 4 ? "locked" : "unavailable";
}

function saveState(dir: string, value: unknown) {
  const temp = join(dir, `.locked-use-${randomUUID()}.tmp`);
  try {
    writeFileSync(temp, JSON.stringify(value) + "\n", { flag: "wx", mode: 0o600 });
    renameSync(temp, join(dir, FILE));
  } finally {
    rmSync(temp, { force: true });
  }
}

/** Metadata only. It cannot authorize a locked read without the independent native lease. */
export function lockedUseDeadline(dir: string, now = Date.now()): number | undefined {
  try {
    const value = JSON.parse(readFileSync(join(dir, FILE), "utf8"));
    const start = loadSessionState(dir)?.unlocked_at;
    if (
      start !== undefined &&
      value?.unlocked_at === start &&
      Number.isSafeInteger(value.expires_at) &&
      now >= start &&
      now < value.expires_at &&
      value.expires_at - start <= MAX_MINUTES * MINUTE_MS
    ) {
      return value.expires_at;
    }
  } catch {
    // Missing or unreadable state never permits use.
  }
  return undefined;
}

async function nativeLease(dir: string, op: "read" | "save" | "remove", input?: string) {
  const account = createHash("sha256").update(dir).digest("hex");
  if (process.platform === "linux") {
    return linuxLease(account, op, input);
  }
  const { status, stdout } = await runNativeHelper([`${op}-locked`, account], input);
  if (op === "read" && status === 44) {
    return undefined;
  }
  if (status === 4 || status === 5) {
    requireActiveScreen(status === 4 ? "locked" : "unavailable");
  }
  if (status !== 0 || (op === "read" && !isSessionKey(stdout))) {
    throw new AkbError(
      "LOCKED_USE_STORE_UNAVAILABLE",
      "Could not access the system's locked-use lease.",
      4,
    );
  }
  return op === "read" ? stdout : undefined;
}

export async function readLockedUse(dir: string): Promise<string | undefined> {
  const deadline = lockedUseDeadline(dir);
  if (deadline === undefined) {
    return undefined;
  }
  const key = await nativeLease(dir, "read");
  return lockedUseDeadline(dir) === deadline ? key : undefined;
}

export async function saveLockedUse(dir: string, minutes: number, key: string, unlockedAt: number) {
  const duration = lockedUseMinutes(String(minutes));
  const expiresAt = unlockedAt + duration * MINUTE_MS;
  // Write metadata first so that even an interrupted helper write can be explicitly revoked.
  saveState(dir, { unlocked_at: unlockedAt, expires_at: expiresAt });
  try {
    await nativeLease(dir, "save", `${String(duration).padStart(4, "0")}\n${key}`);
  } catch (error) {
    saveState(dir, { revoked: true });
    throw error;
  }
  return expiresAt;
}

export async function revokeLockedUse(dir: string, force = false) {
  if (!force) {
    try {
      readFileSync(join(dir, FILE));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        return;
      }
      throw error;
    }
  }
  // Kill supported CLI/MCP access before deleting the lease. Retain a tombstone until deletion
  // succeeds, so a later lock or explicit revoke can retry a failed native cleanup.
  saveState(dir, { revoked: true });
  await nativeLease(dir, "remove");
  rmSync(join(dir, FILE), { force: true });
}
