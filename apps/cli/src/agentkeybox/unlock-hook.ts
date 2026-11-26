import * as fs from "node:fs";
import * as path from "node:path";

import { AkbError } from "./protocol";

/**
 * A user-configured hook that runs when a command finds the vault locked. The command is
 * chosen by the person who owns the profile, never by the agent, so it can raise a desktop
 * notification, ring a bell, or open a terminal. It receives no arguments and no secrets;
 * AKB only tells it *that* an unlock is needed.
 */
export interface UnlockHook {
  /** Program to execute. Never passed through a shell. */
  command: string[];
  /** Minimum seconds between two runs, so a polling agent cannot spam the desktop. */
  min_interval_s: number;
  enabled: boolean;
}

export const defaultUnlockHook: UnlockHook = { command: [], min_interval_s: 60, enabled: true };

const FILE = "unlock-hook.json";

/** Parse a configured command line into argv without ever invoking a shell. */
export function parseHookCommand(input: string): string[] {
  const argv: string[] = [];
  let current = "";
  let quote: '"' | "'" | undefined;
  let started = false;
  for (const char of input.trim()) {
    if (quote) {
      if (char === quote) {
        quote = undefined;
      } else {
        current += char;
      }
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      started = true;
      continue;
    }
    if (/\s/.test(char)) {
      if (started) {
        argv.push(current);
        current = "";
        started = false;
      }
      continue;
    }
    current += char;
    started = true;
  }
  if (quote) {
    throw new AkbError("INVALID_HOOK", "The unlock hook command has an unclosed quote.", 2);
  }
  if (started) {
    argv.push(current);
  }
  if (argv.length === 0) {
    throw new AkbError("INVALID_HOOK", "The unlock hook command is empty.", 2);
  }
  return argv;
}

export function loadUnlockHook(dir: string): UnlockHook {
  const file = path.join(dir, FILE);
  if (!fs.existsSync(file)) {
    return { ...defaultUnlockHook };
  }
  let value: UnlockHook;
  try {
    value = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw new AkbError("INVALID_HOOK", "Unlock hook file is invalid.", 2);
  }
  if (
    !value ||
    !Array.isArray(value.command) ||
    !value.command.every((part) => typeof part === "string" && part.length > 0) ||
    typeof value.min_interval_s !== "number" ||
    !Number.isFinite(value.min_interval_s) ||
    value.min_interval_s < 0 ||
    typeof value.enabled !== "boolean"
  ) {
    throw new AkbError("INVALID_HOOK", "Unlock hook values are invalid.", 2);
  }
  return {
    command: [...value.command],
    min_interval_s: value.min_interval_s,
    enabled: value.enabled,
  };
}

export function saveUnlockHook(dir: string, hook: UnlockHook) {
  const temp = path.join(dir, `.${FILE}.${process.pid}.tmp`);
  try {
    fs.writeFileSync(temp, JSON.stringify(hook) + "\n", { mode: 0o600, flag: "wx" });
    fs.renameSync(temp, path.join(dir, FILE));
  } finally {
    fs.rmSync(temp, { force: true });
  }
}

/** Remove the hook so it cannot run again. */
export function clearUnlockHook(dir: string) {
  fs.rmSync(path.join(dir, FILE), { force: true });
  fs.rmSync(path.join(dir, ".unlock-hook-last-run"), { force: true });
}

/** True when the hook may run now; records the attempt when it may. */
export function claimUnlockHook(dir: string, hook: UnlockHook): boolean {
  if (!hook.enabled || hook.command.length === 0) {
    return false;
  }
  const stamp = path.join(dir, ".unlock-hook-last-run");
  const now = Date.now();
  try {
    const last = Number(fs.readFileSync(stamp, "utf8"));
    if (Number.isFinite(last) && now - last < hook.min_interval_s * 1000) {
      return false;
    }
  } catch {
    // No previous run: fall through and record this one.
  }
  try {
    fs.writeFileSync(stamp, String(now), { mode: 0o600 });
  } catch {
    return false;
  }
  return true;
}
