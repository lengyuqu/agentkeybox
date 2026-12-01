import { realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

import * as lockfile from "proper-lockfile";

import type { ServiceContainer } from "../service-container/service-container";

import { fileAudit } from "./audit";
import { runNativeHelper } from "./native-helper";
import { loadPolicy, noSessionLimits } from "./policy";
import { profileDirectory } from "./profile";
import { AkbError, Request, VAULT_ACCESS } from "./protocol";
import { requireActiveScreen, screenState } from "./screen";
import {
  loadSessionState,
  removeSessionState,
  sessionExpired,
  startSessionState,
  touchSessionState,
} from "./session-state";
import { isSessionKey, removeStoredSession, storedSession } from "./session-store";
import { loadUnlockHook } from "./unlock-hook";

async function windowsProfileDirectory(dir: string): Promise<string> {
  const profiles = dirname(dir);
  const vault = join(dir, "bw");
  const { status } = await runNativeHelper([
    "check-profile",
    dirname(profiles),
    profiles,
    dir,
    vault,
    join(vault, "data.json"),
  ]);
  if (status === 4 || status === 5) {
    requireActiveScreen(status === 4 ? "locked" : "unavailable");
  }
  if (status !== 0) {
    throw new AkbError(
      "UNSAFE_DIRECTORY",
      "Use an AKB_HOME folder owned by your Windows user with private permissions.",
      7,
    );
  }
  return realpathSync.native(dir);
}

async function lockProfile(dir: string, signal?: AbortSignal): Promise<() => Promise<void>> {
  for (let attempt = 0; ; attempt++) {
    signal?.throwIfAborted();
    try {
      return await lockfile.lock(dir, { realpath: false, stale: 10_000 });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ELOCKED" || attempt >= 300) {
        throw new AkbError("PROFILE_BUSY", "Another AKB command owns this profile.", 8);
      }
    }
    // Without a request timeout we wait up to 30 seconds for a competing process.
    await delay(100, undefined, { signal });
  }
}

/** Run one command in this process: no socket, no resident service. */
export async function runForegroundCommand(
  profile: string,
  request: Request,
  signal?: AbortSignal,
): Promise<unknown> {
  signal?.throwIfAborted();
  delete process.env.BW_SESSION;
  const initialScreen = await screenState();
  signal?.throwIfAborted();
  const operation = request.operation;
  if (operation === "status" && (initialScreen === "locked" || initialScreen === "unavailable")) {
    return {
      status: "locked",
      profile,
      screen_state: initialScreen,
      lock_reason: initialScreen === "locked" ? "screen_locked" : "screen_state_unavailable",
    };
  }
  requireActiveScreen(initialScreen);
  const windows = process.platform === "win32";
  if (!windows) {
    process.umask(0o077);
  }
  const profileDir = profileDirectory(profile);
  const dir = windows ? await windowsProfileDirectory(profileDir) : profileDir;

  // Lowdb stores the whole profile in one file. Lock it so parallel commands cannot
  // overwrite each other or race a migration.
  const release = await lockProfile(dir, signal);

  let services: ServiceContainer | undefined;
  let expired = false;
  try {
    signal?.throwIfAborted();
    requireActiveScreen(await screenState());
    signal?.throwIfAborted();
    if (operation === "status" || VAULT_ACCESS.includes(operation)) {
      if (sessionExpired(dir, loadPolicy(dir, noSessionLimits))) {
        // The limit the user set has passed: forget the session, so the vault needs an unlock.
        await removeStoredSession(dir);
        removeSessionState(dir);
        expired = true;
      } else {
        const session = await storedSession(dir, "read");
        signal?.throwIfAborted();
        if (session !== undefined) {
          process.env.BW_SESSION = session;
        }
      }
    } else if (operation === "lock" || operation === "logout") {
      await removeStoredSession(dir);
      removeSessionState(dir);
    }
    process.env.BW_NOINTERACTION = "true";
    process.env.BW_QUIET = "true";
    delete process.env.BITWARDENCLI_DEBUG;

    const [{ ServiceContainer }, { Backend }] = await Promise.all([
      import("../service-container/service-container"),
      import("./backend"),
    ]);
    signal?.throwIfAborted();
    services = new ServiceContainer({
      dataDirectory: join(dir, "bw"),
      api: { includeSyncDomains: operation === "list" && request.args?.url !== undefined, signal },
    });
    for (const level of ["debug", "info", "warning", "error"] as const) {
      services.logService[level] = () => {};
    }
    requireActiveScreen(await screenState());
    signal?.throwIfAborted();
    await services.init({ connectToDesktop: false });
    signal?.throwIfAborted();
    const backend = new Backend(services, null, null, screenState, signal, profile);
    // Report the limits that actually apply, so `status` agrees with `session policy show`.
    backend.setPolicy(loadPolicy(dir, noSessionLimits));
    if (process.env.BW_SESSION !== undefined) {
      backend.restoreSessionState(loadSessionState(dir));
    }
    backend.setAudit(fileAudit(dir));
    backend.setUnlockHook(dir, loadUnlockHook(dir));
    const result = await backend.dispatch(request);
    signal?.throwIfAborted();

    if (operation === "login" || operation === "unlock") {
      const session = process.env.BW_SESSION;
      if (session === undefined || !isSessionKey(session)) {
        throw new AkbError(
          "SESSION_UNAVAILABLE",
          "Bitwarden did not establish a local session.",
          4,
        );
      }
      await storedSession(dir, "save", session);
      startSessionState(dir);
    } else if (VAULT_ACCESS.includes(operation)) {
      touchSessionState(dir);
    }
    // Only a logged-in account can have an expired session. Without an account the reason
    // would be misleading: there was never a session to expire.
    if (
      expired &&
      operation === "status" &&
      result &&
      typeof result === "object" &&
      (result as { status?: string }).status !== "unauthenticated"
    ) {
      return { ...result, lock_reason: "session_expired" };
    }
    return result;
  } finally {
    delete process.env.BW_SESSION;
    try {
      services?.dispose();
    } finally {
      await release();
    }
  }
}
