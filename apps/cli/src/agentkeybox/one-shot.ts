import { realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

import * as lockfile from "proper-lockfile";

import type { ServiceContainer } from "../service-container/service-container";

import { fileAudit } from "./audit";
import {
  lockedUseDeadline,
  lockedUseMinutes,
  lockedUseScreen,
  lockedUseSupported,
  readLockedUse,
  requireLockedUseSupport,
  revokeLockedUse,
  saveLockedUse,
} from "./locked-use";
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

async function windowsProfileDirectory(dir: string, allowLocked: boolean): Promise<string> {
  const profiles = dirname(dir);
  const vault = join(dir, "bw");
  const { status } = await runNativeHelper([
    allowLocked ? "check-profile-locked" : "check-profile",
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
  const vaultAccess = VAULT_ACCESS.includes(operation);
  const usesSession = operation === "status" || vaultAccess;
  const revoking = operation === "revoke-locked-use";
  const lockedMinutes =
    operation === "unlock-for-locked-use" ? lockedUseMinutes(request.args?.minutes) : undefined;
  const blockedStatus = (screen: "locked" | "unavailable", reason?: "session_expired") => ({
    status: "locked",
    profile,
    screen_state: screen,
    lock_reason: reason ?? (screen === "locked" ? "screen_locked" : "screen_state_unavailable"),
    locked_use_expires_at: null as string | null,
  });
  const lockedAtEntry =
    initialScreen === "locked" &&
    (usesSession || revoking) &&
    (await lockedUseSupported()) &&
    (await lockedUseScreen()) === "locked";
  if (!lockedAtEntry) {
    if (operation === "status" && (initialScreen === "locked" || initialScreen === "unavailable")) {
      return blockedStatus(initialScreen);
    }
    requireActiveScreen(initialScreen);
  }
  if (revoking || lockedMinutes !== undefined) {
    await requireLockedUseSupport();
  }
  if (lockedMinutes !== undefined) {
    requireActiveScreen(await lockedUseScreen());
  }
  const windows = process.platform === "win32";
  if (!windows) {
    process.umask(0o077);
  }
  const profileDir = profileDirectory(profile);
  const dir = windows
    ? await windowsProfileDirectory(profileDir, lockedAtEntry || lockedMinutes !== undefined)
    : profileDir;

  // Lowdb stores the whole profile in one file. Lock it so parallel commands cannot
  // overwrite each other or race a migration.
  const release = await lockProfile(dir, signal);
  const clearSession = async () => {
    try {
      await revokeLockedUse(dir);
    } finally {
      // Attempt both revocations even if one native store deletion fails.
      await removeStoredSession(dir);
    }
    removeSessionState(dir);
  };

  let services: ServiceContainer | undefined;
  let expired = false;
  try {
    signal?.throwIfAborted();
    if (revoking) {
      const screen = await screenState();
      if (screen !== "locked" || (await lockedUseScreen()) !== "locked") {
        requireActiveScreen(screen);
      }
      await revokeLockedUse(dir, true);
      return { profile, locked_use_expires_at: null };
    }

    const actualScreen = lockedMinutes === undefined ? screenState : lockedUseScreen;
    const currentScreen = await actualScreen();
    signal?.throwIfAborted();
    const policy = loadPolicy(dir, noSessionLimits);
    const expiredSession = () => sessionExpired(dir, policy);
    let session: string | undefined;
    const accessScreen = async () => {
      const screen = await actualScreen();
      if (
        screen === "locked" &&
        usesSession &&
        session !== undefined &&
        !expiredSession() &&
        (await readLockedUse(dir)) === session &&
        !expiredSession()
      ) {
        return "unlocked";
      }
      return screen;
    };
    if (usesSession && currentScreen === "locked") {
      if (expiredSession()) {
        // An expired session must not regain locked-use access if the policy changes later.
        await revokeLockedUse(dir);
        if (operation === "status") {
          return blockedStatus("locked", "session_expired");
        }
        requireActiveScreen(currentScreen);
      }
      session = await readLockedUse(dir);
      if (session === undefined || expiredSession()) {
        if (operation === "status") {
          return blockedStatus(currentScreen, expiredSession() ? "session_expired" : undefined);
        }
        requireActiveScreen(currentScreen);
      }
    } else {
      requireActiveScreen(currentScreen);
      if (usesSession) {
        if (expiredSession()) {
          // The limit the user set has passed: forget the session, so the vault needs an unlock.
          await clearSession();
          expired = true;
        } else {
          session = await storedSession(dir, "read");
        }
      } else if (operation === "lock" || operation === "logout") {
        await clearSession();
      }
    }
    signal?.throwIfAborted();
    if (session !== undefined) {
      process.env.BW_SESSION = session;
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
    requireActiveScreen(await accessScreen());
    signal?.throwIfAborted();
    await services.init({ connectToDesktop: false });
    signal?.throwIfAborted();
    const backend = new Backend(services, null, null, accessScreen, signal, profile, actualScreen);
    // Report the limits that actually apply, so `status` agrees with `session policy show`.
    backend.setPolicy(policy);
    if (process.env.BW_SESSION !== undefined) {
      backend.restoreSessionState(loadSessionState(dir));
    }
    backend.setAudit(fileAudit(dir));
    backend.setUnlockHook(dir, loadUnlockHook(dir));
    const result = await backend.dispatch(request);
    signal?.throwIfAborted();

    if (operation === "login" || operation === "unlock" || lockedMinutes !== undefined) {
      const newSession = process.env.BW_SESSION;
      if (newSession === undefined || !isSessionKey(newSession)) {
        throw new AkbError(
          "SESSION_UNAVAILABLE",
          "Bitwarden did not establish a local session.",
          4,
        );
      }
      await revokeLockedUse(dir);
      await storedSession(dir, "save", newSession);
      const now = Date.now();
      startSessionState(dir, now);
      if (lockedMinutes !== undefined) {
        const expires = await saveLockedUse(dir, lockedMinutes, newSession, now);
        return { ...(result as object), locked_use_expires_at: new Date(expires).toISOString() };
      }
    } else if (vaultAccess) {
      // Check while we still own the profile lock: another command cannot replace/revoke this
      // approval between the last lease check and committing the result.
      requireActiveScreen(await accessScreen());
      signal?.throwIfAborted();
      touchSessionState(dir);
    }
    // Only a logged-in account can have an expired session. Without an account the reason
    // would be misleading: there was never a session to expire.
    if (operation === "status" && result && typeof result === "object") {
      const status = (result as { status?: string }).status;
      let expires: number | undefined;
      if (status === "unlocked" && session !== undefined && lockedUseDeadline(dir) !== undefined) {
        // A grant may be invalid after logoff/reboot or when the platform store is unavailable.
        const nativeKey = await readLockedUse(dir).catch((): undefined => undefined);
        if (nativeKey === session) {
          expires = lockedUseDeadline(dir);
        }
      }
      if (
        (result as { screen_state?: string }).screen_state === "locked" &&
        expires === undefined
      ) {
        return blockedStatus("locked");
      }
      return {
        ...result,
        locked_use_expires_at: expires === undefined ? null : new Date(expires).toISOString(),
        ...(expired && status !== "unauthenticated" ? { lock_reason: "session_expired" } : {}),
      };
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
