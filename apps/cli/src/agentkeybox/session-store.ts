import { createHash, randomUUID } from "node:crypto";
import { readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";

import { secretServiceAvailable, secretServiceSession } from "./linux-secret-service";
import { runNativeHelper } from "./native-helper";
import { AkbError } from "./protocol";
import { requireActiveScreen } from "./screen";
import { fileSession } from "./session-file";
import { isSessionKey } from "./session-key";

export { isSessionKey };

/**
 * Where the session key lives. `file` is a deliberate downgrade used only when a Linux host
 * has no Secret Service; it is reported in `status` so callers can see it.
 */
export type SessionStore = "keychain" | "credential_manager" | "secret_service" | "file";

export function sessionStore(dir?: string): SessionStore {
  const saved = dir ? loadStoreState(dir)?.store : undefined;
  if (saved) {
    return saved;
  }
  if (process.platform === "win32") {
    return "credential_manager";
  }
  if (process.platform === "darwin") {
    return "keychain";
  }
  return secretServiceAvailable() ? "secret_service" : "file";
}

/** True when the session key sits in a plain 0600 file rather than an OS credential store. */
export function sessionStoreIsWeak(dir?: string): boolean {
  return sessionStore(dir) === "file";
}

interface StoreState {
  store?: SessionStore;
  revoked: boolean;
  secret_service_used: boolean;
}

function loadStoreState(dir: string): StoreState | undefined {
  try {
    const state = JSON.parse(readFileSync(join(dir, "session-store.json"), "utf8"));
    if (
      typeof state?.revoked !== "boolean" ||
      typeof state?.secret_service_used !== "boolean" ||
      (state.store !== undefined &&
        !["file", "secret_service", "keychain", "credential_manager"].includes(state.store))
    ) {
      throw new Error("Invalid session store state");
    }
    return state;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return undefined;
    }
    throw new AkbError("CREDENTIAL_STORE_UNAVAILABLE", "AKB session store state is unreadable.", 4);
  }
}

function saveStoreState(dir: string, state: StoreState) {
  const temp = join(dir, `.session-store-${randomUUID()}.tmp`);
  try {
    writeFileSync(temp, JSON.stringify(state) + "\n", { flag: "wx", mode: 0o600 });
    renameSync(temp, join(dir, "session-store.json"));
  } finally {
    rmSync(temp, { force: true });
  }
}

/** The session key is passed through a private pipe or a private file only. */
export async function storedSession(
  dir: string,
  operation: "read" | "save" | "remove",
  key?: string,
): Promise<string | undefined> {
  if (operation === "remove") {
    await removeStoredSession(dir);
    return undefined;
  }
  const state = loadStoreState(dir);
  if (operation === "read" && state?.revoked) {
    return undefined;
  }
  // Pin reads to the last successful save. A new fallback session must never cause an
  // older keyring session to reappear when the desktop bus becomes available again.
  const store = operation === "read" ? (state?.store ?? sessionStore()) : sessionStore();
  const saveState = () =>
    saveStoreState(dir, {
      store,
      revoked: false,
      secret_service_used: state?.secret_service_used === true || store === "secret_service",
    });
  if (process.platform === "linux") {
    if (store === "file") {
      const value = fileSession(dir, operation, key);
      if (operation === "save" || value !== undefined) {
        saveState();
      }
      return value;
    }
    if (!secretServiceAvailable()) {
      throw new AkbError("CREDENTIAL_STORE_UNAVAILABLE", "AKB cannot reach its session store.", 4);
    }
    const account = createHash("sha256").update(dir).digest("hex");
    const value = await secretServiceSession(account, operation, key);
    if (operation === "read" && value !== undefined && !isSessionKey(value)) {
      throw new AkbError(
        "CREDENTIAL_STORE_UNAVAILABLE",
        "AKB could not access its session in the Secret Service.",
        4,
      );
    }
    if (operation === "save" || value !== undefined) {
      saveState();
    }
    return value;
  }
  const value = await nativeSession(dir, operation, key);
  if (operation === "save" || value !== undefined) {
    saveState();
  }
  return value;
}

async function nativeSession(dir: string, operation: "read" | "save" | "remove", key?: string) {
  const account = createHash("sha256").update(dir).digest("hex");
  const { status, stdout } = await runNativeHelper([operation, account], key);
  if (operation === "read" && status === 44) {
    return undefined;
  }
  if (status === 4 || status === 5) {
    requireActiveScreen(status === 4 ? "locked" : "unavailable");
  }
  if (status !== 0 || (operation === "read" && !isSessionKey(stdout))) {
    const windows = process.platform === "win32";
    throw new AkbError(
      windows ? "CREDENTIAL_STORE_UNAVAILABLE" : "KEYCHAIN_UNAVAILABLE",
      windows
        ? "AKB could not access its session in Windows Credential Manager."
        : operation === "read"
          ? `AKB could not access its session in macOS Keychain. Run akb --profile ${basename(dir)} auth unlock if you updated the helper.`
          : "AKB could not access its session in macOS Keychain.",
      4,
    );
  }
  return operation === "read" ? stdout : undefined;
}

/** Remove every place a session key could be, so a downgrade never leaves one behind. */
export async function removeStoredSession(dir: string) {
  // A previous run may have used a different store (for example before a keyring was set up),
  // so clear all of them rather than only the one that would be chosen now.
  const state = loadStoreState(dir);
  // Revoke first, even if physical deletion fails. A later command must not resurrect it.
  saveStoreState(dir, {
    ...state,
    revoked: true,
    secret_service_used:
      state?.secret_service_used === true ||
      (process.platform === "linux" && secretServiceAvailable() && !state),
  });
  fileSession(dir, "remove");
  if (process.platform === "linux") {
    if (state && !state.secret_service_used && (state.store === "file" || state.revoked)) {
      return;
    }
    if (!secretServiceAvailable()) {
      if (!state?.secret_service_used) {
        // Normal headless/file-only operation; unknown legacy keys stay locally revoked.
        return;
      }
      // A bus/tool disappearing does not prove that a previously saved key is gone.
      // Even after clearing the fallback, do not report a successful lock in that case.
      throw new AkbError(
        "CREDENTIAL_STORE_UNAVAILABLE",
        "AKB cannot confirm deletion of its session from the Secret Service.",
        4,
      );
    }
    const account = createHash("sha256").update(dir).digest("hex");
    await secretServiceSession(account, "remove");
    // Acknowledged cleanup is durable, so repeated lock/logout is a no-op until a save.
    saveStoreState(dir, { ...state, revoked: true, secret_service_used: false });
    return;
  }
  // Use the same screen and helper-status checks as all other credential operations.
  await nativeSession(dir, "remove");
}
