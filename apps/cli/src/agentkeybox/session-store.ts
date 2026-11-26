import { createHash } from "node:crypto";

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

export function sessionStore(): SessionStore {
  if (process.platform === "win32") {
    return "credential_manager";
  }
  if (process.platform === "darwin") {
    return "keychain";
  }
  return secretServiceAvailable() ? "secret_service" : "file";
}

/** True when the session key sits in a plain 0600 file rather than an OS credential store. */
export function sessionStoreIsWeak(): boolean {
  return sessionStore() === "file";
}

/** The session key is passed through a private pipe or a private file only. */
export async function storedSession(
  dir: string,
  operation: "read" | "save" | "remove",
  key?: string,
): Promise<string | undefined> {
  if (process.platform === "linux") {
    if (!secretServiceAvailable()) {
      // No keyring and no resident service: keep the feature working, but visibly weaker.
      return fileSession(dir, operation, key);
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
    return value;
  }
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
  fileSession(dir, "remove");
  if (process.platform === "linux") {
    if (secretServiceAvailable()) {
      const account = createHash("sha256").update(dir).digest("hex");
      await secretServiceSession(account, "remove").catch(() => {});
    }
    return;
  }
  const account = createHash("sha256").update(dir).digest("hex");
  await runNativeHelper(["remove", account]);
}
