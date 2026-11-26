import * as fs from "node:fs";
import * as path from "node:path";

import { isSessionKey } from "./session-key";

/**
 * Last-resort session store for a Linux host without a Secret Service: a 0600 file in the
 * profile directory.
 *
 * This is a deliberate downgrade, not an equivalent. The session key decrypts the local
 * vault cache, so anyone who can read this file as the same user (or read the disk offline)
 * gets the unlocked vault. macOS Keychain, Windows Credential Manager and the Linux Secret
 * Service all protect against more than that. AKB reports the store it used in `status` so
 * the difference is visible rather than silent.
 */
export function sessionFilePath(dir: string): string {
  return path.join(dir, "session-key");
}

export function fileSession(
  dir: string,
  operation: "read" | "save" | "remove",
  key?: string,
): string | undefined {
  const file = sessionFilePath(dir);
  if (operation === "read") {
    try {
      const value = fs.readFileSync(file, "utf8");
      // A truncated or edited file is treated as no session, never as a usable key.
      return isSessionKey(value) ? value : undefined;
    } catch {
      return undefined;
    }
  }
  if (operation === "remove") {
    fs.rmSync(file, { force: true });
    return undefined;
  }
  if (key === undefined || !isSessionKey(key)) {
    return undefined;
  }
  const temp = path.join(dir, `.session-key.${process.pid}.tmp`);
  try {
    fs.writeFileSync(temp, key, { mode: 0o600, flag: "wx" });
    fs.renameSync(temp, file);
  } finally {
    fs.rmSync(temp, { force: true });
  }
  return undefined;
}
