import * as fs from "node:fs";
import * as path from "node:path";

/**
 * A passkey is stored in the vault before the site confirms the registration, because the
 * upstream authenticator saves it as part of making it. If the site's step then fails, the
 * vault holds a passkey the site does not know about. This record remembers exactly which
 * credential AKB just created, so `passkey discard` can remove that one without touching a
 * passkey the login already had.
 *
 * Only identifiers are kept here: no private key, no credential material.
 */
export interface PendingPasskey {
  cipher_id: string;
  credential_id: string;
  created_at: string;
}

const FILE = "pending-passkey.json";

export function pendingPasskeyPath(dir: string): string {
  return path.join(dir, FILE);
}

export function loadPendingPasskey(dir: string): PendingPasskey | undefined {
  const file = pendingPasskeyPath(dir);
  if (!fs.existsSync(file)) {
    return undefined;
  }
  try {
    const value = JSON.parse(fs.readFileSync(file, "utf8")) as PendingPasskey;
    if (
      typeof value.cipher_id !== "string" ||
      typeof value.credential_id !== "string" ||
      typeof value.created_at !== "string"
    ) {
      return undefined;
    }
    return value;
  } catch {
    return undefined;
  }
}

export function savePendingPasskey(dir: string, value: PendingPasskey) {
  const temp = path.join(dir, `.${FILE}.${process.pid}.tmp`);
  try {
    fs.writeFileSync(temp, JSON.stringify(value) + "\n", { mode: 0o600, flag: "wx" });
    fs.renameSync(temp, pendingPasskeyPath(dir));
  } finally {
    fs.rmSync(temp, { force: true });
  }
}

export function clearPendingPasskey(dir: string) {
  fs.rmSync(pendingPasskeyPath(dir), { force: true });
}
