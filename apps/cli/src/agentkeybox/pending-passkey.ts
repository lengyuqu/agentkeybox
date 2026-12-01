import * as fs from "node:fs";
import * as path from "node:path";

import { AkbError } from "./protocol";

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

// The foreground profile lock serializes each read/modify/write across CLI and MCP processes.
function records(dir: string): PendingPasskey[] {
  try {
    const data = JSON.parse(fs.readFileSync(pendingPasskeyPath(dir), "utf8"));
    // Versions through 0.4.0 stored one record. Its public credential_id is also its receipt.
    const entries = Array.isArray(data) ? data : [data];
    if (
      !entries.every(
        (entry) =>
          typeof entry?.cipher_id === "string" &&
          typeof entry.credential_id === "string" &&
          typeof entry.created_at === "string",
      )
    ) {
      throw new Error("Invalid record");
    }
    return entries;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return [];
    }
    throw new AkbError(
      "PENDING_PASSKEY_UNREADABLE",
      "Cannot read the pending passkey registrations.",
    );
  }
}

export function loadPendingPasskey(dir: string, credentialId: string): PendingPasskey | undefined {
  return records(dir).find((record) => record.credential_id === credentialId);
}

function writeRecords(dir: string, entries: PendingPasskey[]) {
  if (!entries.length) {
    fs.rmSync(pendingPasskeyPath(dir), { force: true });
    return;
  }
  const temp = path.join(dir, `.${FILE}.${process.pid}.tmp`);
  try {
    fs.writeFileSync(temp, JSON.stringify(entries) + "\n", { mode: 0o600, flag: "wx" });
    fs.renameSync(temp, pendingPasskeyPath(dir));
  } finally {
    fs.rmSync(temp, { force: true });
  }
}

export function savePendingPasskey(dir: string, value: PendingPasskey) {
  const others = records(dir).filter((record) => record.cipher_id !== value.cipher_id);
  writeRecords(dir, [...others, value]);
}

export function clearPendingPasskey(dir: string, credentialId: string) {
  writeRecords(
    dir,
    records(dir).filter((entry) => entry.credential_id !== credentialId),
  );
}
