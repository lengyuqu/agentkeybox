import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import {
  clearPendingPasskey,
  loadPendingPasskey,
  pendingPasskeyPath,
  savePendingPasskey,
} from "./pending-passkey";

function tempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "akb-pending-"));
}

describe("pending passkey record", () => {
  it("has no record by default", () => {
    expect(loadPendingPasskey(tempDir())).toBeUndefined();
  });

  it("round-trips the identifiers only", () => {
    const dir = tempDir();
    const value = {
      cipher_id: "c1",
      credential_id: "cred-1",
      created_at: "2026-11-26T00:00:00.000Z",
    };
    savePendingPasskey(dir, value);
    expect(loadPendingPasskey(dir)).toEqual(value);
    const text = fs.readFileSync(pendingPasskeyPath(dir), "utf8");
    expect(text).not.toMatch(/private|key|secret/i);
  });

  it("ignores a malformed record", () => {
    const dir = tempDir();
    fs.writeFileSync(pendingPasskeyPath(dir), '{"cipher_id":"c1"}');
    expect(loadPendingPasskey(dir)).toBeUndefined();
  });

  it("clears the record", () => {
    const dir = tempDir();
    savePendingPasskey(dir, {
      cipher_id: "c1",
      credential_id: "cred-1",
      created_at: "2026-11-26T00:00:00.000Z",
    });
    clearPendingPasskey(dir);
    expect(loadPendingPasskey(dir)).toBeUndefined();
  });

  // Windows reports POSIX mode 0666 for any new file; private access there comes from the
  // profile DACL the native helper checks.
  (process.platform === "win32" ? it.skip : it)(
    "writes the record with private permissions",
    () => {
      const dir = tempDir();
      savePendingPasskey(dir, {
        cipher_id: "c1",
        credential_id: "cred-1",
        created_at: "2026-11-26T00:00:00.000Z",
      });
      const mode = fs.statSync(pendingPasskeyPath(dir)).mode & 0o777;
      expect(mode).toBe(0o600);
    },
  );
});
