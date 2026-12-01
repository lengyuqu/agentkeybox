import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { fileSession, sessionFilePath } from "./session-file";
import { isSessionKey } from "./session-key";

const key = randomBytes(64).toString("base64");

function tempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "akb-session-"));
}

describe("file session store", () => {
  it("accepts a real session key shape", () => {
    expect(key).toHaveLength(88);
    expect(isSessionKey(key)).toBe(true);
    expect(isSessionKey("short")).toBe(false);
    expect(isSessionKey("")).toBe(false);
  });

  it("has no session by default", () => {
    expect(fileSession(tempDir(), "read")).toBeUndefined();
  });

  it("round-trips a saved key", () => {
    const dir = tempDir();
    fileSession(dir, "save", key);
    expect(fileSession(dir, "read")).toBe(key);
  });

  // This file store only exists on Linux, and Windows reports POSIX mode 0666 for any new file;
  // private access there comes from the profile DACL the native helper checks.
  (process.platform === "win32" ? it.skip : it)("writes the key with private permissions", () => {
    const dir = tempDir();
    fileSession(dir, "save", key);
    expect(fs.statSync(sessionFilePath(dir)).mode & 0o777).toBe(0o600);
  });

  it("refuses to save something that is not a session key", () => {
    const dir = tempDir();
    fileSession(dir, "save", "not-a-key");
    expect(fileSession(dir, "read")).toBeUndefined();
    expect(fs.existsSync(sessionFilePath(dir))).toBe(false);
  });

  it("treats a tampered or truncated file as no session", () => {
    const dir = tempDir();
    fs.writeFileSync(sessionFilePath(dir), key.slice(0, 40));
    expect(fileSession(dir, "read")).toBeUndefined();
    fs.writeFileSync(sessionFilePath(dir), "garbage");
    expect(fileSession(dir, "read")).toBeUndefined();
  });

  it("removes the file, and removing again is harmless", () => {
    const dir = tempDir();
    fileSession(dir, "save", key);
    fileSession(dir, "remove");
    expect(fileSession(dir, "read")).toBeUndefined();
    expect(() => fileSession(dir, "remove")).not.toThrow();
  });

  it("leaves no temporary file behind", () => {
    const dir = tempDir();
    fileSession(dir, "save", key);
    expect(fs.readdirSync(dir)).toEqual(["session-key"]);
  });
});
