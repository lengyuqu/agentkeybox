import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { AkbError } from "./protocol";
import {
  claimUnlockHook,
  clearUnlockHook,
  defaultUnlockHook,
  loadUnlockHook,
  parseHookCommand,
  saveUnlockHook,
  UnlockHook,
} from "./unlock-hook";

function tempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "akb-hook-"));
}

describe("parseHookCommand", () => {
  it("splits a plain command line without a shell", () => {
    expect(parseHookCommand("notify-send -u critical Unlock")).toEqual([
      "notify-send",
      "-u",
      "critical",
      "Unlock",
    ]);
  });

  it("keeps quoted arguments together", () => {
    expect(parseHookCommand(`sh -c 'echo "unlock needed"'`)).toEqual([
      "sh",
      "-c",
      'echo "unlock needed"',
    ]);
    expect(parseHookCommand('"/opt/my tool/notify" --flag')).toEqual([
      "/opt/my tool/notify",
      "--flag",
    ]);
  });

  it("collapses repeated whitespace", () => {
    expect(parseHookCommand("  a   b  ")).toEqual(["a", "b"]);
  });

  it("rejects an unclosed quote", () => {
    expect(() => parseHookCommand(`sh -c "echo`)).toThrow(AkbError);
  });

  it("rejects an empty command", () => {
    expect(() => parseHookCommand("   ")).toThrow(AkbError);
  });
});

describe("unlock hook storage", () => {
  it("returns the default when no file exists", () => {
    expect(loadUnlockHook(tempDir())).toEqual(defaultUnlockHook);
  });

  it("round-trips a saved hook", () => {
    const dir = tempDir();
    const hook: UnlockHook = {
      command: ["notify-send", "Unlock AKB"],
      min_interval_s: 30,
      enabled: true,
    };
    saveUnlockHook(dir, hook);
    expect(loadUnlockHook(dir)).toEqual(hook);
  });

  it("rejects a malformed file", () => {
    const dir = tempDir();
    fs.writeFileSync(path.join(dir, "unlock-hook.json"), '{"command":"notify-send"}');
    expect(() => loadUnlockHook(dir)).toThrow(AkbError);
  });

  it("clears the hook and its throttle stamp", () => {
    const dir = tempDir();
    saveUnlockHook(dir, { command: ["true"], min_interval_s: 0, enabled: true });
    fs.writeFileSync(path.join(dir, ".unlock-hook-last-run"), String(Date.now()));
    clearUnlockHook(dir);
    expect(fs.existsSync(path.join(dir, "unlock-hook.json"))).toBe(false);
    expect(fs.existsSync(path.join(dir, ".unlock-hook-last-run"))).toBe(false);
  });
});

describe("claimUnlockHook", () => {
  it("does not claim a disabled or empty hook", () => {
    const dir = tempDir();
    expect(claimUnlockHook(dir, { command: [], min_interval_s: 0, enabled: true })).toBe(false);
    expect(claimUnlockHook(dir, { command: ["true"], min_interval_s: 0, enabled: false })).toBe(
      false,
    );
  });

  it("throttles repeated claims", () => {
    const dir = tempDir();
    const hook: UnlockHook = { command: ["true"], min_interval_s: 60, enabled: true };
    expect(claimUnlockHook(dir, hook)).toBe(true);
    expect(claimUnlockHook(dir, hook)).toBe(false);
  });

  it("claims again once the interval has passed", () => {
    const dir = tempDir();
    const hook: UnlockHook = { command: ["true"], min_interval_s: 1, enabled: true };
    expect(claimUnlockHook(dir, hook)).toBe(true);
    const stamp = path.join(dir, ".unlock-hook-last-run");
    fs.writeFileSync(stamp, String(Date.now() - 5000));
    expect(claimUnlockHook(dir, hook)).toBe(true);
  });
});
