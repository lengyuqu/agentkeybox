import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import * as lockfile from "proper-lockfile";
import { of } from "rxjs";

import { AuthenticationStatus } from "@bitwarden/common/auth/enums/authentication-status";

import { LockCommand } from "../auth/commands/lock.command";
import { UnlockCommand } from "../key-management/commands/unlock.command";
import { ServiceContainer } from "../service-container/service-container";

import { lockedUseScreen, lockedUseSupported, saveLockedUse } from "./locked-use";
import { runNativeHelper } from "./native-helper";
import { runForegroundCommand } from "./one-shot";
import { savePolicy } from "./policy";
import { profileDirectory } from "./profile";
import { screenState } from "./screen";
import { saveSessionState } from "./session-state";
import { isSessionKey, removeStoredSession, storedSession } from "./session-store";

jest.mock("../service-container/service-container", () => ({ ServiceContainer: jest.fn() }));
jest.mock("../auth/commands/lock.command", () => ({ LockCommand: jest.fn() }));
jest.mock("../auth/commands/login.command", () => ({ LoginCommand: jest.fn() }));
jest.mock("../key-management/commands/unlock.command", () => ({ UnlockCommand: jest.fn() }));
jest.mock("../platform/commands/config.command", () => ({ ConfigCommand: jest.fn() }));
jest.mock("./session-store");
jest.mock("./native-helper", () => ({
  runNativeHelper: jest.fn().mockResolvedValue({ status: 0, stdout: "" }),
}));
jest.mock("./profile", () => ({ profileDirectory: jest.fn() }));
jest.mock("./locked-use", () => ({
  ...jest.requireActual("./locked-use"),
  lockedUseScreen: jest.fn(),
  lockedUseSupported: jest.fn().mockResolvedValue(true),
  requireLockedUseSupport: jest.fn().mockResolvedValue(undefined),
}));
jest.mock("./screen", () => ({
  ...jest.requireActual("./screen"),
  screenState: jest.fn().mockResolvedValue("unlocked"),
}));

let dir: string;
const leaseKey = Buffer.alloc(64, 42).toString("base64");
const originalPlatform = Object.getOwnPropertyDescriptor(process, "platform");
const authStatus = jest.fn();
const fullSync = jest.fn();
beforeEach(() => {
  Object.defineProperty(process, "platform", { value: "darwin" });
  jest.clearAllMocks();
  jest.mocked(screenState).mockReset().mockResolvedValue("unlocked");
  jest.mocked(lockedUseScreen).mockReset().mockResolvedValue("unlocked");
  jest.mocked(runNativeHelper).mockReset().mockResolvedValue({ status: 0, stdout: "" });
  jest.mocked(isSessionKey).mockReturnValue(true);
  authStatus
    .mockReset()
    .mockImplementation(async () =>
      process.env.BW_SESSION ? AuthenticationStatus.Unlocked : AuthenticationStatus.Locked,
    );
  fullSync.mockReset().mockResolvedValue(true);
  dir = mkdtempSync(join(tmpdir(), "akb-one-shot-session-"));
  jest.mocked(profileDirectory).mockReturnValue(dir);
  jest.mocked(storedSession).mockResolvedValue("restored-session");
  jest.mocked(ServiceContainer).mockImplementation(
    () =>
      ({
        init: jest.fn().mockResolvedValue(undefined),
        dispose: jest.fn(),
        logService: {},
        authService: {
          getAuthStatus: authStatus,
        },
        accountService: { activeAccount$: of({ id: "test" }) },
        environmentService: { environment$: of({ getUrls: () => ({}) }) },
        syncService: { getLastSync: jest.fn(), fullSync },
      }) as unknown as ServiceContainer,
  );
});
afterEach(() => {
  if (originalPlatform) {
    Object.defineProperty(process, "platform", originalPlatform);
  }
  rmSync(dir, { recursive: true, force: true });
});

it("reports persisted expires_at rather than a zero-clock unlimited session", async () => {
  const now = Date.now();
  savePolicy(dir, { idle_ms: 60_000, max_ms: 120_000 });
  saveSessionState(dir, { unlocked_at: now - 30_000, accessed_at: now - 10_000 });
  await expect(runForegroundCommand("test", { operation: "status" })).resolves.toMatchObject({
    profile: "test",
    status: "unlocked",
    expires_at: new Date(now + 50_000).toISOString(),
  });
  expect(process.env.BW_SESSION).toBeUndefined();
});

it("includes the selected profile in the vault unlock instruction", async () => {
  jest.mocked(storedSession).mockResolvedValue(undefined);
  await expect(runForegroundCommand("work", { operation: "list" })).rejects.toMatchObject({
    code: "VAULT_LOCKED",
    message: expect.stringContaining("akb --profile work auth unlock"),
  });
});

it("retains outer expiry enforcement before restoring the key", async () => {
  savePolicy(dir, { idle_ms: 1000, max_ms: null });
  saveSessionState(dir, { unlocked_at: Date.now() - 30_000, accessed_at: Date.now() - 2000 });
  await expect(runForegroundCommand("test", { operation: "status" })).resolves.toMatchObject({
    status: "locked",
    lock_reason: "session_expired",
    expires_at: null,
  });
  const sessionDir = process.platform === "win32" ? realpathSync.native(dir) : dir;
  expect(removeStoredSession).toHaveBeenCalledWith(sessionDir);
  expect(storedSession).not.toHaveBeenCalled();
});

it("does not report auth lock success when credential cleanup fails", async () => {
  jest.mocked(removeStoredSession).mockRejectedValueOnce(new Error("cleanup failed"));
  await expect(runForegroundCommand("test", { operation: "lock" })).rejects.toThrow(
    "cleanup failed",
  );
  expect(ServiceContainer).not.toHaveBeenCalled();
  expect(process.env.BW_SESSION).toBeUndefined();
});

it("abandons a profile lock wait when the request is canceled", async () => {
  const release = await lockfile.lock(dir, { realpath: false });
  const controller = new AbortController();
  const cancel = setTimeout(() => controller.abort(), 25);
  try {
    await expect(
      runForegroundCommand("test", { operation: "resolve" }, controller.signal),
    ).rejects.toMatchObject({ name: "AbortError" });
    expect(storedSession).not.toHaveBeenCalled();
    expect(ServiceContainer).not.toHaveBeenCalled();
  } finally {
    clearTimeout(cancel);
    await release();
  }
  const releaseNext = await lockfile.lock(dir, { realpath: false });
  await releaseNext();
});

async function fixtureLease(start = Date.now() - 100, minutes = 60) {
  saveSessionState(dir, { unlocked_at: start, accessed_at: start });
  await saveLockedUse(dir, minutes, leaseKey, start);
  jest.mocked(screenState).mockResolvedValue("locked");
  jest.mocked(lockedUseScreen).mockResolvedValue("locked");
  jest.mocked(runNativeHelper).mockImplementation(async ([verb]) => ({
    status: 0,
    stdout: verb === "read-locked" ? leaseKey : "",
  }));
  jest.mocked(runNativeHelper).mockClear();
}

const nativeCalls = () => jest.mocked(runNativeHelper).mock.calls.map(([args]) => args[0]);

it("uses only a native grant on a confirmed lock and reports the real screen state", async () => {
  await fixtureLease();
  await expect(runForegroundCommand("test", { operation: "sync" })).resolves.toMatchObject({
    status: "unlocked",
    screen_state: "locked",
    lock_reason: null,
  });
  expect(fullSync).toHaveBeenCalledTimes(1);
  expect(nativeCalls()).toContain("read-locked");
  expect(storedSession).not.toHaveBeenCalled();
  expect(process.env.BW_SESSION).toBeUndefined();
});

it("never treats exit 4 from a legacy helper as consent for a locked operation", async () => {
  await fixtureLease();
  jest.mocked(lockedUseSupported).mockResolvedValueOnce(false);
  await expect(runForegroundCommand("test", { operation: "status" })).resolves.toMatchObject({
    status: "locked",
    lock_reason: "screen_locked",
  });
  expect(lockedUseScreen).not.toHaveBeenCalled();
  expect(nativeCalls()).not.toContain("read-locked");
});

it("does not restore a lease for an unavailable session that legacy screen calls locked", async () => {
  await fixtureLease();
  jest.mocked(lockedUseScreen).mockResolvedValue("unavailable");
  await expect(runForegroundCommand("test", { operation: "sync" })).rejects.toMatchObject({
    code: "SCREEN_LOCKED",
  });
  expect(nativeCalls()).not.toContain("read-locked");
  expect(storedSession).not.toHaveBeenCalled();
});

it("does not restore a key after the ordinary idle limit expires", async () => {
  await fixtureLease(Date.now() - 30_000);
  savePolicy(dir, { idle_ms: 1000, max_ms: null });
  await expect(runForegroundCommand("test", { operation: "status" })).resolves.toMatchObject({
    status: "locked",
    lock_reason: "session_expired",
  });
  expect(nativeCalls()).toContain("remove-locked");
  expect(nativeCalls()).not.toContain("read-locked");
  expect(storedSession).not.toHaveBeenCalled();
});

it("rechecks after sync and withholds results if the native lease has expired", async () => {
  await fixtureLease();
  fullSync.mockImplementation(async () => {
    jest.mocked(runNativeHelper).mockResolvedValue({ status: 44, stdout: "" });
    return true;
  });
  await expect(runForegroundCommand("test", { operation: "sync" })).rejects.toMatchObject({
    code: "SCREEN_LOCKED",
  });
  expect(fullSync).toHaveBeenCalledTimes(1);
  expect(process.env.BW_SESSION).toBeUndefined();
});

it("revokes a grant without unlocking, restoring, or deleting the ordinary session", async () => {
  await fixtureLease();
  await expect(runForegroundCommand("test", { operation: "revoke-locked-use" })).resolves.toEqual({
    profile: "test",
    locked_use_expires_at: null,
  });
  expect(nativeCalls()).toContain("remove-locked");
  expect(storedSession).not.toHaveBeenCalled();
  expect(removeStoredSession).not.toHaveBeenCalled();
  await expect(runForegroundCommand("test", { operation: "status" })).resolves.toMatchObject({
    status: "locked",
  });
  expect(nativeCalls()).not.toContain("read-locked");
});

it("verifies the supplied master password even if the account reports unlocked", async () => {
  authStatus.mockResolvedValue(AuthenticationStatus.Unlocked);
  const run = jest.fn().mockImplementation(async () => {
    process.env.BW_SESSION = leaseKey;
    return { success: true };
  });
  jest.mocked(UnlockCommand).mockImplementation(() => ({ run }) as unknown as UnlockCommand);
  await expect(
    runForegroundCommand("test", {
      operation: "unlock-for-locked-use",
      args: { password: "test master password", minutes: "1440" },
    }),
  ).resolves.toMatchObject({ locked_use_expires_at: expect.any(String) });
  expect(run).toHaveBeenCalledWith("test master password", {});
  expect(runNativeHelper).toHaveBeenCalledWith(
    ["save-locked", expect.stringMatching(/^[a-f0-9]{64}$/)],
    `1440\n${leaseKey}`,
  );
  expect(process.env.BW_SESSION).toBeUndefined();
});

it("does not save a lease even if the upstream unlock sets a key before rejecting the password", async () => {
  const run = jest.fn().mockImplementation(async () => {
    process.env.BW_SESSION = leaseKey;
    return { success: false };
  });
  const lock = jest.fn().mockResolvedValue(undefined);
  jest.mocked(UnlockCommand).mockImplementation(() => ({ run }) as unknown as UnlockCommand);
  jest.mocked(LockCommand).mockImplementation(() => ({ run: lock }) as unknown as LockCommand);
  await expect(
    runForegroundCommand("test", {
      operation: "unlock-for-locked-use",
      args: { password: "wrong test password", minutes: "60" },
    }),
  ).rejects.toMatchObject({ code: "UNLOCK_FAILED" });
  expect(run).toHaveBeenCalledTimes(1);
  expect(lock).toHaveBeenCalledTimes(1);
  expect(nativeCalls()).not.toContain("save-locked");
  expect(storedSession).not.toHaveBeenCalled();
  expect(process.env.BW_SESSION).toBeUndefined();
});
