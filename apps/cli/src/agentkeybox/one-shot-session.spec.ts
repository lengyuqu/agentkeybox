import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import * as lockfile from "proper-lockfile";
import { of } from "rxjs";

import { AuthenticationStatus } from "@bitwarden/common/auth/enums/authentication-status";

import { ServiceContainer } from "../service-container/service-container";

import { runForegroundCommand } from "./one-shot";
import { savePolicy } from "./policy";
import { profileDirectory } from "./profile";
import { saveSessionState } from "./session-state";
import { removeStoredSession, storedSession } from "./session-store";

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
jest.mock("./screen", () => ({
  ...jest.requireActual("./screen"),
  screenState: jest.fn().mockResolvedValue("unlocked"),
}));

let dir: string;
beforeEach(() => {
  jest.clearAllMocks();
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
          getAuthStatus: jest
            .fn()
            .mockImplementation(async () =>
              process.env.BW_SESSION ? AuthenticationStatus.Unlocked : AuthenticationStatus.Locked,
            ),
        },
        accountService: { activeAccount$: of({ id: "test" }) },
        environmentService: { environment$: of({ getUrls: () => ({}) }) },
        syncService: { getLastSync: jest.fn() },
      }) as unknown as ServiceContainer,
  );
});
afterEach(() => {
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
  expect(removeStoredSession).toHaveBeenCalledWith(dir);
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
