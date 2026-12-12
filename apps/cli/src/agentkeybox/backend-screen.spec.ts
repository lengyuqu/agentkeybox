import { of } from "rxjs";

import { AuthenticationStatus } from "@bitwarden/common/auth/enums/authentication-status";

import { LockCommand } from "../auth/commands/lock.command";
import { LoginCommand } from "../auth/commands/login.command";
import type { ServiceContainer } from "../service-container/service-container";

import { Backend } from "./backend";
import type { ScreenState } from "./screen";

jest.mock("../auth/commands/lock.command", () => ({ LockCommand: jest.fn() }));
jest.mock("../auth/commands/login.command", () => ({ LoginCommand: jest.fn() }));
jest.mock("../key-management/commands/unlock.command", () => ({ UnlockCommand: jest.fn() }));
jest.mock("../platform/commands/config.command", () => ({ ConfigCommand: jest.fn() }));

function fixture(activeAccount: { id: string } | null = { id: "test" }) {
  const sync = jest.fn().mockResolvedValue(true);
  const logout = jest.fn().mockResolvedValue(undefined);
  const status = jest.fn().mockResolvedValue(AuthenticationStatus.Unlocked);
  const services = {
    authService: { getAuthStatus: status },
    accountService: { activeAccount$: of(activeAccount) },
    logoutService: { logout },
    environmentService: { environment$: of({ getUrls: () => ({ base: "https://fixture.test" }) }) },
    syncService: { fullSync: sync, getLastSync: jest.fn() },
    stateProvider: { getUser: () => ({ state$: of({}) }) },
  } as unknown as ServiceContainer;
  const screen = jest.fn<Promise<ScreenState>, []>().mockResolvedValue("unlocked");
  return { backend: new Backend(services, null, null, screen), screen, sync, status, logout };
}

describe("account cleanup", () => {
  it("logs out the active account and resets session timing", async () => {
    const { backend, status, logout } = fixture();
    status
      .mockResolvedValueOnce(AuthenticationStatus.Unlocked)
      .mockResolvedValue(AuthenticationStatus.LoggedOut);
    backend.restoreSessionState({ unlocked_at: Date.now(), accessed_at: Date.now() });
    backend.setPolicy({ idle_ms: 60_000, max_ms: null });
    await expect(backend.dispatch({ operation: "logout" })).resolves.toMatchObject({
      status: "unauthenticated",
      expires_at: null,
    });
    expect(logout).toHaveBeenCalledWith("test", "userInitiated");
  });

  it("keeps logout idempotent when no account is active", async () => {
    const { backend, status, logout } = fixture(null);
    status.mockResolvedValue(AuthenticationStatus.LoggedOut);
    await expect(backend.dispatch({ operation: "logout" })).resolves.toMatchObject({
      status: "unauthenticated",
    });
    expect(logout).not.toHaveBeenCalled();
  });

  it.each([null, { id: "partial" }])(
    "only cleans up an established account after failed login (%j)",
    async (account) => {
      const { backend, status, logout } = fixture(account);
      status.mockResolvedValue(AuthenticationStatus.LoggedOut);
      jest.mocked(LoginCommand).mockImplementationOnce(
        () =>
          ({
            run: jest.fn().mockResolvedValue({ success: false }),
          }) as unknown as LoginCommand,
      );
      await expect(
        backend.dispatch({
          operation: "login",
          args: { email: "fixture@example.test", password: "fixture" },
        }),
      ).rejects.toMatchObject({ code: "LOGIN_FAILED" });
      if (account) {
        expect(logout).toHaveBeenCalledWith(account.id, "loginFailed");
      } else {
        expect(logout).not.toHaveBeenCalled();
      }
    },
  );
});

describe("screen-locked vault requests", () => {
  it("blocks a warm vault while locked, then resumes on screen unlock", async () => {
    const { backend, screen, sync } = fixture();
    screen.mockResolvedValue("locked");
    await expect(backend.dispatch({ operation: "status" })).resolves.toMatchObject({
      status: "locked",
      lock_reason: "screen_locked",
    });
    await expect(backend.dispatch({ operation: "get" })).rejects.toMatchObject({
      code: "SCREEN_LOCKED",
    });
    expect(sync).not.toHaveBeenCalled();

    screen.mockResolvedValue("unlocked");
    await expect(backend.dispatch({ operation: "list" })).resolves.toEqual([]);
  });

  it("withholds results if the screen locks during a request", async () => {
    const { backend, screen, sync } = fixture();
    screen
      .mockResolvedValueOnce("unlocked")
      .mockResolvedValueOnce("unlocked")
      .mockResolvedValue("locked");
    await expect(backend.dispatch({ operation: "list" })).rejects.toMatchObject({
      code: "SCREEN_LOCKED",
    });
    expect(sync).toHaveBeenCalled();
  });

  it("still requires vault unlock after a manual lock", async () => {
    const { backend, status } = fixture();
    status.mockResolvedValue(AuthenticationStatus.Locked);
    await expect(backend.dispatch({ operation: "get" })).rejects.toMatchObject({
      code: "VAULT_LOCKED",
    });
  });
});

describe("session policy reporting", () => {
  it("restores persisted timestamps for expires_at and max lifetime across idle touches", async () => {
    const { backend } = fixture();
    const now = Date.now();
    backend.restoreSessionState({ unlocked_at: now - 20_000, accessed_at: now - 1000 });
    backend.setPolicy({ idle_ms: 10_000, max_ms: 25_000 });
    await expect(backend.dispatch({ operation: "status" })).resolves.toMatchObject({
      expires_at: new Date(now + 5000).toISOString(),
    });
    await backend.dispatch({ operation: "list" });
    await expect(backend.dispatch({ operation: "status" })).resolves.toMatchObject({
      expires_at: new Date(now + 5000).toISOString(),
    });
  });

  it.each(["idle", "max"])(
    "enforces restored %s expiry, including time spent initializing services",
    async (limit) => {
      const { backend } = fixture();
      const now = Date.now();
      const run = jest.fn().mockResolvedValue(undefined);
      jest.mocked(LockCommand).mockImplementation(() => ({ run }) as unknown as LockCommand);
      backend.restoreSessionState({ unlocked_at: now - 20_000, accessed_at: now - 10_000 });
      backend.setPolicy(
        limit === "idle" ? { idle_ms: 5000, max_ms: null } : { idle_ms: null, max_ms: 15_000 },
      );
      process.env.BW_SESSION = "not-forwarded";
      await backend.dispatch({ operation: "status" });
      expect(run).toHaveBeenCalledTimes(1);
      expect(process.env.BW_SESSION).toBeUndefined();
    },
  );

  it("reports the policy that was set, not the constructor defaults", async () => {
    const { backend } = fixture();
    backend.setPolicy({ idle_ms: 1_800_000, max_ms: 43_200_000 });
    await expect(backend.dispatch({ operation: "status" })).resolves.toMatchObject({
      session_policy: { idle_ms: 1_800_000, max_ms: 43_200_000 },
    });
  });

  it("reports no limits when none are configured", async () => {
    const { backend } = fixture();
    backend.setPolicy({ idle_ms: null, max_ms: null });
    await expect(backend.dispatch({ operation: "status" })).resolves.toMatchObject({
      session_policy: { idle_ms: null, max_ms: null },
      expires_at: null,
    });
  });
});
