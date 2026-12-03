import { type LinuxObservation, observeLinuxSession, readBootId, readBoottimeUs } from "./linux-logind";
import { linuxLease, linuxLockedUseSupported } from "./linux-locked-use";
import { LOCKED_USE_SERVICE, secretServiceAvailable, secretServiceItem } from "./linux-secret-service";

jest.mock("./linux-logind", () => {
  const actual = jest.requireActual("./linux-logind");
  return {
    ...actual,
    observeLinuxSession: jest.fn(),
    readBootId: jest.fn(),
    readBoottimeUs: jest.fn(),
  };
});
jest.mock("./linux-secret-service", () => ({
  LOCKED_USE_SERVICE: "dev.agentkeybox.locked-use.v1",
  secretServiceAvailable: jest.fn(),
  secretServiceItem: jest.fn(),
}));

const account = "ab".repeat(32);
const key = Buffer.alloc(64, 7).toString("base64");
const boot = "0e0a396a-150c-4615-9fff-7699a48eb952";
const start = 10_000_000_000;
const binding = { uid: 1000, sessionId: "3", startedUs: 5_000_000 };

function local(locked: boolean, extra?: Partial<Extract<LinuxObservation, { kind: "graphical" }>>): LinuxObservation {
  return { kind: "graphical", remote: false, foreground: true, locked, binding, ...extra };
}

beforeEach(() => {
  jest.mocked(observeLinuxSession).mockReset().mockResolvedValue(local(false));
  jest.mocked(readBootId).mockReset().mockReturnValue(boot);
  jest.mocked(readBoottimeUs).mockReset().mockReturnValue(start);
  jest.mocked(secretServiceAvailable).mockReset().mockReturnValue(true);
  jest.mocked(secretServiceItem).mockReset().mockResolvedValue(undefined);
});

it("stores a boot-and-session lease only while the local session is unlocked", async () => {
  let stored: string | undefined;
  jest.mocked(secretServiceItem).mockImplementation(async (_service, _account, operation, secret) => {
    if (operation === "save") {
      stored = secret;
    }
    return operation === "read" ? stored : undefined;
  });
  await linuxLease(account, "save", `0001\n${key}`);
  expect(JSON.parse(stored ?? "")).toMatchObject({
    v: 1,
    boot,
    uid: 1000,
    sid: "3",
    started: 5_000_000,
    start,
    end: start + 60_000_000,
    key,
  });
  expect(secretServiceItem).toHaveBeenCalledWith(
    LOCKED_USE_SERVICE,
    account,
    "save",
    stored,
    `AgentKeybox locked-use ${account}`,
    expect.any(Function),
  );

  jest.mocked(observeLinuxSession).mockResolvedValue(local(true));
  await expect(linuxLease(account, "read")).resolves.toBe(key);
});

it("refuses to grant from a locked, remote, or non-graphical session", async () => {
  jest.mocked(observeLinuxSession).mockResolvedValue(local(true));
  await expect(linuxLease(account, "save", `0001\n${key}`)).rejects.toMatchObject({
    code: "SCREEN_LOCKED",
  });
  jest.mocked(observeLinuxSession).mockResolvedValue({ kind: "ignored" });
  await expect(linuxLease(account, "save", `0001\n${key}`)).rejects.toMatchObject({
    code: "SCREEN_STATE_UNAVAILABLE",
  });
  expect(secretServiceItem).not.toHaveBeenCalled();
});

it("drops a lease whose login or clock no longer matches", async () => {
  const body = JSON.stringify({
    v: 1,
    boot,
    uid: 1000,
    sid: "3",
    started: 5_000_000,
    start,
    end: start + 60_000_000,
    key,
  });
  jest.mocked(secretServiceItem).mockResolvedValue(body);
  jest.mocked(observeLinuxSession).mockResolvedValue(local(true));
  jest.mocked(readBoottimeUs).mockReturnValue(start + 60_000_000);
  await expect(linuxLease(account, "read")).resolves.toBeUndefined();

  jest.mocked(readBoottimeUs).mockReturnValue(start + 1_000);
  jest.mocked(readBootId).mockReturnValue("11111111-1111-1111-1111-111111111111");
  await expect(linuxLease(account, "read")).resolves.toBeUndefined();

  jest.mocked(readBootId).mockReturnValue(boot);
  jest.mocked(secretServiceItem).mockResolvedValue(`${body}\n`);
  await expect(linuxLease(account, "read")).resolves.toBeUndefined();
});

it("does not return a key when the session changes after the secret is read", async () => {
  const body = JSON.stringify({
    v: 1,
    boot,
    uid: 1000,
    sid: "3",
    started: 5_000_000,
    start,
    end: start + 60_000_000,
    key,
  });
  jest.mocked(secretServiceItem).mockResolvedValue(body);
  jest
    .mocked(observeLinuxSession)
    .mockResolvedValueOnce(local(true))
    .mockResolvedValueOnce(local(true, { binding: { ...binding, sessionId: "4" } }));
  await expect(linuxLease(account, "read")).rejects.toMatchObject({
    code: "SCREEN_STATE_UNAVAILABLE",
  });
});

it("removes a lease that was stored if the desktop locks before the write is confirmed", async () => {
  jest
    .mocked(observeLinuxSession)
    .mockResolvedValueOnce(local(false))
    .mockResolvedValueOnce(local(false))
    .mockResolvedValueOnce(local(true));
  await expect(linuxLease(account, "save", `0060\n${key}`)).rejects.toMatchObject({
    code: "SCREEN_LOCKED",
  });
  expect(secretServiceItem).toHaveBeenCalledWith(
    LOCKED_USE_SERVICE,
    account,
    "remove",
    undefined,
    undefined,
    expect.any(Function),
  );
});

it("is available only for a local graphical session that can reach Secret Service", async () => {
  await expect(linuxLockedUseSupported()).resolves.toBe(true);
  jest.mocked(observeLinuxSession).mockResolvedValue(local(false, { remote: true }));
  await expect(linuxLockedUseSupported()).resolves.toBe(false);
  jest.mocked(secretServiceAvailable).mockReturnValue(false);
  jest.mocked(observeLinuxSession).mockResolvedValue(local(false));
  await expect(linuxLockedUseSupported()).resolves.toBe(false);
});

it("lets auth lock finish on a host that has no Secret Service", async () => {
  jest.mocked(secretServiceAvailable).mockReturnValue(false);
  await expect(linuxLease(account, "remove")).resolves.toBeUndefined();
  expect(secretServiceItem).not.toHaveBeenCalled();
});
