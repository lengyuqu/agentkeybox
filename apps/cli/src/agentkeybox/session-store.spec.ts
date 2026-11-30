import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { secretServiceAvailable, secretServiceSession } from "./linux-secret-service";
import { runNativeHelper } from "./native-helper";
import { fileSession } from "./session-file";
import {
  removeStoredSession,
  sessionStore,
  sessionStoreIsWeak,
  storedSession,
} from "./session-store";

jest.mock("./linux-secret-service");
jest.mock("./native-helper");

const key = Buffer.alloc(64, 7).toString("base64");
let dir: string;
const platform = process.platform;
beforeEach(() => {
  jest.resetAllMocks();
  dir = mkdtempSync(join(tmpdir(), "akb-store-"));
});
afterEach(() => {
  Object.defineProperty(process, "platform", { value: platform });
  rmSync(dir, { recursive: true, force: true });
});

it.each(["darwin", "win32"])(
  "checks %s helper failures and revokes before attempting deletion",
  async (os) => {
    Object.defineProperty(process, "platform", { value: os });
    jest.mocked(runNativeHelper).mockResolvedValue({ status: 9, stdout: "" });
    await expect(removeStoredSession(dir)).rejects.toMatchObject({
      code: os === "win32" ? "CREDENTIAL_STORE_UNAVAILABLE" : "KEYCHAIN_UNAVAILABLE",
    });
    await expect(storedSession(dir, "read")).resolves.toBeUndefined();
    expect(runNativeHelper).toHaveBeenCalledTimes(1);
  },
);

it.each([
  [4, "SCREEN_LOCKED"],
  [5, "SCREEN_STATE_UNAVAILABLE"],
])("does not ignore helper screen status %s", async (status, code) => {
  Object.defineProperty(process, "platform", { value: "darwin" });
  jest.mocked(runNativeHelper).mockResolvedValue({ status: status as number, stdout: "" });
  await expect(removeStoredSession(dir)).rejects.toMatchObject({ code });
});

it("propagates Linux deletion errors, clears the fallback and never restores the revoked key", async () => {
  Object.defineProperty(process, "platform", { value: "linux" });
  fileSession(dir, "save", key);
  jest.mocked(secretServiceAvailable).mockReturnValue(true);
  jest.mocked(secretServiceSession).mockRejectedValue(new Error("cannot delete"));
  await expect(removeStoredSession(dir)).rejects.toThrow("cannot delete");
  expect(fileSession(dir, "read")).toBeUndefined();
  await expect(storedSession(dir, "read")).resolves.toBeUndefined();
  expect(secretServiceSession).toHaveBeenCalledTimes(1);
});

it("locks a headless file-only session and pins the next save to its store", async () => {
  Object.defineProperty(process, "platform", { value: "linux" });
  jest.mocked(secretServiceAvailable).mockReturnValue(false);
  await storedSession(dir, "save", key);
  await expect(removeStoredSession(dir)).resolves.toBeUndefined();
  await expect(storedSession(dir, "read")).resolves.toBeUndefined();
  await storedSession(dir, "save", key);
  jest.mocked(secretServiceAvailable).mockReturnValue(true);
  await expect(storedSession(dir, "read")).resolves.toBe(key);
  await removeStoredSession(dir);
  expect(secretServiceSession).not.toHaveBeenCalled();
});

it("pins legacy fallback reads and reports the actual store after the bus returns", async () => {
  Object.defineProperty(process, "platform", { value: "linux" });
  jest.mocked(secretServiceAvailable).mockReturnValue(false);
  fileSession(dir, "save", key);
  await expect(storedSession(dir, "read")).resolves.toBe(key);
  jest.mocked(secretServiceAvailable).mockReturnValue(true);
  await expect(storedSession(dir, "read")).resolves.toBe(key);
  expect(sessionStore(dir)).toBe("file");
  expect(sessionStoreIsWeak(dir)).toBe(true);
  expect(secretServiceSession).not.toHaveBeenCalled();
});

it("makes repeated keyring locks idempotent only after acknowledged cleanup", async () => {
  Object.defineProperty(process, "platform", { value: "linux" });
  jest.mocked(secretServiceAvailable).mockReturnValue(true);
  jest.mocked(secretServiceSession).mockResolvedValue(undefined);
  await storedSession(dir, "save", key);
  await removeStoredSession(dir);
  await removeStoredSession(dir);
  expect(secretServiceSession).toHaveBeenCalledTimes(2); // one save, one clear
});

it("retries ambiguous cleanup instead of mistaking local revocation for physical deletion", async () => {
  Object.defineProperty(process, "platform", { value: "linux" });
  jest.mocked(secretServiceAvailable).mockReturnValue(true);
  jest.mocked(secretServiceSession).mockRejectedValue(new Error("ambiguous clear"));
  await expect(removeStoredSession(dir)).rejects.toThrow("ambiguous clear");
  await expect(removeStoredSession(dir)).rejects.toThrow("ambiguous clear");
  expect(secretServiceSession).toHaveBeenCalledTimes(2);
});

it("reports unreachable historical keyrings without reviving their key after a store switch", async () => {
  Object.defineProperty(process, "platform", { value: "linux" });
  jest.mocked(secretServiceAvailable).mockReturnValue(true);
  jest.mocked(secretServiceSession).mockResolvedValue(undefined);
  await storedSession(dir, "save", key);
  jest.mocked(secretServiceAvailable).mockReturnValue(false);
  await expect(removeStoredSession(dir)).rejects.toMatchObject({
    code: "CREDENTIAL_STORE_UNAVAILABLE",
  });
  await expect(storedSession(dir, "read")).resolves.toBeUndefined();
  await storedSession(dir, "save", key);
  jest.mocked(secretServiceAvailable).mockReturnValue(true);
  await expect(storedSession(dir, "read")).resolves.toBe(key);
  expect(secretServiceSession).toHaveBeenCalledTimes(1);
});
