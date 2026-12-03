import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  lockedUseDeadline,
  lockedUseMinutes,
  readLockedUse,
  revokeLockedUse,
  saveLockedUse,
} from "./locked-use";
import { runNativeHelper } from "./native-helper";
import { startSessionState } from "./session-state";

jest.mock("./native-helper");

let dir: string;
let start: number;
const key = Buffer.alloc(64, 7).toString("base64");
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "akb-locked-use-"));
  start = Date.now() - 100;
  startSessionState(dir, start);
  jest.mocked(runNativeHelper).mockReset().mockResolvedValue({ status: 0, stdout: "" });
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

it.each([undefined, "0", "1441", "-1", "1.5", "1e2", "never", " Infinity", " 1440"])(
  "rejects invalid duration %s",
  (value) => expect(() => lockedUseMinutes(value)).toThrow("1 to 1440"),
);

it("expires exactly at the deadline, and does not bind to a replacement session", async () => {
  const deadline = await saveLockedUse(dir, 1440, key, start);
  expect(deadline - start).toBe(86_400_000);
  expect(lockedUseDeadline(dir, start - 1)).toBeUndefined();
  expect(lockedUseDeadline(dir, deadline - 1)).toBe(deadline);
  expect(lockedUseDeadline(dir, deadline)).toBeUndefined();
  startSessionState(dir, start + 1);
  await expect(readLockedUse(dir)).resolves.toBeUndefined();
  expect(runNativeHelper).toHaveBeenCalledTimes(1);
});

it("never restores a native key based only on stale, malformed or out-of-range metadata", async () => {
  for (const metadata of [
    "",
    "{}",
    JSON.stringify({ unlocked_at: start, expires_at: start + 86_400_001 }),
  ]) {
    writeFileSync(join(dir, "locked-use.json"), metadata);
    await expect(readLockedUse(dir)).resolves.toBeUndefined();
  }
  expect(runNativeHelper).not.toHaveBeenCalled();
});

it("withholds keys returned with a nonzero helper status", async () => {
  await saveLockedUse(dir, 60, key, start);
  jest.mocked(runNativeHelper).mockResolvedValueOnce({ status: 5, stdout: key });
  await expect(readLockedUse(dir)).rejects.toMatchObject({ code: "SCREEN_STATE_UNAVAILABLE" });
});

it("disables the grant even if native revocation fails and retries cleanup later", async () => {
  await saveLockedUse(dir, 60, key, start);
  jest.mocked(runNativeHelper).mockResolvedValueOnce({ status: 70, stdout: "" });
  await expect(revokeLockedUse(dir)).rejects.toMatchObject({
    code: "LOCKED_USE_STORE_UNAVAILABLE",
  });
  await expect(readLockedUse(dir)).resolves.toBeUndefined();
  expect(runNativeHelper).toHaveBeenCalledTimes(2);
  await revokeLockedUse(dir);
  expect(runNativeHelper).toHaveBeenLastCalledWith(
    ["remove-locked", expect.any(String)],
    undefined,
  );
  expect(runNativeHelper).toHaveBeenCalledTimes(3);
});
