import { execFile } from "node:child_process";

import { secretServiceSession } from "./linux-secret-service";

jest.mock("node:child_process", () => ({ execFile: jest.fn() }));

function result(status: number, stdout = "", stderr = "", killed = false) {
  jest.mocked(execFile).mockImplementation((...args: unknown[]) => {
    const callback = args[3] as (error: unknown, stdout: string, stderr: string) => void;
    callback(status ? { code: status, killed } : null, stdout, stderr);
    return { stdin: { on: jest.fn(), end: jest.fn() } } as never;
  });
}

it.each([1, 2, -1])(
  "fails closed for ambiguous/failed clear status %s without probing real storage",
  async (status) => {
    result(status, "", "localized diagnostic with private details");
    await expect(secretServiceSession("test", "remove")).rejects.toMatchObject({
      code: "CREDENTIAL_STORE_UNAVAILABLE",
    });
    expect(execFile).toHaveBeenLastCalledWith(
      "secret-tool",
      expect.arrayContaining(["clear"]),
      expect.any(Object),
      expect.any(Function),
    );
  },
);

it("accepts an ordinary clear no-match exit without a diagnostic", async () => {
  result(1);
  await expect(secretServiceSession("test", "remove")).resolves.toBeUndefined();
});

it("rejects a killed clear even if it reports exit 1 without stderr", async () => {
  result(1, "", "", true);
  await expect(secretServiceSession("test", "remove")).rejects.toMatchObject({
    code: "CREDENTIAL_STORE_UNAVAILABLE",
  });
});

it("does not mistake a diagnostic lookup failure for a missing session", async () => {
  result(1, "", "private diagnostic");
  await expect(secretServiceSession("test", "read")).rejects.toMatchObject({
    code: "CREDENTIAL_STORE_UNAVAILABLE",
  });
});

it("accepts acknowledged deletion", async () => {
  result(0);
  await expect(secretServiceSession("test", "remove")).resolves.toBeUndefined();
});

it("keeps lookup's missing-item contract separate from deletion", async () => {
  result(1);
  await expect(secretServiceSession("test", "read")).resolves.toBeUndefined();
});
