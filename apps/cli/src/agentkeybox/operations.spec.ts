import { Writable } from "node:stream";

import { AuditRecord } from "./audit";
import { runCommand, serialized } from "./operations";
import { AkbError } from "./protocol";
import * as run from "./run";

describe("serialized", () => {
  it("never overlaps two operations, and keeps going after a failure", async () => {
    const log: string[] = [];
    let active = 0;
    const slow = serialized(async (operation) => {
      active++;
      log.push(`start ${operation} (${active} active)`);
      await new Promise((resolve) => setTimeout(resolve, 10));
      active--;
      if (operation === "bad") {
        throw new Error("failed");
      }
      return operation;
    });
    const results = await Promise.allSettled([slow("a"), slow("bad"), slow("c")]);
    expect(results.map((r) => r.status)).toEqual(["fulfilled", "rejected", "fulfilled"]);
    expect(log).toEqual(["start a (1 active)", "start bad (1 active)", "start c (1 active)"]);
  });
});

describe("runCommand", () => {
  const specs = [{ name: "TOKEN", ref: "ref:github/ci", field: "password" }];
  const node = process.execPath;

  it("resolves first, injects the values and records the run", async () => {
    const records: AuditRecord[] = [];
    const perform = jest.fn().mockResolvedValue({ values: { TOKEN: "abc123xyz" } });
    const out: string[] = [];
    const code = await runCommand(
      perform,
      (record) => records.push(record),
      () => {},
      [node, "-e", "console.log(process.env.TOKEN); process.exit(4)"],
      specs,
      {
        out: new Writable({
          write(chunk: Buffer, _e: string, done: () => void) {
            out.push(chunk.toString());
            done();
          },
        }),
        err: process.stderr,
      },
      { stdin: "ignore" },
    );
    expect(code).toEqual({ exit_code: 4, child_exit_code: 4, started: true, timed_out: false });
    expect(perform).toHaveBeenCalledWith("resolve", { specs: JSON.stringify(specs) }, undefined);
    expect(out.join("")).toBe("[REDACTED:TOKEN]\n");
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({ op: "run", outcome: "ok", exit_code: 4 });
    expect(records[0].command).toMatch(/^node(\.exe)?$/i);
    expect(JSON.stringify(records)).not.toContain("abc123xyz");
  });

  it("starts nothing when a reference does not resolve", async () => {
    const perform = jest.fn().mockRejectedValue(new AkbError("NOT_FOUND", "Account not found.", 5));
    const audit = jest.fn();
    await expect(
      runCommand(perform, audit, () => {}, [node, "-e", "1"], specs),
    ).rejects.toMatchObject({ code: "NOT_FOUND", startFailure: { started: false } });
    expect(audit).not.toHaveBeenCalled();
  });

  it("keeps binding details when a specific credential cannot be resolved", async () => {
    const startFailure = { env_index: 0, env_name: "TOKEN", started: false } as const;
    const error = new AkbError("NOT_FOUND", "Account not found.", 5, startFailure);
    const perform = jest.fn().mockRejectedValue(error);
    await expect(runCommand(perform, jest.fn(), () => {}, [node], specs)).rejects.toMatchObject({
      code: "NOT_FOUND",
      exitCode: 5,
      startFailure,
    });
  });

  it("times out a queued run without resolving its secrets later", async () => {
    let finish: () => void;
    const busy = new Promise<void>((resolve) => (finish = resolve));
    const lookup = jest.fn().mockReturnValueOnce(busy);
    const perform = serialized(lookup);
    const first = perform("status");

    await expect(
      runCommand(perform, jest.fn(), () => {}, [node, "-e", "process.exit(99)"], specs, undefined, {
        timeoutMs: 25,
      }),
    ).resolves.toEqual({
      exit_code: run.TIMEOUT_EXIT_CODE,
      started: false,
      timed_out: true,
      child_exit_code: null,
    });
    finish();
    await first;
    await perform("status");
    expect(lookup.mock.calls.map(([operation]) => operation)).toEqual(["status", "status"]);
  });

  it("aborts active resolution and keeps later requests queued until cleanup finishes", async () => {
    let finish: () => void;
    const cleanup = new Promise<void>((resolve) => (finish = resolve));
    const resolve = jest.fn(async (_operation, _args, signal?: AbortSignal) => {
      if (signal) {
        await cleanup;
      }
      return { values: { TOKEN: "fixture" } };
    });
    const perform = serialized(resolve);
    const audit = jest.fn();
    await expect(
      runCommand(perform, audit, () => {}, [node, "-e", "process.exit(99)"], specs, undefined, {
        timeoutMs: 25,
      }),
    ).resolves.toEqual({
      exit_code: run.TIMEOUT_EXIT_CODE,
      started: false,
      timed_out: true,
      child_exit_code: null,
    });
    const later = perform("status");
    expect(resolve.mock.calls).toHaveLength(1);
    expect(resolve.mock.calls[0][2]?.aborted).toBe(true);
    finish();
    await later;
    expect(resolve.mock.calls.map(([operation]) => operation)).toEqual(["resolve", "status"]);
    expect(audit).not.toHaveBeenCalled();
  });

  it("passes the remaining request time to the child process", async () => {
    const timeoutMs = 10_000;
    const resolve = async () => {
      await new Promise((finish) => setTimeout(finish, 30));
      return { values: { TOKEN: "fixture" } };
    };
    const spawn = jest
      .spyOn(run, "runWithSecrets")
      .mockResolvedValue({ exit_code: 0, child_exit_code: 0, started: true, timed_out: false });
    try {
      await expect(
        runCommand(resolve, jest.fn(), () => {}, [node], specs, undefined, { timeoutMs }),
      ).resolves.toEqual({ exit_code: 0, child_exit_code: 0, started: true, timed_out: false });
      const childTimeout = spawn.mock.calls[0][3]?.timeoutMs;
      expect(childTimeout).toBeGreaterThan(0);
      expect(childTimeout).toBeLessThanOrEqual(timeoutMs - 20);
    } finally {
      spawn.mockRestore();
    }
  });

  it("records a command that could not start, and warns when the record fails", async () => {
    const perform = jest.fn().mockResolvedValue({ values: { TOKEN: "abc123xyz" } });
    const audit = jest.fn().mockImplementation(() => {
      throw new Error("disk full");
    });
    const warn = jest.fn();
    await expect(
      runCommand(perform, audit, warn, ["definitely-not-a-command-akb"], specs),
    ).rejects.toMatchObject({ code: "RUN_FAILED" });
    expect(audit).toHaveBeenCalledWith(
      expect.objectContaining({ outcome: "error", code: "RUN_FAILED" }),
    );
    expect(warn).toHaveBeenCalledWith(expect.stringContaining("audit log"));
  });
});
