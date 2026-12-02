import * as childProcesses from "node:child_process";
import { execFileSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { constants } from "node:os";
import { win32 } from "node:path";
import { PassThrough, Writable } from "node:stream";

import {
  parseSecretSpec,
  parseSecretSpecs,
  parseSecretSpecsPayload,
  resolveSecrets,
} from "./protocol";
import { runWithSecrets, TIMEOUT_EXIT_CODE } from "./run";

function collector() {
  const chunks: Buffer[] = [];
  const stream = new Writable({
    write(chunk, _encoding, callback) {
      chunks.push(Buffer.from(chunk));
      callback();
    },
  });
  return { stream, text: () => Buffer.concat(chunks).toString("utf8") };
}

async function run(script: string, secrets: Record<string, string>) {
  const out = collector();
  const err = collector();
  const code = await runWithSecrets([process.execPath, "-e", script], secrets, {
    out: out.stream,
    err: err.stream,
  });
  return { code: code.exit_code, out: out.text(), err: err.text() };
}

describe("runWithSecrets", () => {
  const secret = "tok-9f2c1d7e8a";

  it("redacts a command that echoes the injected value", async () => {
    const result = await run("console.log('token=' + process.env.TOKEN)", { TOKEN: secret });
    expect(result.out).toBe("token=[REDACTED:TOKEN]\n");
    expect(result.out).not.toContain(secret);
  });

  it("proves the injected value is exact without printing it", async () => {
    const result = await run(
      `process.stdout.write(String(process.env.TOKEN === ${JSON.stringify(secret)}))`,
      { TOKEN: secret },
    );
    expect(result.out).toBe("true");
  });

  it("injects and redacts a variable named __proto__", async () => {
    const values = await resolveSecrets(
      [{ id: "one", login: { password: secret } }],
      parseSecretSpecs(["__proto__=id:one"]),
    );
    const result = await run("console.log(process.env['__proto__'])", values);
    expect(result).toEqual({ code: 0, out: "[REDACTED:__proto__]\n", err: "" });
  });

  it("redacts standard error as well", async () => {
    const result = await run("console.error('leak ' + process.env.TOKEN)", { TOKEN: secret });
    expect(result.err).toBe("leak [REDACTED:TOKEN]\n");
  });

  it("passes the command's exit code through", async () => {
    expect((await run("process.exit(7)", { TOKEN: secret })).code).toBe(7);
    expect((await run("process.exit(0)", { TOKEN: secret })).code).toBe(0);
  });

  it("does not hand AKB's internal variables to the command", async () => {
    process.env.BW_SESSION = "should-not-leak";
    try {
      const result = await run("process.stdout.write(String(process.env.BW_SESSION ?? 'unset'))", {
        TOKEN: secret,
      });
      expect(result.out).toBe("unset");
    } finally {
      delete process.env.BW_SESSION;
    }
  });

  it("does not interpret arguments through a shell", async () => {
    const out = collector();
    const err = collector();
    await runWithSecrets(
      [process.execPath, "-e", "console.log(process.argv[1])", "a && b; $X"],
      {},
      {
        out: out.stream,
        err: err.stream,
      },
    );
    expect(out.text()).toBe("a && b; $X\n");
  });

  it("reports a missing command without echoing it", async () => {
    await expect(
      runWithSecrets(["akb-command-that-does-not-exist-9f2c"], { TOKEN: secret }),
    ).rejects.toMatchObject({ code: "RUN_FAILED", exitCode: 9, message: "Command not found." });
  });

  it("keeps large output intact", async () => {
    const result = await run("process.stdout.write('x'.repeat(1_000_000))", { TOKEN: secret });
    expect(result.out).toHaveLength(1_000_000);
  });
});

describe("secret specifications", () => {
  it("defaults to the password field", () => {
    expect(parseSecretSpec("TOKEN=ref:github/ci")).toEqual({
      name: "TOKEN",
      ref: "ref:github/ci",
      field: "password",
    });
  });

  it("accepts built-in and custom fields after #", () => {
    expect(parseSecretSpec("U=id:abc#username").field).toBe("username");
    expect(parseSecretSpec("K=ref:ssh/prod#private_key").field).toBe("private_key");
    expect(parseSecretSpec("X=ref:db/prod#custom:api key")).toMatchObject({
      ref: "ref:db/prod",
      field: "custom:api key",
    });
  });

  it("keeps a # that is not followed by a field name as part of the reference", () => {
    expect(parseSecretSpec("X=ref:issue#42")).toMatchObject({
      ref: "ref:issue#42",
      field: "password",
    });
  });

  it.each(["id:one", "ref:team#east"])("preserves hashes inside a custom field for %s", (ref) => {
    expect(parseSecretSpec("TOKEN=" + ref + "#custom:api#production#password")).toEqual({
      name: "TOKEN",
      ref,
      field: "custom:api#production#password",
    });
  });

  it("rejects malformed specifications without echoing them", () => {
    for (const bad of ["", "NOEQUALS", "=ref:x", "1BAD=ref:x", "A-B=ref:x", "A=", "A B=ref:x"]) {
      expect(() => parseSecretSpec(bad)).toThrow("Use NAME=");
    }
    try {
      parseSecretSpec("secret-looking-value");
    } catch (error) {
      expect((error as Error).message).not.toContain("secret-looking-value");
    }
  });

  it("requires at least one and rejects duplicate names, ignoring case", () => {
    expect(() => parseSecretSpecs([])).toThrow("at least one");
    expect(() => parseSecretSpecs(["A=ref:x", "a=ref:y"])).toThrow("once");
  });

  it("validates specifications received over the service socket", () => {
    const good = JSON.stringify([{ name: "A", ref: "ref:x", field: "password" }]);
    expect(parseSecretSpecsPayload(good)).toEqual([{ name: "A", ref: "ref:x", field: "password" }]);
    expect(() => parseSecretSpecsPayload(undefined)).toThrow("Invalid secret");
    expect(() => parseSecretSpecsPayload("{}")).toThrow("Invalid secret");
    expect(() => parseSecretSpecsPayload("[]")).toThrow("at least one");
    expect(() =>
      parseSecretSpecsPayload(JSON.stringify([{ name: "A", ref: "ref:x", field: "everything" }])),
    ).toThrow("Invalid secret");
  });

  it("drops unexpected properties from socket payloads", () => {
    const payload = JSON.stringify([{ name: "A", ref: "ref:x", field: "password", extra: "y" }]);
    expect(parseSecretSpecsPayload(payload)[0]).toEqual({
      name: "A",
      ref: "ref:x",
      field: "password",
    });
  });
});

describe("runWithSecrets options", () => {
  it("distinguishes an immediate child exit 124 from an AKB timeout", async () => {
    await expect(
      runWithSecrets([process.execPath, "-e", "process.exit(124)"], {}, undefined, {
        timeoutMs: 5000,
      }),
    ).resolves.toEqual({
      exit_code: 124,
      child_exit_code: 124,
      started: true,
      timed_out: false,
    });
  });

  it("stops a command that outlives its timeout and reports 124", async () => {
    const out = collector();
    const started = Date.now();
    const code = await runWithSecrets(
      [process.execPath, "-e", "console.log('begin'); setInterval(() => {}, 1000)"],
      { TOKEN: "tok-9f2c1d7e8a" },
      { out: out.stream, err: collector().stream },
      { stdin: "ignore", timeoutMs: 700 },
    );
    expect(code).toMatchObject({ exit_code: TIMEOUT_EXIT_CODE, started: true, timed_out: true });
    expect(out.text()).toBe("begin\n");
    expect(Date.now() - started).toBeLessThan(10_000);
  });

  const posixIt = process.platform === "win32" ? it.skip : it;

  posixIt.each([false, true])(
    "kills a TERM-ignoring process tree (leader exits on TERM: %s), without leftovers",
    async (leaderExits) => {
      const out = collector();
      const descendant = `
        process.on('SIGTERM', () => {});
        process.send(process.pid);
        setTimeout(() => process.exit(99), 8000); // Safety net even when the runner regresses.
        setInterval(() => {}, 1000);
      `;
      const script = `
        const { spawn } = require('node:child_process');
        process.on('SIGTERM', () => { ${leaderExits ? "process.exit(0)" : ""} });
        const child = spawn(process.execPath, ['-e', ${JSON.stringify(descendant)}], {
          stdio: ['ignore', ${leaderExits ? "'ignore', 'ignore'" : "'inherit', 'inherit'"}, 'ipc']
        });
        child.on('message', pid => process.stdout.write(JSON.stringify([process.pid, pid]) + '\\n'));
        setTimeout(() => process.exit(99), 8000);
        setInterval(() => {}, 1000);
      `;
      const signals = ["SIGINT", "SIGTERM", "SIGHUP"] as const;
      const listeners = signals.map((signal) => process.listenerCount(signal));
      const started = Date.now();
      let pids: number[] = [];
      try {
        const code = await runWithSecrets(
          [process.execPath, "-e", script],
          {},
          { out: out.stream, err: collector().stream },
          { stdin: "ignore", timeoutMs: 900 },
        );
        pids = JSON.parse(out.text().trim());
        expect(code).toMatchObject({
          exit_code: TIMEOUT_EXIT_CODE,
          started: true,
          timed_out: true,
        });
        expect(Date.now() - started).toBeLessThan(8000);
        expect(pids).toHaveLength(2);
        // A killed orphan can briefly be a zombie until init reaps it on Linux.
        // It is no longer executing or holding resources/pipes in that state.
        const running = (pid: number) => {
          try {
            process.kill(pid, 0);
            const state = execFileSync("ps", ["-o", "stat=", "-p", String(pid)], {
              encoding: "utf8",
            });
            return !state.trim().startsWith("Z");
          } catch {
            return false;
          }
        };
        const deadline = Date.now() + 2000;
        while (pids.some(running) && Date.now() < deadline) {
          await new Promise((resolve) => setTimeout(resolve, 20));
        }
        expect(pids.filter(running)).toEqual([]);
        expect(signals.map((signal) => process.listenerCount(signal))).toEqual(listeners);
        expect(out.stream.listenerCount("drain")).toBe(0);
      } finally {
        // Also clean up when a regression causes an assertion to fail.
        if (pids.length === 0 && out.text().trim()) {
          pids = JSON.parse(out.text().trim());
        }
        for (const pid of pids) {
          if (Number.isInteger(pid) && pid > 0 && pid !== process.pid) {
            try {
              process.kill(pid, "SIGKILL");
            } catch {
              // Already reaped.
            }
          }
        }
      }
    },
    12_000,
  );

  posixIt("preserves non-timeout signal exit codes", async () => {
    for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"] as const) {
      const outcome = await run(`process.kill(process.pid, ${JSON.stringify(signal)})`, {});
      expect(outcome.code).toBe(128 + constants.signals[signal]);
    }
  });

  it("removes a pending backpressure listener when cutting off timed-out output", async () => {
    const out = new Writable({
      highWaterMark: 1,
      write(_chunk, _encoding, _done) {
        // Deliberately never drain.
      },
    });
    const code = await runWithSecrets(
      [process.execPath, "-e", "process.stdout.write('x'); setInterval(() => {}, 1000)"],
      {},
      { out, err: collector().stream },
      { stdin: "ignore", timeoutMs: 700 },
    );
    expect(code).toMatchObject({ exit_code: TIMEOUT_EXIT_CODE, started: true, timed_out: true });
    expect(out.listenerCount("drain")).toBe(0);
    out.destroy();
  }, 10_000);

  it.each([false, true])(
    "uses bounded Windows taskkill before killing the leader (taskkill fails: %s)",
    async (fails) => {
      const platform = Object.getOwnPropertyDescriptor(process, "platform");
      const child = Object.assign(new EventEmitter(), {
        pid: process.pid + 100_000,
        stdout: new PassThrough(),
        stderr: new PassThrough(),
        exitCode: null as number | null,
        signalCode: null as NodeJS.Signals | null,
        kill: jest.fn(),
      });
      const close = () => {
        child.signalCode = "SIGKILL";
        child.stdout.end();
        child.stderr.end();
        child.emit("close", null, "SIGKILL");
      };
      child.kill.mockImplementation(() => {
        close();
        return true;
      });
      const spawn = jest.spyOn(childProcesses, "spawn").mockReturnValue(child as never);
      const killer = { kill: jest.fn() };
      const taskkill = jest.spyOn(childProcesses, "execFile").mockImplementation(((
        ...args: unknown[]
      ) => {
        expect(child.kill).not.toHaveBeenCalled();
        const callback = args[3] as (error: Error | null) => void;
        setImmediate(() => {
          if (!fails) {
            close();
          }
          callback(fails ? new Error("taskkill unavailable") : null);
        });
        return killer;
      }) as unknown as typeof childProcesses.execFile);
      Object.defineProperty(process, "platform", { value: "win32" });
      try {
        const code = await runWithSecrets(
          ["program"],
          {},
          { out: collector().stream, err: collector().stream },
          { stdin: "ignore", timeoutMs: 1 },
        );
        expect(code).toMatchObject({
          exit_code: TIMEOUT_EXIT_CODE,
          started: true,
          timed_out: true,
        });
        expect(spawn).toHaveBeenCalledWith(
          "program",
          [],
          expect.objectContaining({ shell: false, detached: false }),
        );
        expect(taskkill).toHaveBeenCalledTimes(1);
        const [executable, args, options] = taskkill.mock.calls[0];
        expect(win32.isAbsolute(executable)).toBe(true);
        expect(executable).toMatch(/taskkill\.exe$/);
        expect(args).toEqual(["/PID", String(child.pid), "/T", "/F"]);
        expect(options).toEqual({ windowsHide: true, timeout: 2000 });
        expect(child.kill.mock.calls).toEqual(fails ? [["SIGKILL"]] : []);
        expect(killer.kill).not.toHaveBeenCalled();
      } finally {
        Object.defineProperty(process, "platform", platform!);
        spawn.mockRestore();
        taskkill.mockRestore();
      }
    },
  );

  it("gives the command no standard input when asked", async () => {
    const out = collector();
    const code = await runWithSecrets(
      [
        process.execPath,
        "-e",
        "process.stdin.on('data', () => {}).on('end', () => console.log('eof'))",
      ],
      {},
      { out: out.stream, err: collector().stream },
      { stdin: "ignore" },
    );
    expect(code).toEqual({ exit_code: 0, child_exit_code: 0, started: true, timed_out: false });
    expect(out.text()).toBe("eof\n");
  });
});
