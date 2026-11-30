import { spawn } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { transpileModule, ModuleKind } from "typescript";

import { AUDIT_FILE, fileAudit } from "./audit";

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "akb-audit-concurrency-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

it("releases its dedicated lock even when append fails", () => {
  mkdirSync(join(dir, AUDIT_FILE));
  expect(() => fileAudit(dir)({ op: "run", outcome: "ok" })).toThrow();
  expect(existsSync(join(dir, `${AUDIT_FILE}.lock`))).toBe(false);
});

it("recovers a stale lock left by a terminated writer", () => {
  const lock = join(dir, `${AUDIT_FILE}.lock`);
  mkdirSync(lock);
  const old = new Date(Date.now() - 120_000);
  utimesSync(lock, old, old);
  fileAudit(dir)({ op: "run", outcome: "ok" });
  expect(JSON.parse(readFileSync(join(dir, AUDIT_FILE), "utf8")).op).toBe("run");
  expect(existsSync(lock)).toBe(false);
});

async function untilFile(file: string) {
  const end = Date.now() + 5000;
  while (!existsSync(file)) {
    if (Date.now() >= end) {
      throw new Error("Child rendezvous timed out");
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

it.each([true, false])(
  "serializes process rotation/append (lock enabled: %s; disabled is the regression control)",
  async (locked) => {
    // Execute the real module in independent Node processes, not Jest's mocked module cache.
    const source = readFileSync(join(__dirname, "audit.ts"), "utf8");
    const compiled = transpileModule(
      locked
        ? source
        : source.replace("const release = lockAudit(file);", "const release = () => {};"),
      { compilerOptions: { module: ModuleKind.CommonJS } },
    ).outputText;
    const seed = JSON.stringify({ seed: "x".repeat(5 * 1024 * 1024) }) + "\n";
    writeFileSync(join(dir, AUDIT_FILE), seed);
    const childCode = `
    const fs = require('node:fs');
    const path = require('node:path');
    const dir = process.argv[1], id = process.argv[2];
    const target = path.join(dir, 'audit.log');
    if (id === 'a') {
      const original = fs.statSync;
      let paused = false;
      fs.statSync = function(file, ...args) {
        const stat = original.call(this, file, ...args);
        if (file === target && !paused) {
          paused = true;
          fs.writeFileSync(path.join(dir, 'ready-a'), '');
          const end = Date.now() + 5000;
          while (!fs.existsSync(path.join(dir, 'go-a'))) {
            if (Date.now() > end) throw new Error('barrier timeout');
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
          }
        }
        return stat;
      };
    }
    if (id === 'b') {
      const original = fs.mkdirSync;
      fs.mkdirSync = function(file, ...args) {
        if (file === target + '.lock') fs.writeFileSync(path.join(dir, 'ready-b'), '');
        return original.call(this, file, ...args);
      };
    }
    const module = { exports: {} };
    new Function('require', 'module', 'exports', ${JSON.stringify(compiled)})(require, module, module.exports);
    module.exports.fileAudit(dir)({ op: id, outcome: 'ok' });
    // Without a lock (the regression), let B finish before releasing A's stale stat.
    if (id === 'b') fs.writeFileSync(path.join(dir, 'ready-b'), '');
  `;
    const children: ReturnType<typeof spawn>[] = [];
    function start(id: string) {
      const child = spawn(process.execPath, ["-e", childCode, dir, id], {
        env: { ...process.env, AKB_AUDIT: "on" },
        stdio: ["ignore", "pipe", "pipe"],
      });
      children.push(child);
      let stderr = "";
      child.stderr?.on("data", (chunk) => {
        stderr += chunk;
      });
      return new Promise<void>((resolve, reject) => {
        child.on("error", reject);
        child.on("exit", (code) =>
          code === 0 ? resolve() : reject(new Error(stderr || `exit ${code}`)),
        );
      });
    }
    const a = start("a");
    // Attach rejection handlers immediately so a failed rendezvous does not leak rejection.
    const failures: unknown[] = [];
    const watchedA = a.catch((error) => {
      failures.push(error);
    });
    let watchedB: Promise<void> | undefined;
    try {
      await untilFile(join(dir, "ready-a"));
      watchedB = start("b").catch((error) => {
        failures.push(error);
      });
      await untilFile(join(dir, "ready-b"));
      writeFileSync(join(dir, "go-a"), "");
      await Promise.all([watchedA, watchedB]);
      expect(failures).toEqual([]);
      const backup = readFileSync(join(dir, `${AUDIT_FILE}.1`), "utf8");
      const records = readFileSync(join(dir, AUDIT_FILE), "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line));
      if (locked) {
        expect(backup).toBe(seed);
        expect(records.map((record) => record.op).sort()).toEqual(["a", "b"]);
      } else {
        // The same deterministic interleaving loses the original rotated log without locking.
        expect(JSON.parse(backup).op).toBe("b");
        expect(records.map((record) => record.op)).toEqual(["a"]);
      }
      expect(existsSync(join(dir, `${AUDIT_FILE}.lock`))).toBe(false);
    } finally {
      for (const child of children) {
        if (child.exitCode === null) {
          child.kill();
        }
      }
      await Promise.all([watchedA, watchedB]);
    }
  },
  15_000,
);
