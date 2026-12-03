import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";

it("uses the installed CLI's version and command help from an unrelated project", () => {
  const skill = readFileSync(resolve(__dirname, "../../../../skills/agentkeybox/SKILL.md"), "utf8");
  const windows = process.platform === "win32";
  const language = windows ? "powershell" : "sh";
  const snippet = skill.split("```" + language + "\n")[1].split("```")[0];
  const root = mkdtempSync(join(tmpdir(), "akb entrypoint "));
  const bin = join(root, "installed");
  const cwd = join(root, "project");
  try {
    mkdirSync(bin);
    mkdirSync(cwd);
    const shim = windows ? "akb.cmd" : "akb";
    writeFileSync(
      join(bin, shim),
      windows ? "@echo off\r\necho PATH %*\r\n" : '#!/bin/sh\necho "PATH $*"\n',
      { mode: 0o700 },
    );
    // Give Windows two distinct executable matches even on hosts with no AKB installed.
    const fallback = join(root, "second-install");
    mkdirSync(fallback);
    if (windows) {
      // Only the first match is executed; the second file just makes discovery return an array.
      writeFileSync(join(fallback, "akb.exe"), "unused executable candidate");
    }
    const output = execFileSync(
      windows ? "powershell.exe" : "/bin/sh",
      windows ? ["-NoProfile", "-Command", snippet] : ["-c", snippet],
      {
        cwd,
        env: { ...process.env, PATH: [bin, fallback, process.env.PATH].join(delimiter) },
        encoding: "utf8",
      },
    );
    expect(output.trim().split(/\r?\n/)).toEqual([
      join(bin, shim),
      "PATH --version",
      "PATH item set --help",
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
