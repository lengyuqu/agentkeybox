import { execFile, spawn } from "node:child_process";
import { constants } from "node:os";
import { join } from "node:path";
import type { Writable } from "node:stream";

import { AkbError, beforeRunFailure } from "./protocol";
import { Redactor } from "./redact";

export interface RunSinks {
  out: Writable;
  err: Writable;
}

// Variables AKB sets for its own vault access. A child process has no use for them.
const INTERNAL_ENVIRONMENT = ["BW_SESSION", "BW_NOINTERACTION", "BW_QUIET"];

export interface RunOptions {
  /** The default passes the caller's standard input through. A service must not. */
  stdin?: "inherit" | "ignore";
  cwd?: string;
  /** Stop the command after this long. It then reports exit code 124. */
  timeoutMs?: number;
}

export interface RunOutcome {
  exit_code: number;
  child_exit_code: number | null;
  started: boolean;
  timed_out: boolean;
}

/** What the timeout reports, as GNU timeout does. */
export const TIMEOUT_EXIT_CODE = 124;
/** Give a timed-out POSIX process tree a chance to stop before sending SIGKILL. */
const TERM_GRACE_MS = 2000;
/** Bound output draining, including pipes held by descendants outside our group. */
const OUTPUT_GRACE_MS = 2000;

/**
 * Run `command` with `secrets` in its environment and forward its output with the secret
 * values redacted. Resolves with the exit code to report. The command is started directly,
 * never through a shell, so nothing in its arguments is interpreted or expanded.
 */
export function runWithSecrets(
  command: string[],
  secrets: Record<string, string>,
  sinks: RunSinks = { out: process.stdout, err: process.stderr },
  options: RunOptions = {},
): Promise<RunOutcome> {
  const env = Object.assign(Object.create(null) as NodeJS.ProcessEnv, process.env);
  for (const name of INTERNAL_ENVIRONMENT) {
    delete env[name];
  }
  Object.assign(env, secrets);

  return new Promise((resolve, reject) => {
    // Only timed runs need a new POSIX session/group. In particular, ordinary interactive
    // commands must retain their terminal's process group and stdin behavior.
    const ownGroup = process.platform !== "win32" && options.timeoutMs !== undefined;
    const start = () =>
      spawn(command[0], command.slice(1), {
        env,
        shell: false,
        cwd: options.cwd,
        windowsHide: true,
        detached: ownGroup,
        // stdin stays attached for commands that read it; output goes through the filter.
        stdio: [options.stdin ?? "inherit", "pipe", "pipe"],
      });
    let child: ReturnType<typeof start>;
    try {
      child = start();
    } catch (error) {
      reject(beforeRunFailure(error));
      return;
    }
    let timedOut = false;
    let closed = false;
    let terminationComplete = false;
    let settled = false;
    let exitCode: number | null = null;
    let exitSignal: NodeJS.Signals | null = null;
    let timer: NodeJS.Timeout | undefined;
    let escalation: NodeJS.Timeout | undefined;
    let cutoff: NodeJS.Timeout | undefined;
    let treeKiller: ReturnType<typeof execFile> | undefined;

    const signalTree = (signal: NodeJS.Signals) => {
      const pid = child.pid;
      // Never signal PID 0 (the caller's group), an absent PID, or the caller itself.
      if (pid === undefined || pid <= 0 || pid === process.pid) {
        return;
      }
      if (ownGroup) {
        try {
          process.kill(-pid, signal);
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ESRCH") {
            child.kill(signal);
          }
        }
      } else if (child.exitCode === null && child.signalCode === null) {
        child.kill(signal);
      }
    };

    const streams: [NodeJS.ReadableStream, Writable][] = [
      [child.stdout, sinks.out],
      [child.stderr, sinks.err],
    ];
    const redactors = streams.map(([source, sink]) => {
      const redactor = new Redactor(secrets);
      const resume = () => source.resume();
      const write = (chunk: Buffer) => {
        // Respect backpressure so a chatty command cannot grow memory without bound.
        if (!sink.write(redactor.write(chunk))) {
          source.pause();
          sink.once("drain", resume);
        }
      };
      source.on("data", write);
      return { redactor, sink, source, write, resume };
    });

    const forward = (signal: NodeJS.Signals) => () => signalTree(signal);
    const handlers = (["SIGINT", "SIGTERM", "SIGHUP"] as const).map(
      (signal) => [signal, forward(signal)] as const,
    );
    handlers.forEach(([signal, handler]) => process.on(signal, handler));
    const cleanup = () => {
      settled = true;
      handlers.forEach(([signal, handler]) => process.off(signal, handler));
      clearTimeout(timer);
      clearTimeout(escalation);
      clearTimeout(cutoff);
      treeKiller?.kill();
      for (const { source, sink, write, resume } of redactors) {
        source.off("data", write);
        sink.off("drain", resume);
      }
    };
    const finish = () => {
      // Even if the leader exits on TERM, descendants may ignore it and close their
      // pipes. Do not cancel escalation until the entire group has received KILL.
      if (settled || !closed || (timedOut && !terminationComplete)) {
        return;
      }
      cleanup();
      for (const { redactor, sink } of redactors) {
        sink.write(redactor.end());
      }
      resolve({
        exit_code: timedOut
          ? TIMEOUT_EXIT_CODE
          : (exitCode ?? 128 + (exitSignal ? (constants.signals[exitSignal] ?? 1) : 1)),
        child_exit_code: exitCode,
        timed_out: timedOut,
        started: true,
      });
    };
    const afterKill = () => {
      if (settled) {
        return;
      }
      terminationComplete = true;
      // Paused streams and descendants that deliberately leave the group must not
      // keep "close" (and hence the caller) waiting forever.
      cutoff = setTimeout(() => {
        child.stdout.destroy();
        child.stderr.destroy();
      }, OUTPUT_GRACE_MS);
      finish();
    };
    if (options.timeoutMs !== undefined) {
      timer = setTimeout(() => {
        timedOut = true;
        if (process.platform === "win32") {
          // Windows has no catchable SIGTERM equivalent. Kill the tree atomically
          // with taskkill BEFORE killing the leader, or its descendants can be lost.
          // Use the OS executable, not PATH lookup or a command shell.
          const pid = child.pid;
          if (
            pid !== undefined &&
            pid > 0 &&
            pid !== process.pid &&
            child.exitCode === null &&
            child.signalCode === null
          ) {
            treeKiller = execFile(
              join(process.env.SystemRoot ?? "C:\\Windows", "System32", "taskkill.exe"),
              ["/PID", String(pid), "/T", "/F"],
              { windowsHide: true, timeout: TERM_GRACE_MS },
              () => {
                treeKiller = undefined;
                signalTree("SIGKILL"); // Fallback if taskkill is unavailable or denied.
                afterKill();
              },
            );
          } else {
            afterKill();
          }
        } else {
          signalTree("SIGTERM");
          escalation = setTimeout(() => {
            signalTree("SIGKILL");
            afterKill();
          }, TERM_GRACE_MS);
        }
      }, options.timeoutMs);
    }

    child.once("error", (error: NodeJS.ErrnoException) => {
      cleanup();
      child.stdout.destroy();
      child.stderr.destroy();
      // Only the error code is reported: the message can contain the command line.
      reject(
        new AkbError(
          "RUN_FAILED",
          error.code === "ENOENT"
            ? options.cwd
              ? "Command or working directory not found."
              : "Command not found."
            : error.code === "EINVAL"
              ? "Command cannot be started directly; on Windows run scripts through their interpreter."
              : "Could not start the command.",
          9,
          child.pid === undefined ? { started: false } : undefined,
        ),
      );
    });
    // "close" fires after both output streams have ended, so nothing is left unread.
    child.once("close", (code, signal) => {
      closed = true;
      exitCode = code;
      exitSignal = signal;
      finish();
    });
  });
}
