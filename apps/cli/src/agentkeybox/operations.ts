import { performance } from "node:perf_hooks";

import { AuditRecord, auditCommand, auditField, auditSelector, AuditSink } from "./audit";
import { runForegroundCommand } from "./one-shot";
import { AkbError, SecretSpec, VAULT_ACCESS } from "./protocol";
import { runWithSecrets, RunOptions, RunOutcome, RunSinks, TIMEOUT_EXIT_CODE } from "./run";
import { requireActiveScreen, screenState } from "./screen";

/** Perform one vault operation and return its data. Failures are thrown as AkbError. */
export type Perform = (
  operation: string,
  args?: Record<string, string>,
  signal?: AbortSignal,
) => Promise<unknown>;

export function performer(profile: string): Perform {
  return async (operation, args = {}, signal) => {
    const data = await runForegroundCommand(profile, { operation, args }, signal);
    if (VAULT_ACCESS.includes(operation)) {
      requireActiveScreen(await screenState());
    }
    signal?.throwIfAborted();
    return data;
  };
}

/**
 * Run operations one at a time. An operation keeps the session key in this process's
 * environment while it works, so two at once in one process would take it from each other.
 */
export function serialized(perform: Perform): Perform {
  let tail: Promise<unknown> = Promise.resolve();
  return (operation, args, signal) => {
    const result = tail.then(() => {
      signal?.throwIfAborted();
      return perform(operation, args, signal);
    });
    tail = result.catch(() => {});
    return result;
  };
}

/**
 * Resolve every secret, run the command with them, and record the run. The values stay inside
 * this call: they go to the child's environment and are removed from its output.
 */
export async function runCommand(
  perform: Perform,
  audit: AuditSink,
  warn: (message: string) => void,
  command: string[],
  specs: SecretSpec[],
  sinks?: RunSinks,
  options?: RunOptions,
): Promise<RunOutcome> {
  const timeoutMs = options?.timeoutMs;
  const deadline = timeoutMs === undefined ? Infinity : performance.now() + timeoutMs;
  const controller = timeoutMs === undefined ? undefined : new AbortController();
  const pending = perform(
    "resolve",
    { specs: JSON.stringify(specs) },
    controller?.signal,
  ) as Promise<{
    values: Record<string, string>;
  }>;
  let timer: NodeJS.Timeout | undefined;
  let data: Awaited<typeof pending> | undefined;
  try {
    if (controller) {
      // Reply when the deadline passes. The serialized queue still waits for the aborted
      // operation to release the profile and clear the process-wide session key.
      const expired = new Promise<undefined>((resolve) => {
        timer = setTimeout(
          () => {
            resolve(undefined);
            controller.abort();
          },
          Math.ceil(deadline - performance.now()),
        );
      });
      data = await Promise.race([pending, expired]);
    } else {
      data = await pending;
    }
  } catch (error) {
    if (performance.now() < deadline) {
      throw error;
    }
  } finally {
    clearTimeout(timer);
  }
  const remaining = deadline - performance.now();
  if (data === undefined || remaining <= 0) {
    controller?.abort();
    return { exit_code: TIMEOUT_EXIT_CODE, child_exit_code: null, timed_out: true, started: false };
  }
  const record = (entry: Partial<AuditRecord>) => {
    try {
      audit({
        op: "run",
        outcome: "ok",
        command: auditCommand(command[0]),
        targets: specs.map((spec) => ({
          env: spec.name,
          ref: auditSelector(spec.ref),
          field: auditField(spec.field),
        })),
        ...entry,
      });
    } catch {
      // The command has already run, so there is nothing left to withhold.
      warn("AKB: the run could not be recorded in the audit log.");
    }
  };
  let outcome: RunOutcome;
  try {
    const runOptions =
      timeoutMs === undefined ? options : { ...options, timeoutMs: Math.ceil(remaining) };
    outcome = await runWithSecrets(command, data.values, sinks, runOptions);
  } catch (error) {
    record({ outcome: "error", code: error instanceof AkbError ? error.code : "RUN_FAILED" });
    throw error;
  }
  record({ exit_code: outcome.exit_code });
  return outcome;
}
