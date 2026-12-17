import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as http from "node:http";
import * as path from "node:path";
import { setTimeout as delay } from "node:timers/promises";

import { AkbError } from "./protocol";

/**
 * Lifecycle for a proxy that outlives one command.
 *
 * `akb proxy start` writes a small state file (port, pid, routes) next to the profile so
 * that `status` and `stop` work from another terminal, and so `--detach` can hand control
 * back to the shell. The file holds no credential and no token.
 */
export interface ProxyState {
  version: 1;
  port: number;
  pid: number;
  routes: string[];
  started_at: string;
}

export const PROXY_STATE_FILE = "proxy-state.json";

export function loadProxyState(dir: string): ProxyState | undefined {
  let value: unknown;
  try {
    value = JSON.parse(fs.readFileSync(path.join(dir, PROXY_STATE_FILE), "utf8"));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return undefined;
    }
    return undefined;
  }
  const state = value as ProxyState;
  if (
    !state ||
    state.version !== 1 ||
    !Number.isSafeInteger(state.port) ||
    state.port <= 0 ||
    !Number.isSafeInteger(state.pid) ||
    !Array.isArray(state.routes) ||
    typeof state.started_at !== "string"
  ) {
    return undefined;
  }
  return state;
}

export function saveProxyState(dir: string, state: ProxyState) {
  const temp = path.join(dir, `.${PROXY_STATE_FILE}-${process.pid}.tmp`);
  try {
    fs.writeFileSync(temp, JSON.stringify(state) + "\n", { mode: 0o600, flag: "wx" });
    fs.renameSync(temp, path.join(dir, PROXY_STATE_FILE));
  } finally {
    fs.rmSync(temp, { force: true });
  }
}

export function clearProxyState(dir: string) {
  fs.rmSync(path.join(dir, PROXY_STATE_FILE), { force: true });
}

interface Probe {
  running: boolean;
  status?: number;
  routes?: string[];
}

/** One request to the proxy's own status endpoint; a refusal means it is not running. */
export function probeProxy(state: ProxyState, token: string, timeoutMs = 2000): Promise<Probe> {
  return new Promise((resolve) => {
    const request = http.request(
      {
        host: "127.0.0.1",
        port: state.port,
        path: "/__akb/status",
        method: "GET",
        headers: { "x-akb-token": token },
        timeout: timeoutMs,
      },
      (response) => {
        let body = "";
        response.setEncoding("utf8");
        response.on("data", (chunk) => (body += chunk));
        response.on("end", () => {
          let routes: string[] | undefined;
          try {
            routes = JSON.parse(body)?.data?.routes;
          } catch {
            routes = undefined;
          }
          resolve({
            running: response.statusCode === 200,
            status: response.statusCode,
            routes: Array.isArray(routes) ? routes : undefined,
          });
        });
      },
    );
    request.on("timeout", () => request.destroy());
    request.on("error", () => resolve({ running: false }));
    request.end();
  });
}

/** Ask a running proxy to shut down. Resolves once it accepted the request. */
export function stopProxy(state: ProxyState, token: string, timeoutMs = 5000): Promise<void> {
  return new Promise((resolve, reject) => {
    const request = http.request(
      {
        host: "127.0.0.1",
        port: state.port,
        path: "/__akb/stop",
        method: "POST",
        headers: { "x-akb-token": token, "content-length": 0 },
        timeout: timeoutMs,
      },
      (response) => {
        response.resume();
        response.on("end", () => {
          if (response.statusCode === 200) {
            resolve();
          } else {
            reject(new AkbError("STOP_REFUSED", "The proxy refused to stop; check its token.", 8));
          }
        });
      },
    );
    request.on("timeout", () => request.destroy());
    request.on("error", (error) =>
      reject(
        new AkbError(
          "NOT_RUNNING",
          `Nothing answered on 127.0.0.1:${state.port} (${(error as Error).message}).`,
          5,
        ),
      ),
    );
    request.end();
  });
}

/** Start a detached proxy and wait for its state file to appear. */
export async function startDetached(args: string[], dir: string, waitMs = 15_000) {
  clearProxyState(dir);
  // A packaged build has no script file to run: process.execPath is the CLI itself.
  const packaged = !!(process as NodeJS.Process & { pkg?: unknown }).pkg;
  const child = spawn(process.execPath, packaged ? args : [process.argv[1], ...args], {
    detached: true,
    stdio: "ignore",
    env: process.env,
    windowsHide: true,
  });
  child.unref();
  const until = Date.now() + waitMs;
  while (Date.now() < until) {
    const state = loadProxyState(dir);
    if (state) {
      return state;
    }
    if (child.exitCode !== null) {
      throw new AkbError("START_FAILED", "The detached proxy exited before it was ready.", 8);
    }
    await delay(100);
  }
  throw new AkbError("START_FAILED", "The detached proxy did not become ready in time.", 8);
}
