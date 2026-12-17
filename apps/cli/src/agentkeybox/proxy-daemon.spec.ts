import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { serveProxy } from "./proxy";
import { buildRoute, ProxyConfig } from "./proxy-config";
import {
  clearProxyState,
  loadProxyState,
  probeProxy,
  saveProxyState,
  stopProxy,
} from "./proxy-daemon";

const TOKEN = "token-for-tests-0123456789abcdef";

function routes(): ProxyConfig {
  return {
    version: 1,
    routes: [
      buildRoute({
        name: "fixture",
        upstream: "http://127.0.0.1:9",
        ref: "ref:test/account",
        headers: ["Authorization: Bearer {value}"],
        allowHttp: true,
      }),
    ],
  };
}

describe("proxy lifecycle state", () => {
  it("round-trips a state file with private permissions and ignores junk", () => {
    const dir = mkdtempSync(join(tmpdir(), "akb-daemon-"));
    try {
      expect(loadProxyState(dir)).toBeUndefined();
      const state = {
        version: 1 as const,
        port: 8787,
        pid: 1234,
        routes: ["fixture"],
        started_at: "2026-01-02T03:04:05.000Z",
      };
      saveProxyState(dir, state);
      expect(loadProxyState(dir)).toEqual(state);
      if (process.platform !== "win32") {
        expect(statSync(join(dir, "proxy-state.json")).mode & 0o777).toBe(0o600);
      }
      // A truncated or hand-edited file must read as "no proxy", never as a broken one.
      saveProxyState(dir, { ...state, port: 0 });
      expect(loadProxyState(dir)).toBeUndefined();
      clearProxyState(dir);
      expect(loadProxyState(dir)).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("probes a live proxy and stops it through the control endpoint", async () => {
    const dir = mkdtempSync(join(tmpdir(), "akb-daemon-"));
    let stopped = 0;
    const server = await serveProxy({
      config: routes(),
      token: TOKEN,
      perform: async () => ({ values: { value: "x" } }),
      port: 0,
      onStop: () => {
        stopped++;
        void server.close();
      },
    });
    const state = {
      version: 1 as const,
      port: server.port,
      pid: process.pid,
      routes: ["fixture"],
      started_at: new Date().toISOString(),
    };
    try {
      expect(await probeProxy(state, TOKEN)).toMatchObject({ running: true, routes: ["fixture"] });
      expect((await probeProxy(state, "wrong-token-wrong-token-wrong-token")).running).toBe(false);
      await stopProxy(state, TOKEN);
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(stopped).toBe(1);
      // Nothing is listening any more, so a second stop reports the proxy as gone.
      await expect(stopProxy(state, TOKEN)).rejects.toMatchObject({ code: "NOT_RUNNING" });
    } finally {
      await server.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reports a refused stop", async () => {
    const server = await serveProxy({
      config: routes(),
      token: TOKEN,
      perform: async () => ({ values: { value: "x" } }),
      port: 0,
    });
    const state = {
      version: 1 as const,
      port: server.port,
      pid: process.pid,
      routes: ["fixture"],
      started_at: new Date().toISOString(),
    };
    try {
      await expect(stopProxy(state, "wrong-token-wrong-token-wrong-token")).rejects.toMatchObject({
        code: "STOP_REFUSED",
      });
    } finally {
      await server.close();
    }
  });
});
