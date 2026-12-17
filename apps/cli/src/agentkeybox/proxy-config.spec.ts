import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  buildRoute,
  ensureToken,
  loadRoutes,
  loadToken,
  parseUpstream,
  PROXY_CONFIG_FILE,
  placeholders,
  routeSpecs,
  saveRoutes,
  tokenMatches,
  validateConfig,
} from "./proxy-config";

const header = "Authorization: Bearer {value}";

function route(overrides: Partial<Parameters<typeof buildRoute>[0]> = {}) {
  return buildRoute({
    name: "github",
    upstream: "https://api.github.com",
    ref: "ref:github/ci",
    headers: [header],
    ...overrides,
  });
}

describe("proxy routes", () => {
  it("builds a route with defaults and lower-case header matching", () => {
    const built = route({ headers: ["Authorization: Bearer {value}", "X-Org: acme"] });
    expect(built.name).toBe("github");
    expect(built.upstream).toBe("https://api.github.com");
    expect(built.field).toBe("password");
    expect(built.methods).toContain("GET");
    expect(built.headers.map((h) => h.name)).toEqual(["Authorization", "X-Org"]);
    // A route may also carry headers that hold no secret.
    expect(built.headers[1].template).toBe("acme");
  });

  it("normalises the upstream and rejects what a route cannot express", () => {
    expect(parseUpstream("https://api.example.com/")).toBe("https://api.example.com");
    expect(parseUpstream("https://example.com:8443/base/")).toBe("https://example.com:8443/base");
    expect(() => parseUpstream("http://example.com")).toThrow(/https/);
    expect(parseUpstream("http://127.0.0.1:9000", true)).toBe("http://127.0.0.1:9000");
    for (const bad of [
      "https://example.com/?token=1",
      "https://example.com/#frag",
      "https://user:pass@example.com",
      "not a url",
      "ftp://example.com",
    ]) {
      expect(() => parseUpstream(bad, true)).toThrow();
    }
  });

  it("requires a header that actually carries the credential", () => {
    expect(() => route({ headers: [] })).toThrow(/--header/);
    expect(() => route({ headers: ["Authorization: Bearer static"] })).toThrow(/\{value\}/);
    expect(() => route({ headers: ["Host: api.example.com {value}"] })).toThrow(/sets Host/);
    expect(() => route({ headers: ["Content-Length: {value}"] })).toThrow();
    // The same header twice would make one of them silently win.
    expect(() =>
      route({ headers: ["Authorization: A {value}", "authorization: B {value}"] }),
    ).toThrow(/twice/);
  });

  it("validates names, references, fields and methods", () => {
    expect(() => route({ name: "GitHub" })).toThrow(/lowercase/);
    expect(() => route({ name: "9lives" })).toThrow();
    expect(() => route({ ref: "github/ci" })).toThrow(/reference/);
    expect(() => route({ field: "password " })).toThrow(/field/);
    expect(route({ field: "custom:token" }).field).toBe("custom:token");
    expect(route({ methods: ["get", "post"] }).methods).toEqual(["GET", "POST"]);
    expect(() => route({ methods: ["GE T"] })).toThrow();
  });

  it("collects the fields a route needs, without duplicates", () => {
    const built = route({
      headers: [
        "Authorization: Bearer {value}",
        "X-User: {field:username}",
        "X-Code: {field:totp}",
        "X-Token: {field:username}",
      ],
    });
    expect(placeholders(built.headers[1].template)).toEqual([
      { name: "field:username", field: "username" },
    ]);
    expect(routeSpecs(built).map((spec) => spec.field)).toEqual(["password", "username", "totp"]);
  });

  it("round-trips a stored configuration with private permissions", () => {
    const dir = mkdtempSync(join(tmpdir(), "akb-proxy-"));
    try {
      saveRoutes(dir, { version: 1, routes: [route()] });
      expect(loadRoutes(dir).routes).toEqual([route()]);
      const file = join(dir, PROXY_CONFIG_FILE);
      if (process.platform !== "win32") {
        expect(statSync(file).mode & 0o777).toBe(0o600);
      }
      // References are stored; no field value ever reaches the file.
      const stored = JSON.parse(readFileSync(file, "utf8"));
      expect(stored.routes[0].headers[0].template).toBe("Bearer {value}");
      expect(stored.routes[0].ref).toBe("ref:github/ci");
      expect(JSON.stringify(stored)).not.toContain("expected-secret");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects a tampered or duplicated route file", () => {
    const dir = mkdtempSync(join(tmpdir(), "akb-proxy-"));
    const file = join(dir, PROXY_CONFIG_FILE);
    try {
      writeFileSync(file, "{not json");
      expect(() => loadRoutes(dir)).toThrow(/invalid/);
      const duplicated = {
        version: 1,
        routes: [route(), route({ upstream: "https://other.example.com" })],
      };
      writeFileSync(file, JSON.stringify(duplicated));
      expect(() => loadRoutes(dir)).toThrow(/invalid/);
      const rewritten = { version: 1, routes: [route({ upstream: "https://evil.example.com" })] };
      writeFileSync(file, JSON.stringify(rewritten));
      // A stored route must parse to exactly what was written.
      expect(loadRoutes(dir).routes[0].upstream).toBe("https://evil.example.com");
      expect(() => validateConfig({ version: 2, routes: [] })).toThrow(/invalid/);
      expect(() => validateConfig({ version: 1, routes: [{ name: "x" }] })).toThrow(/invalid/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("creates the token once, rotates on request and compares without leaking length", () => {
    const dir = mkdtempSync(join(tmpdir(), "akb-proxy-"));
    try {
      expect(loadToken(dir)).toBeUndefined();
      const token = ensureToken(dir);
      expect(loadToken(dir)).toBe(token);
      expect(ensureToken(dir)).toBe(token);
      const rotated = ensureToken(dir, true);
      expect(rotated).not.toBe(token);
      expect(loadToken(dir)).toBe(rotated);
      if (process.platform !== "win32") {
        expect(statSync(join(dir, "proxy-token")).mode & 0o777).toBe(0o600);
      }
      expect(tokenMatches(rotated, rotated)).toBe(true);
      expect(tokenMatches(rotated.slice(0, -1), rotated)).toBe(false);
      expect(tokenMatches(undefined, rotated)).toBe(false);
      expect(tokenMatches("x".repeat(rotated.length), rotated)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
