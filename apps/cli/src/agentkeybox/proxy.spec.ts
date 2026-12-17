import * as http from "node:http";
import { AddressInfo } from "node:net";

import { AuditRecord } from "./audit";
import { AkbError } from "./protocol";
import { matchRoute, serveProxy, upstreamTarget } from "./proxy";
import { buildRoute, ProxyConfig } from "./proxy-config";
import { ScreenState } from "./screen";

const TOKEN = "token-for-tests-0123456789abcdef";

interface UpstreamSeen {
  url?: string;
  method?: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

interface Reply {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
  raw: Buffer;
}

function request(
  port: number,
  path: string,
  options: { method?: string; headers?: Record<string, string>; body?: string } = {},
): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        path,
        method: options.method ?? "GET",
        headers: options.headers ?? {},
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on("data", (chunk: Buffer) => chunks.push(chunk));
        response.on("end", () =>
          resolve({
            status: response.statusCode ?? 0,
            headers: response.headers,
            body: Buffer.concat(chunks).toString("utf8"),
            raw: Buffer.concat(chunks),
          }),
        );
      },
    );
    req.on("error", reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

/** An upstream that reports what it received, and can echo the credential back. */
async function upstream(): Promise<{
  port: number;
  seen: UpstreamSeen;
  close: () => Promise<void>;
}> {
  const seen: UpstreamSeen = { headers: {}, body: "" };
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      seen.url = req.url;
      seen.method = req.method;
      seen.headers = req.headers;
      seen.body = Buffer.concat(chunks).toString("utf8");
      const auth = String(req.headers.authorization ?? "");
      if (req.url?.startsWith("/secret")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ token: auth.replace("Bearer ", ""), nested: { deep: auth } }));
        return;
      }
      if (req.url?.startsWith("/binary")) {
        res.writeHead(200, { "content-type": "application/octet-stream" });
        res.end(Buffer.from([0x00, 0x01, 0x02, 0xff]));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ url: req.url }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    port,
    seen: seen,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

function config(upstreamPort: number, overrides: Record<string, string[]> = {}): ProxyConfig {
  return {
    version: 1,
    routes: [
      buildRoute({
        name: "gh",
        upstream: `http://127.0.0.1:${upstreamPort}`,
        ref: "ref:github/ci",
        headers: ["Authorization: Bearer {value}", "X-Static: akb", ...(overrides.extra ?? [])],
        allowHttp: true,
        methods: overrides.methods,
      }),
    ],
  };
}

const SECRET = "s3cret-token-value";

function perform(values: Record<string, string> = { value: SECRET }, calls = { count: 0 }) {
  return async (operation: string, args?: Record<string, string>) => {
    calls.count++;
    expect(operation).toBe("resolve");
    const specs = JSON.parse(args?.specs ?? "[]") as { name: string; ref: string; field: string }[];
    const result: Record<string, string> = {};
    for (const spec of specs) {
      result[spec.name] = spec.field === "username" ? "alice" : values[spec.name];
    }
    return { values: result };
  };
}

describe("matchRoute", () => {
  const routes = config(8080);
  it("splits the route name from the rest of the path", () => {
    const matched = matchRoute(routes, "/gh/repos/acme/x?per_page=1");
    expect("match" in matched && matched.match.route.name).toBe("gh");
    expect("match" in matched && matched.match.path).toBe("/repos/acme/x");
    expect("match" in matched && matched.match.search).toBe("?per_page=1");
    expect("match" in matchRoute(routes, "/gh")).toBe(true);
    expect("match" in matchRoute(routes, "/gh/")).toBe(true);
  });
  it("refuses everything a caller should not be able to express", () => {
    // Absolute-form would make the proxy an open relay.
    expect(matchRoute(routes, "http://evil.example.com/gh/x")).toMatchObject({
      code: "ABSOLUTE_URI",
    });
    expect(matchRoute(routes, "/nope/x")).toMatchObject({ status: 404, code: "NO_ROUTE" });
    expect(matchRoute(routes, "/gh/../admin")).toMatchObject({ code: "INVALID_PATH" });
    expect(matchRoute(routes, "/gh/a%2F..%2Fb")).toMatchObject({ code: "INVALID_PATH" });
    expect(matchRoute(routes, "/gh/\\admin")).toMatchObject({ code: "INVALID_PATH" });
  });
  it("keeps an encoded path unchanged when joining the upstream base", () => {
    const matched = matchRoute(routes, "/gh/a%2Fb?q=%20");
    if (!("match" in matched)) {
      throw new Error("route did not match");
    }
    const target = upstreamTarget(matched.match.route, matched.match.path, matched.match.search);
    expect(target.path).toBe("/a%2Fb?q=%20");
    expect(target.host).toBe("127.0.0.1:8080");
  });
});

describe("proxy", () => {
  let up: Awaited<ReturnType<typeof upstream>>;
  let server: Awaited<ReturnType<typeof serveProxy>>;
  let records: AuditRecord[];

  async function start(overrides: Record<string, unknown> = {}) {
    server = await serveProxy({
      config: config(up.port),
      token: TOKEN,
      perform: perform(),
      audit: (record) => records.push(record),
      port: 0,
      ...overrides,
    });
  }

  const call = (path: string, options: Parameters<typeof request>[2] = {}) =>
    request(server.port, path, {
      ...options,
      headers: { "x-akb-token": TOKEN, ...(options.headers ?? {}) },
    });

  beforeEach(async () => {
    up = await upstream();
    records = [];
    await start();
  });

  afterEach(async () => {
    await server.close();
    await up.close();
  });

  it("attaches the credential and overrides any caller-supplied value", async () => {
    const reply = await call("/gh/repos/acme", {
      headers: { authorization: "Bearer attacker", "x-static": "caller" },
    });
    expect(reply.status).toBe(200);
    expect(up.seen.headers.authorization).toBe(`Bearer ${SECRET}`);
    expect(up.seen.headers["x-static"]).toBe("akb");
    expect(up.seen.headers["x-akb-token"]).toBeUndefined();
    expect(up.seen.url).toBe("/repos/acme");
    expect(reply.body).toBe(JSON.stringify({ url: "/repos/acme" }));
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({
      op: "proxy",
      outcome: "ok",
      route: "gh",
      method: "GET",
      path: "/repos/acme",
      upstream: `http://127.0.0.1:${up.port}`,
    });
    expect(records[0].targets).toEqual([{ ref: "ref:github/ci", field: "password" }]);
  });

  it("forwards methods, bodies and the query string", async () => {
    const reply = await call("/gh/items?page=2", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: '{"a":1}',
    });
    expect(reply.status).toBe(200);
    expect(up.seen.method).toBe("POST");
    expect(up.seen.body).toBe('{"a":1}');
    expect(up.seen.url).toBe("/items?page=2");
    // The body is asked for unencoded so the response can be scanned.
    expect(up.seen.headers["accept-encoding"]).toBe("identity");
  });

  it("refuses a request without the token, from a browser, or with a wrong method", async () => {
    const noToken = await request(server.port, "/gh/x");
    expect(noToken.status).toBe(401);
    expect(up.seen.url).toBeUndefined();

    const browser = await call("/gh/x", { headers: { origin: "https://evil.example.com" } });
    expect(browser.status).toBe(403);

    const limited = await serveProxy({
      config: config(up.port, { methods: ["GET"] }),
      token: TOKEN,
      perform: perform(),
      port: 0,
    });
    try {
      const reply = await request(limited.port, "/gh/x", {
        method: "POST",
        headers: { "x-akb-token": TOKEN },
      });
      expect(reply.status).toBe(405);
      expect(reply.headers.allow).toBe("GET");
    } finally {
      await limited.close();
    }
  });

  it("redacts the injected value from a textual response, at any depth and encoding", async () => {
    const reply = await call("/gh/secret");
    expect(reply.status).toBe(200);
    expect(reply.body).not.toContain(SECRET);
    expect(reply.body).toContain("[REDACTED:value]".replace("value", "gh"));
    // The value is redacted even when it appears JSON-escaped inside another string.
    expect(reply.body).toContain(`Bearer [REDACTED:gh]`);
  });

  it("leaves a binary response untouched", async () => {
    const reply = await call("/gh/binary");
    expect(reply.status).toBe(200);
    expect([...reply.raw]).toEqual([0x00, 0x01, 0x02, 0xff]);
  });

  it("reuses a resolved value only when a cache is requested", async () => {
    const calls = { count: 0 };
    const cached = await serveProxy({
      config: config(up.port),
      token: TOKEN,
      perform: perform({ value: SECRET }, calls),
      cacheSeconds: 60,
      port: 0,
    });
    try {
      await request(cached.port, "/gh/a", { headers: { "x-akb-token": TOKEN } });
      await request(cached.port, "/gh/b", { headers: { "x-akb-token": TOKEN } });
      expect(calls.count).toBe(1);
    } finally {
      await cached.close();
    }
  });

  it("never caches a one-time code", async () => {
    const calls = { count: 0 };
    const totpConfig: ProxyConfig = {
      version: 1,
      routes: [
        buildRoute({
          name: "gh",
          upstream: `http://127.0.0.1:${up.port}`,
          ref: "ref:github/ci",
          field: "totp",
          headers: ["Authorization: Bearer {value}"],
          allowHttp: true,
        }),
      ],
    };
    const coded = await serveProxy({
      config: totpConfig,
      token: TOKEN,
      perform: perform({ value: SECRET }, calls),
      cacheSeconds: 60,
      port: 0,
    });
    try {
      await request(coded.port, "/gh/a", { headers: { "x-akb-token": TOKEN } });
      await request(coded.port, "/gh/b", { headers: { "x-akb-token": TOKEN } });
      expect(calls.count).toBe(2);
    } finally {
      await coded.close();
    }
  });

  it("stops serving a cached value when the screen locks", async () => {
    const calls = { count: 0 };
    let screen: ScreenState = "unlocked";
    const gated = await serveProxy({
      config: config(up.port),
      token: TOKEN,
      perform: perform({ value: SECRET }, calls),
      cacheSeconds: 60,
      readScreen: async () => screen,
      port: 0,
    });
    try {
      const first = await request(gated.port, "/gh/a", { headers: { "x-akb-token": TOKEN } });
      expect(first.status).toBe(200);
      screen = "locked";
      const second = await request(gated.port, "/gh/b", { headers: { "x-akb-token": TOKEN } });
      expect(second.status).toBe(423);
      expect(JSON.parse(second.body).code).toBe("SCREEN_LOCKED");
    } finally {
      await gated.close();
    }
  });

  it("reports a vault failure without leaking the reason's payload", async () => {
    const failing = await serveProxy({
      config: config(up.port),
      token: TOKEN,
      perform: async () => {
        throw new AkbError("SCREEN_LOCKED", "Unlock the desktop session to use AgentKeybox.", 4);
      },
      port: 0,
    });
    try {
      const reply = await request(failing.port, "/gh/a", {
        headers: { "x-akb-token": TOKEN },
      });
      expect(reply.status).toBe(423);
      expect(JSON.parse(reply.body)).toMatchObject({ ok: false, code: "SCREEN_LOCKED" });
    } finally {
      await failing.close();
    }
  });

  it("refuses a value a header cannot carry", async () => {
    const binary = await serveProxy({
      config: config(up.port),
      token: TOKEN,
      perform: perform({ value: "line\nbreak-é" }),
      port: 0,
    });
    try {
      const reply = await request(binary.port, "/gh/a", {
        headers: { "x-akb-token": TOKEN },
      });
      expect(reply.status).toBe(400);
      expect(JSON.parse(reply.body).code).toBe("INVALID_CREDENTIAL");
      expect(up.seen.url).toBeUndefined();
    } finally {
      await binary.close();
    }
  });

  it("reaches no upstream when the upstream is unreachable", async () => {
    const dead = await serveProxy({
      config: {
        version: 1,
        routes: [
          buildRoute({
            // Port 1 has no listener; the route still validates.
            name: "gh",
            upstream: "http://127.0.0.1:1",
            ref: "ref:github/ci",
            headers: ["Authorization: Bearer {value}"],
            allowHttp: true,
          }),
        ],
      },
      token: TOKEN,
      perform: perform(),
      port: 0,
      timeoutMs: 2000,
    });
    try {
      const reply = await request(dead.port, "/gh/a", { headers: { "x-akb-token": TOKEN } });
      expect(reply.status).toBe(502);
      expect(JSON.parse(reply.body).code).toBe("UPSTREAM_UNREACHABLE");
    } finally {
      await dead.close();
    }
  });

  it("records the path but never the query or the value", async () => {
    await call("/gh/a?token=abc123");
    const line = JSON.stringify(records[0]);
    expect(records[0].path).toBe("/a");
    expect(line).not.toContain("abc123");
    expect(line).not.toContain(SECRET);
  });

  it("serves the control endpoints only to a caller with the token", async () => {
    const noToken = await request(server.port, "/__akb/status");
    expect(noToken.status).toBe(401);
    const status = await call("/__akb/status");
    expect(status.status).toBe(200);
    expect(JSON.parse(status.body)).toMatchObject({ ok: true, data: { routes: ["gh"] } });
    // A browser page must not be able to read the proxy's state either.
    const browser = await call("/__akb/status", { headers: { origin: "https://evil.example" } });
    expect(browser.status).toBe(403);
  });

  it("stops on request only with the token and the POST method", async () => {
    let stopped = 0;
    const controlled = await serveProxy({
      config: config(up.port),
      token: TOKEN,
      perform: perform(),
      port: 0,
      onStop: () => stopped++,
    });
    try {
      expect((await request(controlled.port, "/__akb/stop", { method: "POST" })).status).toBe(401);
      expect(stopped).toBe(0);
      const wrongMethod = await request(controlled.port, "/__akb/stop", {
        method: "GET",
        headers: { "x-akb-token": TOKEN },
      });
      expect(wrongMethod.status).toBe(405);
      expect(stopped).toBe(0);
      const reply = await request(controlled.port, "/__akb/stop", {
        method: "POST",
        headers: { "x-akb-token": TOKEN },
      });
      expect(reply.status).toBe(200);
      expect(stopped).toBe(1);
    } finally {
      await controlled.close();
    }
  });
});
