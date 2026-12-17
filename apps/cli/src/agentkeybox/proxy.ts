import { ClientRequest, IncomingMessage, ServerResponse } from "node:http";
import * as http from "node:http";
import * as https from "node:https";
import { Socket } from "node:net";
import { performance } from "node:perf_hooks";

import { AuditRecord, AuditSink, AuditTarget, noAudit } from "./audit";
import { Perform } from "./operations";
import { AkbError } from "./protocol";
import { ProxyConfig, ProxyRoute, routeSpecs, tokenMatches } from "./proxy-config";
import { Redactor } from "./redact";
import { requireActiveScreen, ScreenState } from "./screen";

/**
 * `akb proxy` — a local credential boundary for agents that speak HTTP.
 *
 * The agent calls `http://127.0.0.1:<port>/<route>/<path>`. AKB resolves the route's
 * credential inside this process, sets the headers the route declares, and forwards the
 * request to the route's upstream. The value exists only in this process and in the
 * outbound request; it never appears in the response, the audit log or the agent's context.
 *
 * What it does not do: it is not a general forward proxy (absolute-form request lines are
 * refused), it does not follow redirects, and it does not intercept TLS. A route can only
 * reach the upstream it declares, so a confused agent can send a credential to the wrong
 * *path* of the right host, but not to another host.
 */

export interface ProxyServerOptions {
  config: ProxyConfig;
  token: string;
  perform: Perform;
  audit?: AuditSink;
  /** Seconds a resolved value may be reused across requests. `0` resolves every request. */
  cacheSeconds?: number;
  /** Upstream deadline for one request. */
  timeoutMs?: number;
  /** Redact injected values from textual responses. On by default. */
  redact?: boolean;
  host?: string;
  port?: number;
  readScreen?: () => Promise<ScreenState>;
  now?: () => number;
  log?: (message: string) => void;
  /** Called after a control request asks the server to shut down. */
  onStop?: () => void;
}

export interface ProxyServer {
  port: number;
  close: () => Promise<void>;
}

export const DEFAULT_PROXY_PORT = 8787;
export const DEFAULT_PROXY_TIMEOUT_MS = 60_000;
const MAX_LISTEN_ATTEMPTS = 10;

/** Control endpoints; they are not routes and never reach an upstream. */
const CONTROL_PREFIX = "/__akb/";

/** Hop-by-hop headers and headers AKB owns; a caller cannot forward them. */
const DROP_REQUEST_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "x-akb-token",
  "accept-encoding",
]);

const DROP_RESPONSE_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

/** Bodies that must not be scanned: redacting a compressed or binary body corrupts it. */
const BINARY_CONTENT =
  /^(image|audio|video|font)\/|octet-stream|^application\/(zip|gzip|pdf|wasm|x-protobuf|protobuf)/;

function isTextual(contentType: string | string[] | undefined, encoding: string | undefined) {
  if (encoding !== undefined && encoding.toLowerCase() !== "identity") {
    return false;
  }
  const value = Array.isArray(contentType) ? contentType[0] : contentType;
  if (!value) {
    // No declared type: assume text, because a missed secret is worse than a mangled body.
    return true;
  }
  return !BINARY_CONTENT.test(value.split(";")[0].trim().toLowerCase());
}

function sendError(response: ServerResponse, status: number, code: string, message: string): void {
  if (response.headersSent) {
    response.destroy();
    return;
  }
  const body = JSON.stringify({ ok: false, code, message }) + "\n";
  response.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
  });
  response.end(body);
}

/** `status` or `stop` for the control endpoints; undefined for an ordinary request. */
function controlPath(requestUrl: string | undefined): "status" | "stop" | undefined {
  const pathname = (requestUrl ?? "").split("?")[0];
  if (!pathname.startsWith(CONTROL_PREFIX)) {
    return undefined;
  }
  const name = pathname.slice(CONTROL_PREFIX.length);
  return name === "status" || name === "stop" ? name : undefined;
}

/** Map a vault error onto the HTTP status an agent can act on. */
export function statusForError(code: string): number {
  switch (code) {
    case "SCREEN_LOCKED":
    case "SCREEN_STATE_UNAVAILABLE":
      return 423;
    case "VAULT_LOCKED":
    case "AUTH_REQUIRED":
    case "NOT_CONFIGURED":
      return 401;
    case "PERMISSION_DENIED":
    case "FORBIDDEN":
      return 403;
    case "NOT_FOUND":
    case "FIELD_NOT_FOUND":
      return 404;
    case "INVALID_ARGUMENT":
    case "INVALID_PATH":
    case "INVALID_REQUEST":
    case "INVALID_CREDENTIAL":
    case "INPUT_REQUIRED":
      return 400;
    case "PROFILE_BUSY":
      return 503;
    default:
      return 502;
  }
}

/** Keep the audit trail free of queries, fragments and control characters. */
function auditPath(pathname: string): string {
  // eslint-disable-next-line no-control-regex
  const text = pathname.replace(/[\u0000-\u001f]/g, "");
  return text.length > 200 ? text.slice(0, 200) : text;
}

interface RouteMatch {
  route: ProxyRoute;
  /** Everything after the route name; always starts with `/`. */
  path: string;
  search: string;
}

/** Split `/route/rest?query`; the first segment names the route and is never decoded. */
export function matchRoute(
  config: ProxyConfig,
  requestUrl: string | undefined,
): { match: RouteMatch } | { status: number; code: string; message: string } {
  const raw = requestUrl ?? "";
  if (!raw.startsWith("/")) {
    // Absolute-form would turn the proxy into an open relay.
    return { status: 400, code: "ABSOLUTE_URI", message: "Use origin-form paths only." };
  }
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f]/.test(raw)) {
    return { status: 400, code: "INVALID_PATH", message: "The request path is not allowed." };
  }
  const queryAt = raw.indexOf("?");
  const pathname = queryAt < 0 ? raw : raw.slice(0, queryAt);
  const search = queryAt < 0 ? "" : raw.slice(queryAt);
  const end = pathname.indexOf("/", 1);
  const name = end < 0 ? pathname.slice(1) : pathname.slice(1, end);
  const route = config.routes.find((candidate) => candidate.name === name);
  if (!route) {
    return { status: 404, code: "NO_ROUTE", message: "No route has this name." };
  }
  const path = end < 0 ? "/" : pathname.slice(end);
  if (isDotPath(path)) {
    return { status: 400, code: "INVALID_PATH", message: "The request path is not allowed." };
  }
  return { match: { route, path, search } };
}

/**
 * Reject dot segments, which an upstream may normalise into a different resource than the
 * one the caller wrote. Only percent-encoded dots are decoded: a stray `%` elsewhere in the
 * path is a normal character and must not make the request fail.
 */
function isDotPath(path: string): boolean {
  const dotSegment = /(^|\/)\.\.?(\/|$)/;
  if (dotSegment.test(path) || path.includes("\\")) {
    return true;
  }
  if (!/%2e|%2f|%5c/i.test(path)) {
    return false;
  }
  let decoded: string;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    return true;
  }
  return dotSegment.test(decoded) || decoded.includes("\\");
}

export interface UpstreamTarget {
  protocol: "http:" | "https:";
  hostname: string;
  port: string | undefined;
  host: string;
  /** Raw request path, kept as the caller wrote it so encoded segments survive. */
  path: string;
}

/**
 * Join the route's base path with the caller's path. The path is never re-encoded: a
 * rewritten `%2F` would change which resource the upstream sees.
 */
export function upstreamTarget(route: ProxyRoute, path: string, search: string): UpstreamTarget {
  const base = new URL(route.upstream);
  const basePath = base.pathname.replace(/\/+$/, "");
  return {
    protocol: base.protocol === "http:" ? "http:" : "https:",
    hostname: base.hostname,
    port: base.port || undefined,
    host: base.host,
    path: `${basePath}${path === "" ? "/" : path}${search}`,
  };
}

function buildHeaders(route: ProxyRoute, values: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const { name, template } of route.headers) {
    const value = template
      .replace(/\{value\}/g, () => values.value)
      .replace(/\{field:([^}]{1,200})\}/g, (_all, field: string) => values[`field:${field}`] ?? "");
    // HTTP header values are byte strings; a value that cannot be sent verbatim would be
    // mangled or rejected by the HTTP stack. Fail clearly instead of sending something else.
    if (/[^\u0020-\u007e]/.test(value)) {
      throw new AkbError(
        "INVALID_CREDENTIAL",
        `The value for ${name} contains characters a header cannot carry; use akb run instead.`,
        2,
      );
    }
    headers[name.toLowerCase()] = value;
  }
  return headers;
}

/** Substitute only what the route declared; nothing else from the caller reaches upstream. */
function forwardHeaders(
  request: IncomingMessage,
  injected: Record<string, string>,
  upstreamHost: string,
): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(request.headers)) {
    if (value === undefined || DROP_REQUEST_HEADERS.has(name.toLowerCase())) {
      continue;
    }
    // A route's own headers always win, so a caller cannot replace the credential.
    if (Object.prototype.hasOwnProperty.call(injected, name.toLowerCase())) {
      continue;
    }
    headers[name] = Array.isArray(value) ? value.join(", ") : value;
  }
  // Ask for an unencoded body so a response can be scanned for leaked values.
  headers["accept-encoding"] = "identity";
  headers["host"] = upstreamHost;
  Object.assign(headers, injected);
  return headers;
}

export async function serveProxy(options: ProxyServerOptions): Promise<ProxyServer> {
  const audit = options.audit ?? noAudit;
  const cacheSeconds = Math.max(0, options.cacheSeconds ?? 0);
  const timeoutMs = options.timeoutMs ?? DEFAULT_PROXY_TIMEOUT_MS;
  const redactResponses = options.redact !== false;
  const readScreen = options.readScreen ?? (async () => "not_applicable" as ScreenState);
  const now = options.now ?? (() => performance.now());
  const log = options.log ?? (() => {});
  const host = options.host ?? "127.0.0.1";
  const cache = new Map<string, { values: Record<string, string>; expires: number }>();
  const sockets = new Set<Socket>();

  const record = (entry: Partial<AuditRecord> & Pick<AuditRecord, "outcome">) => {
    try {
      audit({ op: "proxy", ...entry });
    } catch {
      log("AKB: the proxy request could not be recorded in the audit log.");
    }
  };

  const resolveRoute = async (route: ProxyRoute): Promise<Record<string, string>> => {
    const cached = cache.get(route.name);
    if (cached && cached.expires > now()) {
      // The desktop can lock between requests; a cached value must obey the same gate.
      requireActiveScreen(await readScreen());
      return cached.values;
    }
    cache.delete(route.name);
    const specs = routeSpecs(route);
    const data = (await options.perform("resolve", {
      specs: JSON.stringify(specs),
    })) as { values?: Record<string, string> };
    const values = data?.values;
    if (!values || typeof values !== "object") {
      throw new AkbError("INTERNAL_ERROR", "The vault returned no credential values.", 1);
    }
    for (const spec of specs) {
      if (typeof values[spec.name] !== "string") {
        throw new AkbError("INTERNAL_ERROR", "The vault returned an incomplete credential.", 1);
      }
    }
    // A one-time code must never be reused, even inside the cache window.
    if (cacheSeconds > 0 && !specs.some((spec) => spec.field === "totp")) {
      cache.set(route.name, { values, expires: now() + cacheSeconds * 1000 });
    }
    return values;
  };

  const handle = async (request: IncomingMessage, response: ServerResponse) => {
    const started = now();
    const matched = matchRoute(options.config, request.url);
    const targets: AuditTarget[] = [];
    let match: RouteMatch | undefined;
    let route: ProxyRoute | undefined;
    let method = (request.method ?? "").toUpperCase();
    try {
      const control = controlPath(request.url);
      if (control) {
        const token = request.headers["x-akb-token"];
        if (!tokenMatches(Array.isArray(token) ? token[0] : token, options.token)) {
          sendError(response, 401, "UNAUTHORIZED", "Send the proxy token in X-AKB-Token.");
          return;
        }
        if (request.headers.origin !== undefined) {
          sendError(response, 403, "FORBIDDEN", "Browser origins are not allowed.");
          return;
        }
        if (control === "stop") {
          if (method !== "POST") {
            response.setHeader("allow", "POST");
            sendError(response, 405, "METHOD_NOT_ALLOWED", "Use POST to stop the proxy.");
            return;
          }
          const body = JSON.stringify({ ok: true, data: { stopping: true } }) + "\n";
          response.writeHead(200, {
            "content-type": "application/json",
            "content-length": Buffer.byteLength(body),
          });
          response.end(body, () => options.onStop?.());
          return;
        }
        const body =
          JSON.stringify({
            ok: true,
            data: {
              pid: process.pid,
              routes: options.config.routes.map((candidate) => candidate.name),
            },
          }) + "\n";
        response.writeHead(200, {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(body),
          "cache-control": "no-store",
        });
        response.end(body);
        return;
      }
      if (!("match" in matched)) {
        sendError(response, matched.status, matched.code, matched.message);
        record({ outcome: "error", code: matched.code, method });
        return;
      }
      match = matched.match;
      const requestPath = auditPath(match.path);
      route = match.route;
      method = (request.method ?? "GET").toUpperCase();
      targets.push(
        ...routeSpecs(route).map((spec) => ({
          ref: spec.ref,
          field: spec.field,
        })),
      );
      const tokens = request.headers["x-akb-token"];
      const given = Array.isArray(tokens) ? tokens[0] : tokens;
      if (!tokenMatches(given, options.token)) {
        sendError(response, 401, "UNAUTHORIZED", "Send the proxy token in X-AKB-Token.");
        record({ outcome: "error", code: "UNAUTHORIZED", method, path: requestPath });
        return;
      }
      // A browser page must not be able to drive the proxy through a user's loopback.
      if (request.headers.origin !== undefined) {
        sendError(response, 403, "FORBIDDEN", "Browser origins are not allowed.");
        record({ outcome: "error", code: "FORBIDDEN", method, path: requestPath });
        return;
      }
      if (!route.methods.includes(method)) {
        response.setHeader("allow", route.methods.join(", "));
        sendError(response, 405, "METHOD_NOT_ALLOWED", "This route does not allow this method.");
        record({ outcome: "error", code: "METHOD_NOT_ALLOWED", method, path: requestPath });
        return;
      }
      const values = await resolveRoute(route);
      const injected = buildHeaders(route, values);
      const target = upstreamTarget(route, match.path, match.search);
      const redactor = redactResponses
        ? new Redactor(
            Object.fromEntries(
              Object.keys(values).map((name) => [
                name === "value" ? route!.name : name,
                values[name],
              ]),
            ),
          )
        : undefined;
      const outcome = await forward({
        request,
        response,
        target,
        headers: forwardHeaders(request, injected, target.host),
        timeoutMs,
        redactor,
        log,
      });
      record({
        outcome: outcome.error ? "error" : "ok",
        ...(outcome.error ? { code: outcome.error } : {}),
        method,
        path: requestPath,
        route: route.name,
        upstream: `${target.protocol}//${target.host}`,
        targets,
        duration_ms: Math.round(now() - started),
      });
    } catch (error) {
      const known = error instanceof AkbError;
      const code = known ? error.code : "PROXY_FAILED";
      sendError(
        response,
        statusForError(code),
        code,
        known ? error.message : "The proxy request failed.",
      );
      record({
        outcome: "error",
        code,
        method,
        ...(route ? { route: route.name } : {}),
        ...(match ? { path: auditPath(match.path) } : {}),
        targets,
      });
    }
  };

  const server = http.createServer((request, response) => {
    response.setHeader("cache-control", "no-store");
    void handle(request, response).catch(() => response.destroy());
  });
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });

  const port = options.port ?? DEFAULT_PROXY_PORT;
  for (let attempt = 0; ; attempt++) {
    try {
      await new Promise<void>((resolve, reject) => {
        const onError = (error: NodeJS.ErrnoException) => {
          server.off("listening", onListening);
          reject(error);
        };
        const onListening = () => {
          server.off("error", onError);
          resolve();
        };
        server.once("error", onError);
        server.once("listening", onListening);
        server.listen(port === 0 ? 0 : port + attempt, host);
      });
      break;
    } catch (error) {
      if (
        (error as NodeJS.ErrnoException).code !== "EADDRINUSE" ||
        attempt >= MAX_LISTEN_ATTEMPTS
      ) {
        throw new AkbError("PORT_UNAVAILABLE", "The proxy port is already in use.", 8);
      }
    }
  }
  const address = server.address();
  const boundPort = typeof address === "object" && address ? address.port : port;

  return {
    port: boundPort,
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) {
          socket.destroy();
        }
        server.close(() => resolve());
      }),
  };
}

interface ForwardOptions {
  request: IncomingMessage;
  response: ServerResponse;
  target: UpstreamTarget;
  headers: Record<string, string>;
  timeoutMs: number;
  redactor?: Redactor;
  log: (message: string) => void;
}

/** Send the buffered request upstream and stream the answer back, redacted when textual. */
function forward(options: ForwardOptions): Promise<{ error?: string }> {
  const { request, response, target, headers, timeoutMs } = options;
  return new Promise((resolve) => {
    const transport = target.protocol === "http:" ? http : https;
    let settled = false;
    const finish = (result: { error?: string }) => {
      if (!settled) {
        settled = true;
        resolve(result);
      }
    };
    const upstream: ClientRequest = transport.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port,
        path: target.path,
        method: request.method,
        headers,
      },
      (answer) => {
        const encoding = answer.headers["content-encoding"] as string | undefined;
        const redact = options.redactor && isTextual(answer.headers["content-type"], encoding);
        if (options.redactor && !redact && encoding && encoding !== "identity") {
          options.log("AKB: the upstream response was encoded; it was not scanned for secrets.");
        }
        const outHeaders: Record<string, string | string[]> = {};
        for (const [name, value] of Object.entries(answer.headers)) {
          if (value === undefined || DROP_RESPONSE_HEADERS.has(name) || name === "content-length") {
            continue;
          }
          outHeaders[name] = value;
        }
        response.writeHead(answer.statusCode ?? 502, outHeaders);
        let ended = false;
        const close = (result: { error?: string }) => {
          if (ended) {
            return;
          }
          ended = true;
          finish(result);
        };
        answer.on("data", (chunk: Buffer) => {
          if (redact && options.redactor && !response.destroyed) {
            const safe = options.redactor.write(chunk);
            if (safe.length) {
              response.write(safe);
            }
          } else if (!response.destroyed) {
            response.write(chunk);
          }
        });
        answer.on("end", () => {
          if (redact && options.redactor && !response.destroyed) {
            const tail = options.redactor.end();
            if (tail.length) {
              response.write(tail);
            }
          }
          response.end();
          close({});
        });
        answer.on("error", () => {
          response.destroy();
          close({ error: "UPSTREAM_ERROR" });
        });
      },
    );
    upstream.setTimeout(timeoutMs, () => {
      upstream.destroy();
      sendError(response, 504, "UPSTREAM_TIMEOUT", "The upstream did not answer in time.");
      finish({ error: "UPSTREAM_TIMEOUT" });
    });
    upstream.on("error", () => {
      if (!settled) {
        sendError(response, 502, "UPSTREAM_UNREACHABLE", "The upstream could not be reached.");
      }
      finish({ error: "UPSTREAM_UNREACHABLE" });
    });
    // A caller that hangs up must not leave the upstream request running.
    response.on("close", () => {
      if (!response.writableEnded) {
        upstream.destroy();
        finish({ error: "CLIENT_CLOSED" });
      }
    });
    request.pipe(upstream);
  });
}
