import { randomBytes, timingSafeEqual } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

import { AkbError } from "./protocol";

/**
 * Route table for `akb proxy`.
 *
 * A route maps one local path prefix to one upstream origin. The credential is referenced,
 * never stored: the route keeps only `ref:<name>` and the field to read. Request paths,
 * methods and headers are the only things a caller can choose.
 */
export interface ProxyRoute {
  /** First path segment on the proxy, also the route's name. */
  name: string;
  /** Normalized upstream base: scheme + host + optional path prefix, no query or fragment. */
  upstream: string;
  /** Vault reference the route reads, as `ref:<name>` or `id:<uuid>`. */
  ref: string;
  /** Field `{value}` expands to. Defaults to `password`. */
  field: string;
  /** Headers AKB sets on the upstream request. Values may reference the credential. */
  headers: { name: string; template: string }[];
  /** HTTP methods the route accepts. */
  methods: string[];
}

export interface ProxyConfig {
  version: 1;
  routes: ProxyRoute[];
}

export const PROXY_CONFIG_FILE = "proxy-routes.json";
export const PROXY_TOKEN_FILE = "proxy-token";

export const ROUTE_NAME = /^[a-z][a-z0-9-]{0,31}$/;
const FIELD = /^(password|username|notes|private_key|public_key|totp|custom:.+)$/;
const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const METHOD = /^[A-Z][A-Z0-9-]{0,15}$/;
// eslint-disable-next-line no-control-regex
const REFERENCE = /^(ref:[^\u0000-\u001f]{1,200}|id:[0-9A-Za-z-]{1,64})$/;
const TOKEN = /^[A-Za-z0-9_-]{32,128}$/;
const PLACEHOLDER = /\{(value|field:([^}]{1,200}))\}/g;

/** Headers AKB owns; a route must not try to set them. */
const RESERVED_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "te",
  "trailer",
  "upgrade",
  "proxy-authorization",
  "proxy-connection",
  "x-akb-token",
]);

export const DEFAULT_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

export function parseRouteName(value: string): string {
  const name = value.trim();
  if (!ROUTE_NAME.test(name)) {
    throw new AkbError(
      "INVALID_ROUTE",
      "Use a lowercase route name: letters, digits and -, starting with a letter.",
      2,
    );
  }
  return name;
}

export function parseField(value: string): string {
  if (!FIELD.test(value)) {
    throw new AkbError("INVALID_ROUTE", "Choose a supported credential field.", 2);
  }
  return value;
}

export function parseReference(value: string): string {
  const ref = value.trim();
  if (!REFERENCE.test(ref)) {
    throw new AkbError("INVALID_ROUTE", "Use a reference such as ref:<name> or id:<uuid>.", 2);
  }
  return ref;
}

/** Accept only an origin plus optional base path; the proxy rebuilds the request path. */
export function parseUpstream(value: string, allowHttp = false): string {
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    throw new AkbError(
      "INVALID_ROUTE",
      "Provide an upstream URL such as https://api.example.com.",
      2,
    );
  }
  const https = url.protocol === "https:";
  if (!https && !(allowHttp && url.protocol === "http:")) {
    throw new AkbError(
      "INVALID_ROUTE",
      "The upstream must use https. Pass --allow-http only for a local test server.",
      2,
    );
  }
  if (url.username || url.password) {
    throw new AkbError("INVALID_ROUTE", "Do not put credentials in the upstream URL.", 2);
  }
  if (url.search || url.hash || url.host === "") {
    throw new AkbError("INVALID_ROUTE", "The upstream must not carry a query or fragment.", 2);
  }
  const base = url.pathname.replace(/\/+$/, "");
  return `${url.protocol}//${url.host}${base}`;
}

/** Parse `Name: template` from `--header`. */
export function parseHeaderOption(value: string): { name: string; template: string } {
  const colon = value.indexOf(":");
  if (colon <= 0) {
    throw new AkbError("INVALID_ROUTE", "Write --header as 'Name: value-template'.", 2);
  }
  const name = value.slice(0, colon).trim();
  const template = value.slice(colon + 1).trim();
  if (!HEADER_NAME.test(name)) {
    throw new AkbError("INVALID_ROUTE", "The header name is not a valid HTTP header name.", 2);
  }
  if (RESERVED_HEADERS.has(name.toLowerCase())) {
    throw new AkbError("INVALID_ROUTE", `AKB sets ${name} itself.`, 2);
  }
  // eslint-disable-next-line no-control-regex
  if (template === "" || /[\r\n\u0000-\u001f]/.test(template)) {
    throw new AkbError("INVALID_ROUTE", "The header template must be one line of text.", 2);
  }
  // A static header is fine; the route as a whole still has to carry a credential.
  placeholders(template);
  return { name, template };
}

export function parseMethod(value: string): string {
  const method = value.trim().toUpperCase();
  if (!METHOD.test(method)) {
    throw new AkbError("INVALID_ROUTE", "Provide a valid HTTP method.", 2);
  }
  return method;
}

/** The credential fields a header template reads, in the order they appear. */
export function placeholders(template: string): { name: string; field: string }[] {
  const found: { name: string; field: string }[] = [];
  PLACEHOLDER.lastIndex = 0;
  for (let match = PLACEHOLDER.exec(template); match; match = PLACEHOLDER.exec(template)) {
    const field = match[1] === "value" ? undefined : match[2];
    if (field === undefined) {
      found.push({ name: "value", field: "" });
      continue;
    }
    if (!FIELD.test(field)) {
      throw new AkbError("INVALID_ROUTE", `{field:${field}} is not a credential field.`, 2);
    }
    found.push({ name: `field:${field}`, field });
  }
  return found;
}

/** Every spec a route needs, with stable names for substitution. */
export function routeSpecs(route: ProxyRoute): { name: string; ref: string; field: string }[] {
  const specs = [{ name: "value", ref: route.ref, field: route.field }];
  const seen = new Set(["value"]);
  for (const header of route.headers) {
    for (const { name, field } of placeholders(header.template)) {
      if (field && !seen.has(name)) {
        seen.add(name);
        specs.push({ name, ref: route.ref, field });
      }
    }
  }
  return specs;
}

export function buildRoute(input: {
  name: string;
  upstream: string;
  ref: string;
  field?: string;
  headers: string[];
  methods?: string[];
  allowHttp?: boolean;
}): ProxyRoute {
  if (input.headers.length === 0) {
    throw new AkbError(
      "INVALID_ROUTE",
      "Add at least one --header that carries the credential.",
      2,
    );
  }
  const headers = input.headers.map(parseHeaderOption);
  const names = new Set<string>();
  for (const header of headers) {
    const lower = header.name.toLowerCase();
    if (names.has(lower)) {
      throw new AkbError("INVALID_ROUTE", `The header ${header.name} appears twice.`, 2);
    }
    names.add(lower);
  }
  const methods = (input.methods?.length ? input.methods : DEFAULT_METHODS).map(parseMethod);
  if (!headers.some((header) => placeholders(header.template).length > 0)) {
    throw new AkbError(
      "INVALID_ROUTE",
      "Use {value} or {field:<name>} in a header, or the route would carry no credential.",
      2,
    );
  }
  return {
    name: parseRouteName(input.name),
    upstream: parseUpstream(input.upstream, input.allowHttp === true),
    ref: parseReference(input.ref),
    field: parseField(input.field ?? "password"),
    headers,
    methods: [...new Set(methods)],
  };
}

function invalidConfig(): AkbError {
  return new AkbError("INVALID_ROUTE", "The proxy route file is invalid.", 2);
}

/** Validate a parsed configuration. Unknown shapes are rejected rather than ignored. */
export function validateConfig(value: unknown): ProxyConfig {
  if (!value || typeof value !== "object" || (value as ProxyConfig).version !== 1) {
    throw invalidConfig();
  }
  const routes = (value as ProxyConfig).routes;
  if (!Array.isArray(routes) || routes.length > 200) {
    throw invalidConfig();
  }
  const seen = new Set<string>();
  const parsed = routes.map((route) => {
    if (!route || typeof route !== "object") {
      throw invalidConfig();
    }
    const r = route as ProxyRoute;
    if (typeof r.name !== "string" || typeof r.upstream !== "string" || typeof r.ref !== "string") {
      throw invalidConfig();
    }
    if (
      !Array.isArray(r.headers) ||
      r.headers.length === 0 ||
      !Array.isArray(r.methods) ||
      r.methods.length === 0
    ) {
      throw invalidConfig();
    }
    let built: ProxyRoute;
    try {
      built = buildRoute({
        name: r.name,
        upstream: r.upstream,
        ref: r.ref,
        field: r.field,
        headers: r.headers.map((h) => `${h?.name}: ${h?.template}`),
        methods: r.methods,
        // A stored route may legitimately point at a plain-http test server.
        allowHttp: r.upstream.startsWith("http://"),
      });
    } catch {
      throw invalidConfig();
    }
    if (built.upstream !== r.upstream) {
      throw invalidConfig();
    }
    if (seen.has(built.name)) {
      throw invalidConfig();
    }
    seen.add(built.name);
    return built;
  });
  return { version: 1, routes: parsed };
}

export function loadRoutes(dir: string): ProxyConfig {
  const file = path.join(dir, PROXY_CONFIG_FILE);
  if (!fs.existsSync(file)) {
    return { version: 1, routes: [] };
  }
  let value: unknown;
  try {
    value = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw invalidConfig();
  }
  return validateConfig(value);
}

export function saveRoutes(dir: string, config: ProxyConfig) {
  const temp = path.join(dir, `.${PROXY_CONFIG_FILE}-${process.pid}.tmp`);
  const body = JSON.stringify(validateConfig(config), null, 2) + "\n";
  try {
    fs.writeFileSync(temp, body, { mode: 0o600, flag: "wx" });
    fs.renameSync(temp, path.join(dir, PROXY_CONFIG_FILE));
  } finally {
    fs.rmSync(temp, { force: true });
  }
}

/** Read the proxy's bearer token, or undefined when the proxy was never started. */
export function loadToken(dir: string): string | undefined {
  let text: string;
  try {
    text = fs.readFileSync(path.join(dir, PROXY_TOKEN_FILE), "utf8").trim();
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return undefined;
    }
    throw error;
  }
  if (!TOKEN.test(text)) {
    throw new AkbError("INVALID_TOKEN", "The proxy token file is invalid; rotate it.", 2);
  }
  return text;
}

/**
 * Create the token on first use. The token only authorises the local proxy, never the vault,
 * so it can be shown to the agent; it exists so that other local processes and browser pages
 * cannot reach the proxy by guessing its port.
 */
export function ensureToken(dir: string, rotate = false): string {
  const file = path.join(dir, PROXY_TOKEN_FILE);
  const existing = rotate ? undefined : loadToken(dir);
  if (existing) {
    return existing;
  }
  const token = randomBytes(32).toString("base64url");
  const temp = path.join(dir, `.${PROXY_TOKEN_FILE}-${process.pid}.tmp`);
  try {
    fs.writeFileSync(temp, token + "\n", { mode: 0o600, flag: "wx" });
    fs.renameSync(temp, file);
  } catch (error) {
    // Another process created it first; the file on disk wins so both processes agree.
    const raced = loadToken(dir);
    if (raced) {
      return raced;
    }
    throw error;
  } finally {
    fs.rmSync(temp, { force: true });
  }
  return token;
}

/** Compare in constant time so a local process cannot search for the token byte by byte. */
export function tokenMatches(given: string | undefined, expected: string): boolean {
  if (typeof given !== "string" || given.length !== expected.length) {
    return false;
  }
  return timingSafeEqual(Buffer.from(given, "utf8"), Buffer.from(expected, "utf8"));
}
