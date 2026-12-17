// Real local Vaultwarden integration. All accounts, secrets and data are disposable.
// The crypto below constructs an independent test fixture only; akb uses upstream crypto.
import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import {
  createCipheriv,
  createHash,
  createHmac,
  createPublicKey,
  generateKeyPairSync,
  pbkdf2Sync,
  randomBytes,
  randomUUID,
  verify,
} from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import * as http from "node:http";
import * as https from "node:https";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const exec = promisify(execFile);
const windows = process.platform === "win32";
// Every platform runs each command in its own process; there is no resident service.
// Linux keeps the session in a Secret Service when one is available and in a private file
// otherwise, so the session checks below run on both.
const helperName = windows ? "akb-credentials.exe" : "akb-keychain";
let binary = process.env.AKB_TEST_BINARY && path.resolve(process.env.AKB_TEST_BINARY);
const cli = fileURLToPath(new URL("../build-akb/akb.js", import.meta.url));
const home = mkdtempSync(path.join(tmpdir(), "akb-e2e-"));
const name = `akb-e2e-${process.pid}-${randomUUID()}`;
const tlsDir = path.join(home, "tls");
mkdirSync(tlsDir, { mode: 0o700 });
const certPath = path.join(tlsDir, "cert.pem");
// When this script itself runs inside a container, a published loopback port is not reachable.
// Then Vaultwarden is given a fixed address on a Docker network that the container has joined.
const vaultIp = process.env.AKB_TEST_VAULT_IP;
const vaultNetwork = process.env.AKB_TEST_DOCKER_NETWORK;
if (Boolean(vaultIp) !== Boolean(vaultNetwork)) {
  throw new Error("Set AKB_TEST_VAULT_IP and AKB_TEST_DOCKER_NETWORK together, or neither.");
}
execFileSync(
  "openssl",
  [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-days",
    "1",
    "-keyout",
    path.join(tlsDir, "key.pem"),
    "-out",
    certPath,
    "-subj",
    "/CN=localhost",
    "-addext",
    `subjectAltName=DNS:localhost,IP:127.0.0.1${vaultIp ? `,IP:${vaultIp}` : ""}`,
  ],
  { stdio: "pipe" },
);
const ca = readFileSync(certPath);
let proxy;
let interceptVaultRequest;
let dropVaultResponse;

// Forward the CLI's HTTPS requests to the test vault. The test can pause a sync or update
// another client's item immediately before forwarding a write.
async function startVaultProxy(base) {
  const key = readFileSync(path.join(tlsDir, "key.pem"));
  const vault = new URL(base);
  proxy = https.createServer({ key, cert: ca }, async (request, response) => {
    try {
      const url = new URL(request.url, vault);
      if (url.origin !== vault.origin) {
        response.writeHead(400).end();
        return;
      }
      if ((await interceptVaultRequest?.(request, response, url)) || response.destroyed) {
        return;
      }
      const upstream = https.request(
        url,
        { method: request.method, headers: { ...request.headers, host: url.host }, ca },
        (result) => {
          if (dropVaultResponse?.(request, url, result.statusCode)) {
            // Drop the reply only after consuming the real upstream response.
            result.on("end", () => response.destroy());
            result.on("error", () => response.destroy());
            result.resume();
            return;
          }
          response.writeHead(result.statusCode, result.headers);
          result.on("error", () => response.destroy());
          result.pipe(response);
        },
      );
      upstream.on("error", () => response.destroy());
      response.on("close", () => upstream.destroy());
      request.pipe(upstream);
    } catch {
      response.destroy();
    }
  });
  await new Promise((resolve, reject) => {
    proxy.once("error", reject);
    proxy.listen(0, "127.0.0.1", resolve);
  });
  return `https://127.0.0.1:${proxy.address().port}`;
}

async function stopVaultProxy() {
  if (proxy?.listening) {
    const closed = new Promise((resolve) => proxy.close(resolve));
    proxy.closeAllConnections();
    await closed;
  }
}

function fixtureFetch(url, options = {}) {
  return new Promise((resolve, reject) => {
    const body = options.body?.toString();
    const request = https.request(
      url,
      {
        method: options.method || "GET",
        ca,
        headers: {
          ...(body ? { "Content-Length": Buffer.byteLength(body) } : {}),
          ...(options.body instanceof URLSearchParams
            ? { "Content-Type": "application/x-www-form-urlencoded" }
            : {}),
          ...options.headers,
        },
      },
      (response) => {
        let text = "";
        response.setEncoding("utf8");
        response.on("data", (chunk) => {
          text += chunk;
        });
        response.on("error", reject);
        response.on("end", () =>
          resolve({
            status: response.statusCode,
            ok: response.statusCode >= 200 && response.statusCode < 300,
            text: async () => text,
            json: async () => JSON.parse(text),
          }),
        );
      },
    );
    request.on("error", reject);
    request.setTimeout(10000, () => request.destroy(new Error("Fixture request timeout")));
    request.end(body);
  });
}
const image =
  "vaultwarden/server@sha256:4fe17f415f90087377d37c755e0ea3cf189dcc6794e49cdd2a9adbb4937d9e1f";
const env = {
  ...process.env,
  AKB_HOME: home,
  NODE_EXTRA_CA_CERTS: certPath,
  AKB_IDLE_MS: "300000",
  AKB_MAX_MS: "3600000",
};
delete env.BW_SESSION;
if (binary) {
  const relocated = path.join(home, "standalone with spaces");
  mkdirSync(relocated);
  const cliName = windows ? "akb.exe" : "akb";
  copyFileSync(path.join(path.dirname(binary), helperName), path.join(relocated, helperName));
  copyFileSync(binary, path.join(relocated, cliName));
  binary = path.join(relocated, cliName);
  if (!windows) chmodSync(binary, 0o755);
  delete env.NODE_PATH;
  delete env.NODE_OPTIONS;
  // Only OS utilities are available: the product cannot find node, npm or bw in PATH.
  for (const name of Object.keys(env)) {
    if (name.toLowerCase() === "path") delete env[name];
  }
  env.PATH = windows ? path.join(process.env.SystemRoot, "System32") : "/usr/bin:/bin";
  console.log("Testing standalone binary with Node/npm/bw excluded from PATH");
}
const email = `akb-${randomUUID()}@example.test`;
const password = randomBytes(32).toString("base64");
const secret = randomBytes(24).toString("base64");
// An independent RFC 6238 implementation: it only checks what akb returns, akb does not use it.
const totpKey = randomBytes(20);
const base32 = (buffer) => {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const byte of buffer) bits += byte.toString(2).padStart(8, "0");
  return bits
    .match(/.{1,5}/g)
    .map((chunk) => alphabet[parseInt(chunk.padEnd(5, "0"), 2)])
    .join("");
};
const totpSeed = base32(totpKey);
const totpAt = (seconds) => {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(seconds / 30)));
  const digest = createHmac("sha1", totpKey).update(counter).digest();
  const offset = digest[digest.length - 1] & 15;
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
};
const loginUri = "https://example.test/login?next=path-that-must-not-be-shown";
let count = 0;
const pass = (name) => {
  count++;
  console.log(`PASS ${name}`);
};

async function akb(args, input, expected = 0) {
  let result;
  try {
    result = await new Promise((resolve, reject) => {
      const child = execFile(
        binary || process.execPath,
        binary ? args : [cli, ...args],
        {
          env,
          cwd: binary ? home : undefined,
          windowsHide: true,
          timeout: 90000,
          maxBuffer: 2 ** 20,
        },
        (error, stdout, stderr) =>
          error ? reject({ code: error.code, stdout, stderr }) : resolve({ stdout, stderr }),
      );
      child.stdin.end(input ?? "");
    });
    assert.equal(expected, 0);
  } catch (error) {
    assert.equal(
      error.code,
      expected,
      `Unexpected CLI exit ${error.code}: ${error.stdout || error.stderr}`,
    );
    result = error;
  }
  // `--raw` and `run` write something other than an AKB JSON reply to stdout.
  const plain = args.includes("--raw") || args.includes("run");
  return { ...result, json: plain ? undefined : JSON.parse(result.stdout) };
}

/** Talk to `akb mcp` the way an agent harness does: JSON-RPC lines in, JSON-RPC lines out. */
async function mcp(messages, commandArgs = ["mcp"]) {
  const child = spawn(binary || process.execPath, [...(binary ? [] : [cli]), ...commandArgs], {
    env,
    cwd: binary ? home : undefined,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => (stdout += chunk));
  child.stderr.on("data", (chunk) => (stderr += chunk));
  const closed = new Promise((resolve) => child.once("close", resolve));
  const timer = setTimeout(() => child.kill(), 120_000);
  child.stdin.end(messages.map((message) => JSON.stringify(message)).join("\n") + "\n");
  await closed;
  clearTimeout(timer);
  const replies = new Map();
  for (const line of stdout.split("\n").filter(Boolean)) {
    const reply = JSON.parse(line); // Standard output carries nothing but protocol messages.
    replies.set(reply.id, reply);
  }
  return { replies, stdout, stderr };
}

const toolCall = (id, name, args) => ({
  jsonrpc: "2.0",
  id,
  method: "tools/call",
  params: { name, arguments: args },
});
const toolBody = (reply) => JSON.parse(reply.result.content[0].text);

async function waitForWindowsScreen(status) {
  const helper = path.join(binary ? path.dirname(binary) : path.dirname(cli), helperName);
  const until = Date.now() + 180_000;
  while (Date.now() < until) {
    const exit = await exec(helper, ["screen"], { env, windowsHide: true, timeout: 5000 }).then(
      () => 0,
      (error) => error.code,
    );
    if (exit === status) return;
    await new Promise((resolve) => setTimeout(resolve, 300));
  }
  throw new Error(`Windows screen transition not observed (expected status ${status})`);
}

function encrypt(value, key) {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  const data = Buffer.concat([cipher.update(value), cipher.final()]);
  const mac = createHmac("sha256", key.subarray(32))
    .update(Buffer.concat([iv, data]))
    .digest();
  return `2.${iv.toString("base64")}|${data.toString("base64")}|${mac.toString("base64")}`;
}

try {
  execFileSync(
    "docker",
    [
      "run",
      "-d",
      "--rm",
      "--name",
      name,
      ...(vaultIp ? ["--network", vaultNetwork, "--ip", vaultIp] : ["-p", "127.0.0.1::80"]),
      "-e",
      "I_REALLY_WANT_VOLATILE_STORAGE=true",
      "-e",
      "SIGNUPS_ALLOWED=true",
      "-e",
      "SIGNUPS_VERIFY=false",
      "-e",
      "LOGIN_RATELIMIT_MAX_BURST=100",
      "-v",
      `${tlsDir}:/tls:ro`,
      "-e",
      'ROCKET_TLS={certs="/tls/cert.pem",key="/tls/key.pem"}',
      "-e",
      "DOMAIN=https://localhost",
      "-e",
      "LOG_LEVEL=error",
      image,
    ],
    { stdio: "pipe" },
  );
  const binding = vaultIp
    ? `${vaultIp}:80`
    : execFileSync("docker", ["port", name, "80/tcp"], { encoding: "utf8" }).trim();
  const base = `https://${binding}`;
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fixtureFetch(`${base}/alive`)).ok) {
        break;
      }
    } catch {}
    if (i === 99) {
      throw new Error("Vaultwarden did not become ready");
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  async function api(route, data, token) {
    const response = await fixtureFetch(base + route, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(data),
    });
    if (!response.ok) {
      throw new Error(`Fixture request ${route}: HTTP ${response.status}`);
    }
    const text = await response.text();
    return text ? JSON.parse(text) : null;
  }
  const master = pbkdf2Sync(password, email, 600000, 32, "sha256");
  const hash = pbkdf2Sync(master, password, 1, 32, "sha256").toString("base64");
  const stretch = Buffer.concat(
    ["enc", "mac"].map((info) =>
      createHmac("sha256", master)
        .update(Buffer.concat([Buffer.from(info), Buffer.from([1])]))
        .digest(),
    ),
  );
  const userKey = randomBytes(64);
  const keys = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "der" },
    privateKeyEncoding: { type: "pkcs8", format: "der" },
  });
  const verification = await api("/identity/accounts/register/send-verification-email", {
    email,
    name: "AKB E2E",
  });
  await api("/identity/accounts/register/finish", {
    email,
    emailVerificationToken: verification,
    masterPasswordHash: hash,
    key: encrypt(userKey, stretch),
    kdf: 0,
    kdfIterations: 600000,
    keys: {
      publicKey: keys.publicKey.toString("base64"),
      encryptedPrivateKey: encrypt(keys.privateKey, userKey),
    },
  });
  const response = await fixtureFetch(`${base}/identity/connect/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "password",
      username: email,
      password: hash,
      scope: "api offline_access",
      client_id: "cli",
      deviceType: "23",
      deviceIdentifier: randomUUID(),
      deviceName: "AKB Fixture",
    }),
  });
  assert.equal(response.status, 200, "Fixture authentication failed");
  const { access_token: token } = await response.json();
  const userId = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString()).sub;
  const seed = {
    encryptedFor: userId,
    type: 1,
    name: encrypt(Buffer.from("AKB Fixture"), userKey),
    login: {
      username: encrypt(Buffer.from("fixture-user"), userKey),
      password: encrypt(Buffer.from(secret), userKey),
      totp: encrypt(Buffer.from(totpSeed), userKey),
      uris: [{ uri: encrypt(Buffer.from(loginUri), userKey), match: null }],
    },
    fields: [
      {
        type: 0,
        name: encrypt(Buffer.from("agentkeybox.ref"), userKey),
        value: encrypt(Buffer.from("test/account"), userKey),
      },
    ],
    favorite: false,
    reprompt: 0,
  };
  const item = await api("/api/ciphers", seed, token);
  // A passkey: a real P-256 key the test keeps the public half of, to check signatures.
  const passkeyPair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const passkeyCredentialId = randomBytes(16);
  const passkeyRp = "example.test";
  const passkeyField = (value) => encrypt(Buffer.from(String(value)), userKey);
  await api(
    "/api/ciphers",
    {
      encryptedFor: userId,
      type: 1,
      name: encrypt(Buffer.from("AKB Passkey"), userKey),
      login: {
        username: encrypt(Buffer.from("passkey-user"), userKey),
        fido2Credentials: [
          {
            credentialId: passkeyField("b64." + passkeyCredentialId.toString("base64url")),
            keyType: passkeyField("public-key"),
            keyAlgorithm: passkeyField("ECDSA"),
            keyCurve: passkeyField("P-256"),
            keyValue: passkeyField(
              passkeyPair.privateKey.export({ type: "pkcs8", format: "der" }).toString("base64url"),
            ),
            rpId: passkeyField(passkeyRp),
            rpName: passkeyField("Example"),
            userHandle: passkeyField(randomBytes(16).toString("base64url")),
            userName: passkeyField("passkey-user"),
            userDisplayName: passkeyField("Passkey User"),
            counter: passkeyField("0"),
            discoverable: passkeyField("true"),
            creationDate: new Date().toISOString(),
          },
        ],
      },
      fields: [
        {
          type: 0,
          name: encrypt(Buffer.from("agentkeybox.ref"), userKey),
          value: encrypt(Buffer.from("test/passkey"), userKey),
        },
      ],
      favorite: false,
      reprompt: 0,
    },
    token,
  );
  const ref = `id:${item.id}`;
  assert.ok(item.id);
  pass("temporary Vaultwarden account and independently encrypted fixture");

  const cliBase = await startVaultProxy(base);
  await akb(["config", "server", "http://localhost", "--json"], undefined, 2);
  await akb(["config", "server", cliBase, "--json"]);
  const rejected = await akb(
    ["auth", "login", "--email", email, "--password-stdin", "--json"],
    "wrong-password",
    3,
  );
  assert.equal(rejected.json.error.code, "LOGIN_FAILED");
  assert.equal((await akb(["status", "--json"])).json.data.status, "unauthenticated");
  pass("HTTPS required and failed login leaves no active account");
  assert.equal(
    (await akb(["auth", "login", "--email", email, "--password-stdin", "--json"], password)).json
      .data.status,
    "unlocked",
  );
  pass("source-integrated login (no bw process)");
  assert.equal((await akb(["auth", "status", "--json"])).json.data.status, "unlocked");
  pass("separate CLI calls restore the unlocked session");
  const screenState = (await akb(["status", "--json"])).json.data.screen_state;
  if (windows || process.platform === "darwin") {
    assert.equal(screenState, "unlocked");
    pass("CLI recognizes the active desktop session");
  } else {
    // This environment has no local graphical logind session, so the lock gate stays off.
    assert.equal(screenState, "not_applicable");
    pass("CLI runs in the foreground on Linux");
  }
  // API key login: fetch the account's personal API key with the session token, then log in
  // again using it. The secret only ever travels over stdin.
  // The endpoint needs the master password hash (upstream SecretVerificationRequest), and
  // Vaultwarden answers with only the secret; the client id is derived from the user id.
  const apiKeyResponse = await fixtureFetch(`${base}/api/accounts/api-key`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ masterPasswordHash: hash }),
  });
  assert.equal(apiKeyResponse.ok, true, "The api-key endpoint rejected the master password hash");
  const apiKey = await apiKeyResponse.json();
  const clientSecret = apiKey.apiKey ?? apiKey.ApiKeyClientSecret ?? apiKey.apiKeyClientSecret;
  const clientId = apiKey.ApiKeyClientId ?? apiKey.apiKeyClientId ?? `user.${userId}`;
  assert.ok(clientSecret, "The api-key endpoint returned a secret");
  await akb(["auth", "logout", "--json"]);
  assert.equal((await akb(["status", "--json"])).json.data.status, "unauthenticated");
  const apiLogin = await akb(
    ["auth", "login", "--apikey", "--client-id", clientId, "--client-secret-stdin", "--json"],
    clientSecret,
  );
  // A personal API key authenticates the account but does not decrypt the user key: the
  // vault ends up Locked, not Unlocked. That matches upstream (only Key Connector accounts
  // unlock here), so assert the account is authenticated and then unlock with the password.
  assert.ok(["locked", "unlocked"].includes(apiLogin.json.data.status));
  assert.equal(apiLogin.json.data.email, email, "API key login identifies the account");
  pass("API key login authenticates the account without a master password");
  // The API key login persists the client credentials, and a Vaultwarden API-key token
  // cannot sync the vault. Log out and log back in with the master password so the rest of
  // the run uses a normal session.
  await akb(["auth", "logout", "--json"]);
  await akb(["auth", "login", "--email", email, "--password-stdin", "--json"], password);
  assert.equal((await akb(["status", "--json"])).json.data.status, "unlocked");
  await akb(["sync", "--json"]);
  const list = await akb(["account", "list", "--json"]);
  const fixtureEntry = list.json.data.find((entry) => entry.ref === "test/account");
  assert.equal(fixtureEntry?.name, "AKB Fixture", "Fixture reference must survive sync");
  assert.equal(list.json.data.length, 2, "The account and the passkey login are listed");
  assert.ok(!list.stdout.includes(secret));
  assert.equal(
    (await akb(["credential", "get", "ref:test/account", "--field", "password", "--raw"])).stdout,
    secret,
  );
  pass("sync, redacted discovery, exact reference and plaintext field retrieval");
  for (let i = 0; i < 10; i++) {
    assert.equal(
      (await akb(["credential", "get", "ref:test/account", "--field", "password", "--raw"])).stdout,
      secret,
    );
  }
  pass("ten consecutive fresh sync and field reads");

  // `akb run` injects values into the child process and never prints them itself. The child
  // is the test runner's own Node, started by absolute path because PATH may be restricted.
  const injected = await akb([
    "run",
    "--env",
    "TOKEN=ref:test/account",
    "--env",
    "FIXTURE_USER=ref:test/account#username",
    "--",
    process.execPath,
    "-e",
    `process.stdout.write(String(process.env.TOKEN === ${JSON.stringify(secret)} && ` +
      `process.env.FIXTURE_USER === "fixture-user") + "|"); console.log(process.env.TOKEN)`,
  ]);
  assert.equal(
    injected.stdout,
    "true|[REDACTED:TOKEN]\n",
    "Child sees exact values; output is redacted",
  );
  assert.ok(!injected.stdout.includes(secret) && !injected.stderr.includes(secret));
  await akb(
    ["run", "--env", "TOKEN=ref:test/account", "--", process.execPath, "-e", "process.exit(3)"],
    undefined,
    3,
  );
  const unresolved = await akb(
    [
      "--json",
      "run",
      "--env",
      "TOKEN=ref:test/missing",
      "--",
      process.execPath,
      "-e",
      "console.log('ran')",
    ],
    undefined,
    5,
  );
  assert.equal(JSON.parse(unresolved.stdout).error.code, "NOT_FOUND");
  assert.ok(
    !unresolved.stdout.includes("ran"),
    "A command is never started when a reference fails",
  );
  pass("run injects exact values, redacts output, passes exit codes and fails closed");

  // `akb proxy` keeps the value out of the agent's process entirely: the agent calls a local
  // HTTP route, AKB attaches the credential on the way to the upstream. The upstream here is a
  // plain-http echo server on loopback, which `--allow-http` exists for.
  const upstreamSeen = [];
  const upstreamServer = http.createServer((upstreamRequest, upstreamResponse) => {
    let body = "";
    upstreamRequest.setEncoding("utf8");
    upstreamRequest.on("data", (chunk) => (body += chunk));
    upstreamRequest.on("end", () => {
      upstreamSeen.push({
        url: upstreamRequest.url,
        method: upstreamRequest.method,
        headers: upstreamRequest.headers,
        body,
      });
      upstreamResponse.writeHead(200, { "content-type": "application/json" });
      // Echo the credential back: the proxy must redact it before the agent sees it.
      upstreamResponse.end(JSON.stringify({ echo: upstreamRequest.headers.authorization ?? "" }));
    });
  });
  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  const addedRoute = await akb([
    "proxy",
    "route",
    "add",
    "fixture",
    "--upstream",
    `http://127.0.0.1:${upstreamPort}`,
    "--ref",
    "ref:test/account",
    "--header",
    "Authorization: Bearer {value}",
    "--header",
    "X-Static: akb",
    "--allow-http",
    "--json",
  ]);
  assert.equal(addedRoute.json.data.name, "fixture");
  assert.ok(!addedRoute.stdout.includes(secret), "A route stores a reference, never a value");
  const listedRoutes = await akb(["proxy", "route", "list", "--json"]);
  assert.equal(listedRoutes.json.data.routes[0].ref, "ref:test/account");
  assert.ok(!listedRoutes.stdout.includes(secret), "Listing routes shows no credential value");
  const proxyToken = (await akb(["proxy", "token", "--json"])).json.data.token;
  assert.ok(proxyToken.length >= 32);

  const proxyChild = spawn(
    binary || process.execPath,
    [...(binary ? [] : [cli]), "proxy", "start", "--port", "0", "--json"],
    { env, cwd: binary ? home : undefined, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] },
  );
  let proxyOut = "";
  let proxyErr = "";
  proxyChild.stderr.on("data", (chunk) => (proxyErr += chunk));
  const proxyReady = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`proxy did not start: ${proxyErr}`)), 30_000);
    proxyChild.stdout.on("data", (chunk) => {
      proxyOut += chunk;
      const line = proxyOut.split("\n").find(Boolean);
      if (line) {
        clearTimeout(timer);
        resolve(JSON.parse(line).data.url);
      }
    });
    proxyChild.once("exit", (code) => reject(new Error(`proxy exited ${code}: ${proxyErr}`)));
  });
  const proxyRequest = (path, headers = {}) =>
    new Promise((resolve, reject) => {
      const local = new URL(path, proxyReady);
      const request = http.request(
        {
          hostname: local.hostname,
          port: local.port,
          path: local.pathname + local.search,
          headers,
        },
        (response) => {
          let text = "";
          response.setEncoding("utf8");
          response.on("data", (chunk) => (text += chunk));
          response.on("end", () => resolve({ status: response.statusCode, text }));
        },
      );
      request.on("error", reject);
      request.end();
    });
  try {
    assert.equal((await proxyRequest("/fixture/echo")).status, 401, "The proxy requires its token");
    const proxied = await proxyRequest("/fixture/echo?page=2", { "X-AKB-Token": proxyToken });
    assert.equal(proxied.status, 200);
    assert.equal(upstreamSeen.at(-1).url, "/echo?page=2");
    assert.equal(upstreamSeen.at(-1).headers.authorization, `Bearer ${secret}`);
    assert.equal(upstreamSeen.at(-1).headers["x-static"], "akb");
    assert.ok(!proxied.text.includes(secret), "The agent never receives the value");
    assert.ok(proxied.text.includes("[REDACTED:fixture]"), "A leaked echo is redacted");
    assert.ok(!proxyOut.includes(secret) && !proxyErr.includes(secret));
    assert.equal((await akb(["status", "--json"])).json.data.status, "unlocked");
    pass("proxy attaches the credential on the wire, redacts echoes and stays unlocked");
    const stateFile = path.join(home, "profiles", "default", "proxy-state.json");
    assert.ok(existsSync(stateFile), "A running proxy leaves a state file for stop/status");
    assert.equal((await akb(["proxy", "status", "--json"])).json.data.running, true);
    // Stopping through the CLI must end the process and remove the state file.
    await akb(["proxy", "stop", "--json"]);
    const exited = new Promise((resolve) => proxyChild.once("exit", resolve));
    if (proxyChild.exitCode === null) {
      await exited;
    }
    assert.ok(!existsSync(stateFile), "Stopping the proxy removes its state file");
    assert.equal((await akb(["proxy", "status", "--json"])).json.data.running, false);
    pass("proxy stop ends the process and clears the state file");
  } finally {
    if (proxyChild.exitCode === null) {
      proxyChild.kill();
      await new Promise((resolve) => proxyChild.once("exit", resolve));
    }
    await new Promise((resolve) => upstreamServer.close(resolve));
  }
  const proxyAudit = readFileSync(path.join(home, "profiles", "default", "audit.log"), "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line))
    .filter((entry) => entry.op === "proxy");
  assert.equal(proxyAudit.at(-1).path, "/echo", "The audit records the path, not the query");
  assert.equal(proxyAudit.at(-1).route, "fixture");
  assert.ok(
    !proxyAudit.some((entry) => JSON.stringify(entry).includes(secret)),
    "The audit log never holds a value",
  );
  pass("proxy audit records route, method and path without the query or the value");

  const matched = await akb([
    "account",
    "list",
    "--url",
    "https://example.test/anything",
    "--json",
  ]);
  assert.equal(matched.json.data.length, 1);
  assert.deepEqual(matched.json.data[0].uris, ["https://example.test"]);
  assert.ok(matched.json.data[0].credential_fields.includes("totp"));
  for (const hidden of ["path-that-must-not-be-shown", secret, totpSeed]) {
    assert.ok(!matched.stdout.includes(hidden), "Discovery output never includes secrets or paths");
  }
  assert.deepEqual((await akb(["account", "list", "--url", "other.test", "--json"])).json.data, []);
  await akb(["account", "list", "--url", "http://", "--json"], undefined, 2);
  pass("account list --url matches by vault domain rules and reveals only origins");

  const domainSettings = await fixtureFetch(`${base}/api/settings/domains`, {
    method: "PUT",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      equivalentDomains: [["example.test", "example.net"]],
      excludedGlobalEquivalentDomains: [],
    }),
  });
  assert.ok(domainSettings.ok, "Vaultwarden accepts the equivalent-domain rule");
  const alias = await akb(["account", "list", "--url", "https://example.net", "--json"]);
  assert.deepEqual(
    alias.json.data.map((entry) => entry.id),
    [item.id],
  );
  pass("URL lookup syncs and applies custom equivalent domains");

  const before = Math.floor(Date.now() / 1000);
  const otp = await akb(["credential", "get", "ref:test/account", "--field", "totp", "--json"]);
  const after = Math.floor(Date.now() / 1000);
  assert.ok(
    [totpAt(before), totpAt(after)].includes(otp.json.data.value),
    "TOTP code matches an independent RFC 6238 computation",
  );
  assert.ok(otp.json.data.expires_in >= 1 && otp.json.data.expires_in <= 30);
  const injectedOtp = await akb([
    "run",
    "--env",
    "OTP=ref:test/account#totp",
    "--",
    process.execPath,
    "-e",
    "process.stdout.write(/^\\d{6}$/.test(process.env.OTP) ? 'ok|' : 'bad|'); console.log(process.env.OTP)",
  ]);
  assert.equal(injectedOtp.stdout, "ok|[REDACTED:OTP]\n");
  pass("totp is exact, reports its lifetime, and can be injected without being shown");

  // Writes go through the upstream SDK. Generated and rotated values are only ever read back
  // with an explicit `credential get`; the write commands themselves never print them.
  const created = await akb([
    "item",
    "create",
    "--name",
    "AKB Created",
    "--ref",
    "test/created",
    "--username",
    "bot",
    "--url",
    "created.test",
    "--generate-password",
    "--length",
    "32",
    "--json",
  ]);
  assert.equal(created.json.data.created, true);
  assert.equal(created.json.data.ref, "test/created");
  assert.deepEqual(created.json.data.uris, ["https://created.test"]);
  const generated = (
    await akb(["credential", "get", "ref:test/created", "--field", "password", "--raw"])
  ).stdout;
  assert.equal(generated.length, 32);
  assert.ok(!created.stdout.includes(generated), "Create never prints the generated password");
  assert.equal(
    (await akb(["credential", "get", "ref:test/created", "--field", "username", "--raw"])).stdout,
    "bot",
  );
  assert.equal(
    (await akb(["account", "list", "--url", "https://created.test/signin", "--json"])).json.data
      .length,
    1,
  );
  const duplicateRef = await akb(
    ["item", "create", "--name", "Again", "--ref", "test/created", "--generate-password", "--json"],
    undefined,
    6,
  );
  assert.equal(duplicateRef.json.error.code, "REF_EXISTS");
  await akb(["item", "create", "--name", "x", "--ref", "test/none", "--json"], undefined, 2);
  const given = randomBytes(18).toString("base64");
  await akb(
    ["item", "create", "--name", "Given", "--ref", "test/given", "--password-stdin", "--json"],
    given + "\n",
  );
  assert.equal(
    (await akb(["credential", "get", "ref:test/given", "--field", "password", "--raw"])).stdout,
    given,
    "A password from standard input is stored exactly, without its trailing newline",
  );
  pass("item create stores generated and given passwords, refuses duplicate references");

  const rotated = await akb([
    "item",
    "set",
    "ref:test/created",
    "--field",
    "password",
    "--generate",
  ]);
  assert.ok(!rotated.stdout.includes(generated));
  const regenerated = (
    await akb(["credential", "get", "ref:test/created", "--field", "password", "--raw"])
  ).stdout;
  assert.equal(regenerated.length, 24);
  assert.notEqual(regenerated, generated);
  const rotatedValue = randomBytes(18).toString("base64");
  await akb(
    ["item", "set", "ref:test/created", "--field", "password", "--stdin"],
    rotatedValue + "\n",
  );
  assert.equal(
    (await akb(["credential", "get", "ref:test/created", "--field", "password", "--raw"])).stdout,
    rotatedValue,
  );
  await akb(
    ["item", "set", "ref:test/missing", "--field", "password", "--generate", "--json"],
    undefined,
    5,
  );
  await akb(
    ["item", "set", "ref:test/created", "--field", "custom:agentkeybox.ref", "--stdin", "--json"],
    "other",
    2,
  );
  pass("item set rotates a password, generated or given, and refuses unknown or reserved targets");

  // Changing one field must leave the rest of the item as it was, including what akb never reads.
  await akb(
    ["item", "set", "ref:test/account", "--field", "custom:environment", "--stdin"],
    "prod",
  );
  assert.equal(
    (await akb(["credential", "get", "ref:test/account", "--field", "custom:environment", "--raw"]))
      .stdout,
    "prod",
  );
  const kept = await akb(["account", "list", "--url", "https://example.test/anything", "--json"]);
  assert.equal(kept.json.data[0].ref, "test/account");
  assert.equal(kept.json.data[0].username, "fixture-user");
  assert.ok(kept.json.data[0].credential_fields.includes("totp"));
  assert.equal(
    (await akb(["credential", "get", "ref:test/account", "--field", "password", "--raw"])).stdout,
    secret,
  );
  const keptOtp = await akb(["credential", "get", "ref:test/account", "--field", "totp", "--json"]);
  // The read happens in its own process, so the 30-second window can roll over while it
  // runs. Accept any window from just before the call to just after it.
  const otpNow = Math.floor(Date.now() / 1000);
  assert.ok(
    [otpNow - 31, otpNow - 30, otpNow - 1, otpNow, otpNow + 1].some(
      (second) => totpAt(second) === keptOtp.json.data.value,
    ),
  );
  pass("a single-field change preserves the reference, address, username, password and totp");

  // SSH key items. The fixture key pair is made here only to have a known private key to
  // import; the expected OpenSSH public key is derived independently of the SDK.
  const sshFixture = () => {
    const pair = generateKeyPairSync("ed25519");
    const spki = pair.publicKey.export({ type: "spki", format: "der" });
    const raw = spki.subarray(spki.length - 32);
    const blob = Buffer.concat([
      Buffer.from([0, 0, 0, 11]),
      Buffer.from("ssh-ed25519"),
      Buffer.from([0, 0, 0, 32]),
      raw,
    ]);
    return {
      pem: pair.privateKey.export({ type: "pkcs8", format: "pem" }),
      openSshPublic: `ssh-ed25519 ${blob.toString("base64")}`,
    };
  };
  const sshField = (ref, field) =>
    akb(["credential", "get", `ref:${ref}`, "--field", field, "--raw"]).then((r) => r.stdout);
  const sshGen = await akb([
    "item",
    "create",
    "--type",
    "ssh",
    "--name",
    "AKB SSH",
    "--ref",
    "test/ssh-gen",
    "--generate-key",
    "--json",
  ]);
  assert.equal(sshGen.json.data.created, true);
  assert.ok(sshGen.json.data.credential_fields.includes("private_key"));
  assert.ok(sshGen.json.data.credential_fields.includes("public_key"));
  const genPrivate = await sshField("test/ssh-gen", "private_key");
  assert.match(genPrivate, /^-----BEGIN OPENSSH PRIVATE KEY-----/);
  const genPublic = await sshField("test/ssh-gen", "public_key");
  assert.match(genPublic, /^ssh-ed25519 /);
  assert.ok(!sshGen.stdout.includes(genPrivate), "Create never prints the generated private key");
  await akb(
    [
      "item",
      "create",
      "--type",
      "ssh",
      "--name",
      "Again",
      "--ref",
      "test/ssh-gen",
      "--generate-key",
      "--json",
    ],
    undefined,
    6,
  );
  await akb(
    [
      "item",
      "create",
      "--type",
      "ssh",
      "--name",
      "x",
      "--ref",
      "test/ssh-x",
      "--generate-key",
      "--username",
      "me",
      "--json",
    ],
    undefined,
    2,
  );
  const fixture = sshFixture();
  await akb(
    [
      "item",
      "create",
      "--type",
      "ssh",
      "--name",
      "AKB SSH Import",
      "--ref",
      "test/ssh-import",
      "--private-key-stdin",
      "--json",
    ],
    fixture.pem,
  );
  assert.ok(
    (await sshField("test/ssh-import", "public_key")).startsWith(fixture.openSshPublic),
    "The stored public key belongs to the imported private key",
  );
  assert.match(
    await sshField("test/ssh-import", "private_key"),
    /^-----BEGIN OPENSSH PRIVATE KEY-----/,
  );
  const badKey = await akb(
    [
      "item",
      "create",
      "--type",
      "ssh",
      "--name",
      "Bad",
      "--ref",
      "test/ssh-bad",
      "--private-key-stdin",
      "--json",
    ],
    "not a key\n",
    2,
  );
  assert.equal(badKey.json.error.code, "INVALID_SSH_KEY");
  assert.ok(!badKey.stdout.includes("not a key") && !badKey.stderr.includes("not a key"));
  pass("item create --type ssh stores generated and imported key pairs without printing them");

  await akb(["item", "set", "ref:test/ssh-gen", "--field", "private_key", "--generate"]);
  const rotatedPublic = await sshField("test/ssh-gen", "public_key");
  assert.match(rotatedPublic, /^ssh-ed25519 /);
  assert.notEqual(rotatedPublic, genPublic);
  const fixture2 = sshFixture();
  await akb(["item", "set", "ref:test/ssh-gen", "--field", "private_key", "--stdin"], fixture2.pem);
  assert.ok((await sshField("test/ssh-gen", "public_key")).startsWith(fixture2.openSshPublic));
  await akb(
    ["item", "set", "ref:test/created", "--field", "private_key", "--generate", "--json"],
    undefined,
    10,
  );
  await akb(
    ["item", "set", "ref:test/ssh-gen", "--field", "public_key", "--stdin", "--json"],
    "x",
    2,
  );
  pass("item set replaces an SSH key pair by generation or import, and refuses other targets");

  const sshInjected = await akb([
    "run",
    "--env",
    "SSH_KEY=ref:test/ssh-gen#private_key",
    "--",
    process.execPath,
    "-e",
    `process.stdout.write(String(process.env.SSH_KEY.startsWith("-----BEGIN OPENSSH PRIVATE KEY-----")) + "|"); console.log(process.env.SSH_KEY)`,
  ]);
  assert.equal(
    sshInjected.stdout,
    "true|[REDACTED:SSH_KEY]\n",
    "Child sees the exact private key; multi-line output is redacted as a whole",
  );
  pass("run injects an SSH private key and redacts it from the output");

  const seedBytes = randomBytes(20);
  await akb(
    ["item", "set", "ref:test/created", "--field", "totp", "--stdin"],
    base32(seedBytes) + "\n",
  );
  const createdOtp = await akb([
    "credential",
    "get",
    "ref:test/created",
    "--field",
    "totp",
    "--json",
  ]);
  assert.match(createdOtp.json.data.value, /^\d{6}$/);
  const badSeed = await akb(
    ["item", "set", "ref:test/created", "--field", "totp", "--stdin", "--json"],
    "%%% not a seed %%%",
    2,
  );
  assert.equal(badSeed.json.error.code, "INVALID_TOTP");
  pass("a totp seed is checked before it is stored");

  // Delete moves to the trash: the server still has the item, and its reference is free again.
  const trashed = await akb(["item", "delete", "ref:test/given", "--json"]);
  assert.equal(trashed.json.data.deleted, true);
  assert.equal(trashed.json.data.ref, "test/given");
  const stored = await fixtureFetch(`${base}/api/ciphers/${trashed.json.data.id}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.ok(stored.ok, "The server still holds a deleted item");
  assert.ok((await stored.json()).deletedDate, "The server marks it as deleted");
  await akb(["credential", "get", "ref:test/given", "--field", "password", "--json"], undefined, 5);
  assert.equal(
    (await akb(["account", "list", "--search", "Given", "--json"])).json.data.length,
    0,
    "A deleted item is no longer listed",
  );
  await akb(
    ["item", "create", "--name", "Given again", "--ref", "test/given", "--generate-password"],
    undefined,
  );
  await akb(["item", "delete", "ref:test/missing", "--json"], undefined, 5);
  for (const inexact of ["Given", "ref:"]) {
    await akb(["item", "delete", inexact, "--json"], undefined, 2);
  }
  pass("item delete moves a login to the trash and frees its reference");

  // The trash can be listed, and a deleted login comes back unless its reference was reused.
  const inTrash = await akb(["account", "list", "--trashed", "--search", "Given", "--json"]);
  assert.equal(inTrash.json.data.length, 1);
  assert.equal(inTrash.json.data[0].id, trashed.json.data.id);
  assert.ok(Date.parse(inTrash.json.data[0].deleted_at) > 0);
  assert.ok(!inTrash.stdout.includes(given), "Listing the trash shows no values");
  const reused = await akb(["item", "restore", "ref:test/given", "--json"], undefined, 6);
  assert.equal(reused.json.error.code, "REF_EXISTS", "A reused reference cannot be restored over");
  await akb(["item", "delete", "ref:test/given", "--json"]);
  // Both logins named test/given are in the trash now, so the name alone no longer picks one.
  const both = await akb(["item", "restore", "ref:test/given", "--json"], undefined, 6);
  assert.equal(both.json.error.code, "AMBIGUOUS_MATCH");
  const restored = await akb(["item", "restore", `id:${trashed.json.data.id}`, "--json"]);
  assert.equal(restored.json.data.restored, true);
  assert.ok(!restored.stdout.includes(given));
  const back = await fixtureFetch(`${base}/api/ciphers/${trashed.json.data.id}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.equal((await back.json()).deletedDate, null, "The server no longer marks it as deleted");
  assert.equal(
    (await akb(["credential", "get", "ref:test/given", "--field", "password", "--raw"])).stdout,
    given,
    "The restored login keeps its original password",
  );
  await akb(["item", "restore", "ref:test/missing", "--json"], undefined, 5);
  await akb(["item", "restore", "test/given", "--json"], undefined, 2);
  pass("item restore brings a login back from the trash, unless its reference was reused");

  // The MCP server: discovery, run with redaction, generated-only writes, and no values out.
  const initialize = {
    jsonrpc: "2.0",
    id: 0,
    method: "initialize",
    params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "e2e" } },
  };
  const listed = await mcp([
    initialize,
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    toolCall(2, "akb_find", { url: "https://example.net/anything" }),
    toolCall(3, "akb_show", { ref: "ref:test/account" }),
    toolCall(4, "akb_run", {
      env: [{ name: "TOKEN", ref: "ref:test/account" }],
      command: [
        process.execPath,
        "-e",
        `process.stdout.write(String(process.env.TOKEN === ${JSON.stringify(secret)}) + "|"); ` +
          "console.log(process.env.TOKEN)",
      ],
    }),
    toolCall(5, "akb_run", {
      env: [{ name: "OTP", ref: "ref:test/account", field: "totp" }],
      command: [process.execPath, "-e", "console.log(/^\\d{6}$/.test(process.env.OTP))"],
    }),
    toolCall(6, "akb_run", {
      env: [
        { name: "GOOD", ref: "ref:test/account" },
        { name: "TOKEN", ref: "ref:test/missing" },
      ],
      command: [process.execPath, "-e", "console.log('ran')"],
    }),
    toolCall(7, "akb_run", {
      env: [{ name: "TOKEN", ref: "ref:test/account" }],
      command: [process.execPath, "-e", "setInterval(() => {}, 1000)"],
      timeout_seconds: 2,
    }),
    toolCall(9, "akb_run", {
      cwd: realpathSync(home),
      env: [{ name: "TOKEN", ref: "ref:test/account" }],
      command: [process.execPath, "-e", "console.log(process.cwd()); process.exit(124)"],
    }),
    toolCall(10, "akb_find", { query: "typo" }),
    toolCall(8, "akb_run", {
      env: [{ name: "TOKEN", ref: "ref:test/account" }],
      command: [
        process.execPath,
        "-e",
        "process.stdin.on('end', () => console.log('no input')).resume()",
      ],
    }),
  ]);
  assert.equal(listed.replies.get(0).result.serverInfo.name, "agentkeybox");
  assert.deepEqual(
    listed.replies.get(1).result.tools.map((tool) => tool.name),
    [
      "akb_status",
      "akb_find",
      "akb_show",
      "akb_folders",
      "akb_run",
      "akb_passkey_assert",
      "akb_passkey_create",
      "akb_passkey_discard",
      "akb_create",
      "akb_folder_create",
      "akb_move",
      "akb_set_purpose",
      "akb_rotate",
      "akb_restore",
      "akb_delete",
    ],
  );
  const found = toolBody(listed.replies.get(2));
  assert.deepEqual(listed.replies.get(2).result.structuredContent, {
    items: found,
    next_cursor: null,
  });
  assert.equal(found.length, 1);
  assert.deepEqual(found[0].uris, ["https://example.test"]);
  assert.equal(toolBody(listed.replies.get(3)).ref, "test/account");
  const mcpRun = toolBody(listed.replies.get(4));
  assert.equal(mcpRun.stdout, "true|[REDACTED:TOKEN]\n", "The command saw the exact value");
  assert.equal(found[0].selector, "id:" + found[0].id);
  const selected = await mcp([
    initialize,
    toolCall(1, "akb_show", { ref: found[0].selector }),
    toolCall(2, "akb_run", {
      env: [{ name: "FIELD", ref: found[0].selector, field: "username" }],
      command: [process.execPath, "-e", "process.exit(process.env.FIELD ? 0 : 1)"],
    }),
  ]);
  assert.equal(toolBody(selected.replies.get(1)).selector, found[0].selector);
  assert.equal(toolBody(selected.replies.get(2)).exit_code, 0);
  assert.equal(mcpRun.exit_code, 0);
  assert.equal(mcpRun.started, true);
  assert.equal(mcpRun.timed_out, false);
  assert.equal(mcpRun.child_exit_code, 0);
  const child124 = toolBody(listed.replies.get(9));
  assert.equal(child124.stdout.trim(), realpathSync(home));
  assert.equal(child124.exit_code, 124);
  assert.equal(child124.child_exit_code, 124);
  assert.equal(child124.timed_out, false);
  assert.equal(child124.started, true);
  assert.equal(toolBody(listed.replies.get(10)).code, "INVALID_ARGUMENT");
  assert.equal(toolBody(listed.replies.get(5)).stdout, "true\n", "A totp value can be injected");
  assert.equal(listed.replies.get(6).result.isError, true);
  assert.deepEqual(toolBody(listed.replies.get(6)), {
    code: "NOT_FOUND",
    message: "Account not found.",
    env_index: 1,
    env_name: "TOKEN",
    started: false,
  });
  assert.ok(!listed.stdout.includes("ran"), "No command starts when a reference fails");
  const timedOut = toolBody(listed.replies.get(7));
  assert.equal(timedOut.timed_out, true);
  assert.equal(timedOut.exit_code, 124);
  assert.equal(toolBody(listed.replies.get(8)).stdout, "no input\n", "The command has no stdin");
  for (const hidden of [secret, totpSeed]) {
    assert.ok(!listed.stdout.includes(hidden), "No MCP reply contains a credential value");
  }
  assert.equal(listed.stderr, "", "The server writes nothing else");

  const protectedItem = await api(
    "/api/ciphers",
    {
      ...seed,
      name: encrypt(Buffer.from("Fixture with master-password re-prompt"), userKey),
      reprompt: 1,
      fields: [],
    },
    token,
  );
  const protectedRef = "id:" + protectedItem.id;
  const protectedMeta = (await akb(["account", "show", protectedRef, "--json"])).json.data;
  assert.deepEqual(protectedMeta.injectable_fields, []);
  assert.ok(!protectedMeta.operations.includes("akb_run"));
  for (const field of ["password", "totp"]) {
    const blocked = await akb(
      ["credential", "get", protectedRef, "--field", field, "--json"],
      undefined,
      7,
    );
    assert.equal(blocked.json.error.code, "PERMISSION_DENIED");
  }
  const noOp = [process.execPath, "-e", "process.exit(0)"];
  const protectedCli = await akb(
    ["--json", "run", "--env", "TOKEN=" + protectedRef, "--", ...noOp],
    undefined,
    7,
  );
  const protectedError = JSON.parse(protectedCli.stdout).error;
  assert.equal(protectedError.code, "PERMISSION_DENIED");
  assert.equal(protectedError.started, false);
  const guarded = await mcp([
    initialize,
    toolCall(1, "akb_show", { ref: protectedRef }),
    toolCall(2, "akb_run", {
      env: [{ name: "TOKEN", ref: protectedRef }],
      command: noOp,
    }),
  ]);
  assert.deepEqual(toolBody(guarded.replies.get(1)).injectable_fields, []);
  assert.equal(toolBody(guarded.replies.get(2)).code, "PERMISSION_DENIED");
  assert.equal(toolBody(guarded.replies.get(2)).started, false);
  pass("CLI and MCP respect item master-password re-prompt and report no injectable fields");

  const hashField = "custom:service#production#password";
  await akb(["item", "set", ref, "--field", hashField, "--stdin", "--json"], secret);
  const echoToken = [process.execPath, "-e", "console.log(process.env.TOKEN)"];
  const hashCli = await akb(["run", "--env", "TOKEN=" + ref + "#" + hashField, "--", ...echoToken]);
  assert.equal(hashCli.stdout.trim(), "[REDACTED:TOKEN]");
  const hashMcp = await mcp([
    initialize,
    toolCall(1, "akb_run", {
      env: [{ name: "TOKEN", ref, field: hashField }],
      command: echoToken,
    }),
    toolCall(2, "akb_run", { env: [{ name: "TOKEN", ref }], command: [""] }),
    toolCall(3, "akb_run", { env: [{ name: "TOKEN", ref }], command: ["program", "a\0b"] }),
  ]);
  assert.equal(toolBody(hashMcp.replies.get(1)).stdout.trim(), "[REDACTED:TOKEN]");
  pass("CLI and MCP can inject a custom field whose name contains hashes");
  for (const id of [2, 3]) {
    const malformed = hashMcp.replies.get(id);
    assert.equal(malformed.result.isError, true);
    assert.equal(toolBody(malformed).code, "INVALID_ARGUMENT");
    assert.equal(toolBody(malformed).started, false);
  }
  pass("MCP rejects malformed command arguments before starting a process");

  const prompt = "Fixture input> ";
  const interactiveArgs = [
    "run",
    "--env",
    "TOKEN=" + ref,
    "--",
    process.execPath,
    "-e",
    "process.stdout.write(" +
      JSON.stringify(prompt) +
      "); " +
      "process.stdin.once('data', () => { console.log(process.env.TOKEN); process.stdin.pause(); });",
  ];
  const interactive = spawn(
    binary || process.execPath,
    binary ? interactiveArgs : [cli, ...interactiveArgs],
    { env, stdio: ["pipe", "pipe", "pipe"], windowsHide: true },
  );
  let promptOutput = "";
  let inputSent = false;
  interactive.stderr.resume();
  interactive.stdout.on("data", (chunk) => {
    promptOutput += chunk;
    if (!inputSent && promptOutput.includes(prompt)) {
      inputSent = true;
      interactive.stdin.end("ok\n");
    }
  });
  const promptTimeout = setTimeout(() => interactive.kill(), 20000);
  try {
    const exit = await new Promise((resolve, reject) => {
      interactive.once("close", resolve);
      interactive.once("error", reject);
    });
    assert.ok(inputSent, "The CLI must display the prompt before the caller sends input");
    assert.equal(exit, 0);
    assert.ok(
      promptOutput.trim() === prompt + "[REDACTED:TOKEN]",
      "The later credential is redacted",
    );
  } finally {
    clearTimeout(promptTimeout);
  }
  pass("CLI shows an interactive prompt before input and still redacts later output");

  // Writes through MCP accept no values, only generation.
  const written = await mcp([
    initialize,
    toolCall(1, "akb_create", {
      name: "MCP Created",
      ref: "test/mcp",
      urls: ["mcp.test"],
      length: 40,
    }),
  ]);
  assert.equal(toolBody(written.replies.get(1)).created, true);
  const mcpGenerated = (
    await akb(["credential", "get", "ref:test/mcp", "--field", "password", "--raw"])
  ).stdout;
  assert.equal(mcpGenerated.length, 40);
  const rotatedByMcp = await mcp([initialize, toolCall(1, "akb_rotate", { ref: "ref:test/mcp" })]);
  assert.equal(toolBody(rotatedByMcp.replies.get(1)).ref, "test/mcp");
  const mcpRotated = (
    await akb(["credential", "get", "ref:test/mcp", "--field", "password", "--raw"])
  ).stdout;
  assert.notEqual(mcpRotated, mcpGenerated);
  async function verifyLostRotation(target, field, verificationField) {
    const requestId = randomUUID();
    const ref = "id:" + target;
    const rotate = { ref, field, request_id: requestId };
    const targetPath = "/api/ciphers/" + target;
    const readEncryptedField = async () => {
      const res = await fixtureFetch(base + targetPath, {
        headers: { Authorization: "Bearer " + token },
      });
      assert.ok(res.ok);
      const cipher = await res.json();
      const encrypted = field === "password" ? cipher.login.password : cipher.sshKey.privateKey;
      assert.equal(typeof encrypted, "string");
      return encrypted;
    };
    const readValue = async () =>
      (await akb(["credential", "get", ref, "--field", verificationField, "--raw"])).stdout;
    const before = await readValue();
    const oldCiphertext = await readEncryptedField();
    let puts = 0;
    let droppedSuccesses = 0;
    interceptVaultRequest = (req, _res, url) => {
      if (req.method === "PUT" && url.pathname === targetPath) puts++;
      return false;
    };
    dropVaultResponse = (req, url, status) => {
      if (req.method !== "PUT" || url.pathname !== targetPath || status < 200 || status >= 300)
        return false;
      droppedSuccesses++;
      return true;
    };
    try {
      const lost = await mcp([initialize, toolCall(1, "akb_rotate", rotate)]);
      assert.equal(
        droppedSuccesses,
        1,
        "Vaultwarden accepted the PUT before AKB lost its response",
      );
      assert.equal(toolBody(lost.replies.get(1)).code, "ROTATION_UNCONFIRMED");
      dropVaultResponse = undefined;
      const committed = await readEncryptedField();
      const afterLoss = await readValue();
      assert.ok(
        committed !== oldCiphertext && afterLoss !== before,
        "The first PUT changed the credential",
      );

      // mcp() launches a fresh process. The CLI then checks the completed receipt again.
      const retry = await mcp([initialize, toolCall(1, "akb_rotate", rotate)]);
      assert.equal(toolBody(retry.replies.get(1)).replayed, true);
      const again = await akb([
        "item",
        "set",
        ref,
        "--field",
        field,
        "--generate",
        "--request-id",
        requestId,
        "--json",
      ]);
      assert.equal(again.json.data.replayed, true);
      assert.equal(puts, 1, "Neither replay sent another PUT");
      assert.ok((await readEncryptedField()) === committed && (await readValue()) === afterLoss);
      pass(
        field + " rotation after lost 2xx: one accepted PUT, fresh MCP and CLI replays verified",
      );
    } finally {
      interceptVaultRequest = undefined;
      dropVaultResponse = undefined;
    }
  }
  await verifyLostRotation(toolBody(written.replies.get(1)).id, "password", "password");
  await verifyLostRotation(sshGen.json.data.id, "private_key", "public_key");

  const conflictTarget = toolBody(written.replies.get(1)).id;
  const conflictRotation = [
    "item",
    "set",
    "id:" + conflictTarget,
    "--field",
    "password",
    "--generate",
    "--request-id",
    randomUUID(),
    "--json",
  ];
  let conflictPuts = 0;
  interceptVaultRequest = (request, response, url) => {
    if (request.method !== "PUT" || url.pathname !== "/api/ciphers/" + conflictTarget) {
      return false;
    }
    if (++conflictPuts > 2) {
      return false;
    }
    request.resume();
    response
      .writeHead(409, { "Content-Type": "application/json" })
      .end(JSON.stringify({ message: "Conflict" }));
    return true;
  };
  try {
    const conflict = await akb(conflictRotation, undefined, 8);
    assert.equal(conflict.json.error.code, "WRITE_CONFLICT");
    assert.equal(conflictPuts, 2, "A confirmed conflict is retried once");
    assert.equal((await akb(conflictRotation)).json.data.replayed, false);
    assert.equal((await akb(conflictRotation)).json.data.replayed, true);
    assert.equal(conflictPuts, 3, "The same request recovers after conflict and then replays");
    pass("rotation recovers from a confirmed HTTP conflict using the same request ID");
  } finally {
    interceptVaultRequest = undefined;
  }

  const removedByMcp = await mcp([initialize, toolCall(1, "akb_delete", { ref: "ref:test/mcp" })]);
  assert.equal(toolBody(removedByMcp.replies.get(1)).deleted, true);
  await akb(["credential", "get", "ref:test/mcp", "--field", "password", "--json"], undefined, 5);
  for (const output of [written.stdout, rotatedByMcp.stdout, removedByMcp.stdout]) {
    assert.ok(!output.includes(mcpGenerated) && !output.includes(mcpRotated));
  }

  const readOnly = await mcp(
    [
      initialize,
      { jsonrpc: "2.0", id: 1, method: "tools/list" },
      toolCall(2, "akb_delete", { ref: "ref:test/account" }),
    ],
    ["mcp", "--read-only"],
  );
  assert.deepEqual(
    readOnly.replies.get(1).result.tools.map((tool) => tool.name),
    ["akb_status", "akb_find", "akb_show", "akb_folders", "akb_run", "akb_passkey_assert"],
  );
  assert.equal(readOnly.replies.get(2).error.code, -32602);
  assert.equal(
    (await akb(["credential", "get", "ref:test/account", "--field", "username", "--raw"])).stdout,
    "fixture-user",
    "A refused delete left the item in place",
  );
  pass("the MCP server finds, runs with redaction, writes only generated values, and leaks none");

  const folderRootName = "AKB Folder Fixtures";
  const folderRoot = (await akb(["folder", "create", folderRootName, "--json"])).json.data;
  const folderName = folderRootName + "/Imported";
  const destination = (await akb(["folder", "create", folderName, "--json"])).json.data;
  assert.equal(destination.name, folderName);
  assert.ok(
    (await akb(["folder", "list", "--json"])).json.data.some(
      (folder) => folder.id === destination.id && folder.name === folderName,
    ),
  );
  const placed = (
    await akb([
      "item",
      "create",
      "--name",
      "AKB Folder Fixture Placed",
      "--ref",
      "test/folder-placed",
      "--folder",
      `id:${destination.id}`,
      "--purpose",
      "api-token",
      "--generate-password",
      "--json",
    ])
  ).json.data;
  assert.equal(placed.folder_id, destination.id);
  assert.equal(placed.folder_name, folderName);
  assert.equal(placed.purpose, "api-token");
  const filed = (await akb(["account", "list", "--folder", folderName, "--json"])).json.data;
  assert.deepEqual(
    filed.map((entry) => entry.id),
    [placed.id],
  );
  pass("CLI creates folders, assigns new items and filters by folder");

  const importedName = "AKB Folder Fixture Browser Import";
  const manualName = "AKB Folder Fixture Manually Created";
  const withoutReference = (name) => ({
    ...seed,
    name: encrypt(Buffer.from(name), userKey),
    fields: [],
  });
  await api(
    "/api/ciphers/import",
    {
      ciphers: [withoutReference(importedName)],
      folders: [],
      folderRelationships: [],
    },
    token,
  );
  const manual = await api("/api/ciphers", withoutReference(manualName), token);
  const unfiled = (
    await akb(["account", "list", "--unfiled", "--search", "AKB Folder Fixture", "--json"])
  ).json.data;
  const imported = unfiled.find((entry) => entry.name === importedName);
  assert.ok(imported?.id, "The browser import is visible after sync");
  assert.equal(imported.ref, undefined);
  assert.equal(unfiled.find((entry) => entry.id === manual.id)?.ref, undefined);
  assert.equal(unfiled.length, 2, "Both existing items were found by their native IDs");

  const importRefs = [imported.id, manual.id].map((id) => `id:${id}`);
  const refiled = await mcp([
    initialize,
    toolCall(1, "akb_folder_create", { name: "AKB Folder Fixtures/Classified" }),
    toolCall(2, "akb_move", { refs: importRefs, folder: "AKB Folder Fixtures/Classified" }),
    toolCall(3, "akb_find", { folder: "AKB Folder Fixtures/Classified" }),
    toolCall(4, "akb_show", { ref: importRefs[0] }),
  ]);
  const classifiedFolder = toolBody(refiled.replies.get(1));
  assert.equal(classifiedFolder.created, true);
  const moved = toolBody(refiled.replies.get(2));
  assert.equal(moved.moved, 2);
  assert.equal(moved.folder_id, classifiedFolder.id);
  assert.deepEqual(
    toolBody(refiled.replies.get(3))
      .map((entry) => entry.id)
      .sort(),
    [imported.id, manual.id].sort(),
  );
  const classified = toolBody(refiled.replies.get(4));
  assert.equal(classified.folder_name, "AKB Folder Fixtures/Classified");
  assert.equal(classified.ref, undefined);

  const parent = `id:${folderRoot.id}`;
  assert.deepEqual((await akb(["account", "list", "--folder", parent, "--json"])).json.data, []);
  const subtree = (await akb(["account", "list", "--folder", parent, "--recursive", "--json"])).json
    .data;
  assert.deepEqual(
    subtree.map((entry) => entry.id).sort(),
    [imported.id, manual.id, placed.id].sort(),
  );
  pass("recursive CLI queries include descendants while direct queries match one folder");

  const purposeUse = await mcp([
    initialize,
    toolCall(1, "akb_set_purpose", { ref: importRefs[0], purpose: "web-login" }),
    toolCall(2, "akb_find", { folder: folderRootName, recursive: true, purpose: "web-login" }),
    toolCall(3, "akb_find", { folder: folderRootName, recursive: true, purpose: "api-token" }),
  ]);
  assert.equal(toolBody(purposeUse.replies.get(1)).purpose, "web-login");
  const importMatches = toolBody(purposeUse.replies.get(2));
  assert.deepEqual(
    importMatches.map((entry) => entry.id),
    [imported.id],
  );
  assert.ok(importMatches[0].credential_fields.includes("password"));
  const apiMatches = toolBody(purposeUse.replies.get(3));
  assert.deepEqual(
    apiMatches.map((entry) => entry.id),
    [placed.id],
  );
  assert.ok(apiMatches[0].credential_fields.includes("password"));
  await akb(["item", "set", importRefs[0], "--field", "purpose", "--stdin", "--json"], "");
  const clearedPurpose = (await akb(["account", "show", importRefs[0], "--json"])).json.data;
  assert.equal(clearedPurpose.purpose, undefined);
  assert.equal(clearedPurpose.folder_id, classifiedFolder.id);
  pass("MCP labels imported credentials by ID and filters recursive results by purpose");

  for (const ref of importRefs) {
    const value = await akb(["credential", "get", ref, "--field", "password", "--raw"]);
    assert.ok(value.stdout === secret, "Reclassification preserves the original credential");
  }
  const cleared = (await akb(["item", "move", ...importRefs, "--unfiled", "--json"])).json.data;
  assert.equal(cleared.moved, 2);
  assert.equal(cleared.folder_id, null);
  const afterClear = (await akb(["account", "show", importRefs[0], "--json"])).json.data;
  assert.equal(afterClear.folder_id, null, "Folder removal survives online sync");
  pass("MCP reclassifies browser imports and manual items by ID; CLI removes folder assignments");

  let blockedSyncClosed;
  interceptVaultRequest = (request, response, url) => {
    if (request.method !== "GET" || url.pathname !== "/api/sync") {
      return false;
    }
    blockedSyncClosed = new Promise((resolve) => {
      let expired = false;
      const guard = setTimeout(() => {
        expired = true;
        response.destroy();
      }, 10000);
      response.once("close", () => {
        clearTimeout(guard);
        resolve(!expired);
      });
    });
    return true;
  };
  const slowSync = await mcp([
    initialize,
    toolCall(1, "akb_run", {
      env: [{ name: "TOKEN", ref }],
      command: [process.execPath, "-e", "console.log('started')"],
      timeout_seconds: 5,
    }),
  ]).finally(() => (interceptVaultRequest = undefined));
  assert.equal(toolBody(slowSync.replies.get(1)).exit_code, 124);
  assert.equal(toolBody(slowSync.replies.get(1)).timed_out, true);
  assert.equal(toolBody(slowSync.replies.get(1)).started, false);
  assert.equal(toolBody(slowSync.replies.get(1)).stdout, "");
  assert.ok(blockedSyncClosed, "The run reached the HTTPS sync");
  assert.equal(await blockedSyncClosed, true, "The client cancels the stalled HTTPS sync");
  pass("MCP times out during online sync and leaves the command unstarted");

  // A passkey signs a site's challenge; the key stays in the vault and only the signed answer leaves.
  const passkeyChallenge = randomBytes(32).toString("base64url");
  const origin = `https://${passkeyRp}`;
  const shown = await akb(["account", "show", "ref:test/passkey", "--json"]);
  assert.deepEqual(shown.json.data.passkey_rp_ids, [passkeyRp]);
  assert.ok(shown.json.data.credential_fields.includes("passkey"));
  const asserted = await akb([
    "passkey",
    "assert",
    "ref:test/passkey",
    "--origin",
    `${origin}/login?next=/x`,
    "--challenge",
    passkeyChallenge,
    "--json",
  ]);
  const proof = asserted.json.data;
  const authData = Buffer.from(proof.authenticator_data, "base64url");
  const clientJson = Buffer.from(proof.client_data_json, "base64url");
  assert.deepEqual(JSON.parse(clientJson.toString()), {
    type: "webauthn.get",
    challenge: passkeyChallenge,
    origin,
    crossOrigin: false,
  });
  assert.ok(
    authData.subarray(0, 32).equals(createHash("sha256").update(passkeyRp).digest()),
    "authenticator data names the site",
  );
  assert.equal(proof.credential_id, passkeyCredentialId.toString("base64url"));
  assert.ok(
    verify(
      "sha256",
      Buffer.concat([authData, createHash("sha256").update(clientJson).digest()]),
      { key: passkeyPair.publicKey, dsaEncoding: "der" },
      Buffer.from(proof.signature, "base64url"),
    ),
    "The signature verifies with the passkey's public key",
  );
  const privateKeyText = passkeyPair.privateKey
    .export({ type: "pkcs8", format: "der" })
    .toString("base64url");
  assert.ok(!asserted.stdout.includes(privateKeyText), "The reply never contains the private key");
  const wrongSite = await akb(
    [
      "passkey",
      "assert",
      "ref:test/passkey",
      "--origin",
      "https://other.test",
      "--challenge",
      passkeyChallenge,
      "--json",
    ],
    undefined,
    2,
  );
  assert.equal(wrongSite.json.error.code, "INVALID_ORIGIN");
  const plain = await akb(
    [
      "passkey",
      "assert",
      "ref:test/passkey",
      "--origin",
      "http://example.test",
      "--challenge",
      passkeyChallenge,
      "--json",
    ],
    undefined,
    2,
  );
  assert.equal(plain.json.error.code, "INVALID_ORIGIN");
  const noPasskey = await akb(
    [
      "passkey",
      "assert",
      "ref:test/account",
      "--origin",
      origin,
      "--challenge",
      passkeyChallenge,
      "--json",
    ],
    undefined,
    5,
  );
  assert.equal(noPasskey.json.error.code, "FIELD_NOT_FOUND");
  const viaMcp = await mcp([
    initialize,
    toolCall(1, "akb_passkey_assert", {
      ref: "ref:test/passkey",
      origin,
      challenge: passkeyChallenge,
    }),
  ]);
  const mcpProof = toolBody(viaMcp.replies.get(1));
  assert.ok(
    verify(
      "sha256",
      Buffer.concat([
        Buffer.from(mcpProof.authenticator_data, "base64url"),
        createHash("sha256").update(Buffer.from(mcpProof.client_data_json, "base64url")).digest(),
      ]),
      { key: passkeyPair.publicKey, dsaEncoding: "der" },
      Buffer.from(mcpProof.signature, "base64url"),
    ),
  );
  assert.ok(!viaMcp.stdout.includes(privateKeyText));
  pass("a passkey signs a challenge for its own site only, and its key never leaves the vault");

  const firstRegistration = await akb([
    "passkey",
    "create",
    "ref:test/account",
    "--origin",
    origin,
    "--challenge",
    randomBytes(32).toString("base64url"),
    "--user-id",
    randomBytes(16).toString("base64url"),
    "--user-name",
    "fixture-user",
    "--json",
  ]);

  // Registering: the new key is made and stored by the vault, and what comes back is enough for a
  // site to accept it. The proof is that the passkey then signs in and verifies with that key.
  await akb([
    "item",
    "create",
    "--name",
    "Passkey Site",
    "--ref",
    "test/registered",
    "--url",
    origin,
    "--generate-password",
  ]);
  const siteUserId = randomBytes(16);
  const registrationChallenge = randomBytes(32).toString("base64url");
  const registered = await akb([
    "passkey",
    "create",
    "ref:test/registered",
    "--origin",
    `${origin}/signup`,
    "--challenge",
    registrationChallenge,
    "--user-id",
    siteUserId.toString("base64url"),
    "--user-name",
    "alice@example.test",
    "--rp-name",
    "Example Site",
    "--json",
  ]);
  assert.equal(
    firstRegistration.json.data.registration_id,
    "reg:" + firstRegistration.json.data.credential_id,
  );
  const discarded = await akb([
    "passkey",
    "discard",
    firstRegistration.json.data.registration_id,
    "--json",
  ]);
  assert.deepEqual(discarded.json.data, { discarded: true, id: item.id });
  const afterDiscard = await akb(["account", "show", ref, "--json"]);
  assert.ok(!afterDiscard.json.data.credential_fields.includes("passkey"));
  pass("discard with the first registration ID leaves the later passkey usable");

  const made = registered.json.data;
  assert.equal(made.rp_id, passkeyRp);
  assert.equal(made.public_key_algorithm, -7);
  assert.deepEqual(JSON.parse(Buffer.from(made.client_data_json, "base64url").toString()), {
    type: "webauthn.create",
    challenge: registrationChallenge,
    origin,
    crossOrigin: false,
  });
  const madeAuthData = Buffer.from(made.authenticator_data, "base64url");
  assert.ok(madeAuthData.subarray(0, 32).equals(createHash("sha256").update(passkeyRp).digest()));
  assert.equal(madeAuthData[32] & 0x41, 0x41, "User present and attested credential data");
  assert.equal(madeAuthData[32] & 0x04, 0, "User verification is not claimed");
  const madeIdLength = madeAuthData.readUInt16BE(53);
  assert.equal(
    madeAuthData.subarray(55, 55 + madeIdLength).toString("base64url"),
    made.credential_id,
    "The attested credential id is the one returned",
  );
  assert.ok(Buffer.from(made.attestation_object, "base64url").includes(madeAuthData));
  const madeKey = createPublicKey({
    key: Buffer.from(made.public_key, "base64url"),
    format: "der",
    type: "spki",
  });
  const showRegistered = await akb(["account", "show", "ref:test/registered", "--json"]);
  assert.deepEqual(showRegistered.json.data.passkey_rp_ids, [passkeyRp]);
  assert.ok(showRegistered.json.data.credential_fields.includes("passkey"));

  const signIn = await akb([
    "passkey",
    "assert",
    "ref:test/registered",
    "--origin",
    origin,
    "--challenge",
    passkeyChallenge,
    "--json",
  ]);
  const signedIn = signIn.json.data;
  assert.equal(signedIn.credential_id, made.credential_id, "It signs with the credential it made");
  assert.equal(
    signedIn.user_handle,
    siteUserId.toString("base64url"),
    "The site's user id is returned at sign-in",
  );
  assert.ok(
    verify(
      "sha256",
      Buffer.concat([
        Buffer.from(signedIn.authenticator_data, "base64url"),
        createHash("sha256").update(Buffer.from(signedIn.client_data_json, "base64url")).digest(),
      ]),
      { key: madeKey, dsaEncoding: "der" },
      Buffer.from(signedIn.signature, "base64url"),
    ),
    "The sign-in verifies with the public key given at registration",
  );

  const again = await akb(
    [
      "passkey",
      "create",
      "ref:test/registered",
      "--origin",
      origin,
      "--challenge",
      registrationChallenge,
      "--user-id",
      siteUserId.toString("base64url"),
      "--user-name",
      "alice@example.test",
      "--json",
    ],
    undefined,
    6,
  );
  assert.equal(again.json.error.code, "PASSKEY_EXISTS", "An existing passkey is never overwritten");
  const stillSigns = await akb([
    "passkey",
    "assert",
    "ref:test/registered",
    "--origin",
    origin,
    "--challenge",
    passkeyChallenge,
    "--json",
  ]);
  assert.equal(stillSigns.json.data.credential_id, made.credential_id);
  const wrongSiteCreate = await akb(
    [
      "passkey",
      "create",
      "ref:test/account",
      "--origin",
      origin,
      "--rp-id",
      "other.test",
      "--challenge",
      registrationChallenge,
      "--user-id",
      siteUserId.toString("base64url"),
      "--user-name",
      "alice",
      "--json",
    ],
    undefined,
    2,
  );
  assert.equal(wrongSiteCreate.json.error.code, "INVALID_ORIGIN");
  // The same through MCP, and the model never sees anything but public material.
  await akb([
    "item",
    "create",
    "--name",
    "Second Site",
    "--ref",
    "test/registered2",
    "--generate-password",
  ]);
  const viaMcpCreate = await mcp([
    initialize,
    toolCall(1, "akb_passkey_create", {
      ref: "ref:test/registered2",
      origin,
      challenge: registrationChallenge,
      user_id: siteUserId.toString("base64url"),
      user_name: "bob@example.test",
    }),
    toolCall(2, "akb_passkey_create", {
      ref: "ref:test/registered2",
      origin,
      challenge: registrationChallenge,
      user_id: siteUserId.toString("base64url"),
      user_name: "bob@example.test",
    }),
  ]);
  const mcpMade = toolBody(viaMcpCreate.replies.get(1));
  assert.equal(mcpMade.public_key_algorithm, -7);
  assert.equal(toolBody(viaMcpCreate.replies.get(2)).code, "PASSKEY_EXISTS");
  const mcpSignIn = (
    await akb([
      "passkey",
      "assert",
      "ref:test/registered2",
      "--origin",
      origin,
      "--challenge",
      passkeyChallenge,
      "--json",
    ])
  ).json.data;
  assert.equal(mcpSignIn.credential_id, mcpMade.credential_id);
  assert.ok(
    verify(
      "sha256",
      Buffer.concat([
        Buffer.from(mcpSignIn.authenticator_data, "base64url"),
        createHash("sha256").update(Buffer.from(mcpSignIn.client_data_json, "base64url")).digest(),
      ]),
      {
        key: createPublicKey({
          key: Buffer.from(mcpMade.public_key, "base64url"),
          format: "der",
          type: "spki",
        }),
        dsaEncoding: "der",
      },
      Buffer.from(mcpSignIn.signature, "base64url"),
    ),
  );
  pass("a passkey is created for a site, stored in the vault, and then signs in");

  // Every access so far left a record, and no record holds a value.
  const auditText = readFileSync(path.join(home, "profiles/default/audit.log"), "utf8");
  const audited = auditText
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  for (const op of [
    "get",
    "resolve",
    "run",
    "create",
    "folder-create",
    "move",
    "set",
    "delete",
    "assert",
  ]) {
    assert.ok(
      audited.some((entry) => entry.op === op && entry.outcome === "ok"),
      `audit log has a successful ${op}`,
    );
  }
  assert.ok(
    audited.some((entry) => entry.op === "get" && entry.code === "NOT_FOUND") ||
      audited.some((entry) => entry.op === "resolve" && entry.code === "NOT_FOUND"),
    "a failed lookup is recorded with its error code",
  );
  const exited = audited.find((entry) => entry.op === "run" && entry.exit_code === 3);
  assert.ok(exited && /^node(\.exe)?$/i.test(exited.command), "run records the program name only");
  assert.ok(
    audited.some((entry) => entry.targets?.some((t) => t.env === "TOKEN" && t.id)),
    "run records which variable got which item",
  );
  for (const hidden of [
    secret,
    totpSeed,
    generated,
    regenerated,
    rotatedValue,
    given,
    genPrivate,
  ]) {
    assert.ok(!auditText.includes(hidden), "The audit log never contains a value");
  }
  pass("the audit log records each access with references only, never values");

  await akb(["auth", "lock", "--json"]);
  assert.equal(
    (await akb(["credential", "get", ref, "--field", "password", "--json"], undefined, 4)).json
      .error.code,
    "VAULT_LOCKED",
  );
  await akb(["auth", "unlock", "--password-stdin", "--json"], "incorrect-password", 4);
  assert.equal((await akb(["auth", "status", "--json"])).json.data.status, "locked");
  await akb(["auth", "unlock", "--password-stdin", "--json"], password);
  assert.equal(
    (await akb(["credential", "get", ref, "--field", "password", "--raw"])).stdout,
    secret,
  );
  pass("lock, incorrect password, unlock and read again");

  // The user's own limits end a session sooner than the desktop lock would.
  const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const readPassword = () =>
    akb(["credential", "get", ref, "--field", "password", "--raw"], undefined, 0);
  const readLocked = async () =>
    (await akb(["credential", "get", ref, "--field", "password", "--json"], undefined, 4)).json
      .error.code;
  const unlock = () => akb(["auth", "unlock", "--password-stdin", "--json"], password);

  const idleSet = await akb(["session", "policy", "set", "--idle", "10s", "--json"]);
  assert.equal(idleSet.json.data.policy.idle_ms, 10000);
  assert.equal((await akb(["session", "policy", "show", "--json"])).json.data.idle_ms, 10000);
  assert.equal((await readPassword()).stdout, secret, "Within the limit the session works");
  // A command takes a few seconds to start and finish, so the limits leave generous room.
  await pause(4000);
  assert.equal((await readPassword()).stdout, secret, "Use keeps an idle session alive");
  await pause(11_000);
  assert.equal(await readLocked(), "VAULT_LOCKED", "An idle session ends");
  assert.equal(
    (await akb(["status", "--json"])).json.data.lock_reason,
    "session_expired",
    "Status says why",
  );
  await unlock();
  assert.equal((await readPassword()).stdout, secret, "Unlocking starts a new session");

  await akb(["session", "policy", "set", "--idle", "never", "--max", "12s", "--json"]);
  await unlock();
  assert.equal((await readPassword()).stdout, secret);
  await pause(5000);
  assert.equal((await readPassword()).stdout, secret, "Still inside the maximum lifetime");
  await pause(5000);
  assert.equal(await readLocked(), "VAULT_LOCKED", "The maximum lifetime ends it despite use");

  await akb(["session", "policy", "set", "--idle", "never", "--max", "never", "--json"]);
  await unlock();
  await pause(1000);
  assert.equal((await readPassword()).stdout, secret, "With no limits the session stays");
  await akb(["session", "policy", "set", "--json"], undefined, 2);
  pass("session limits end an idle or old session on Windows and macOS");

  const updated = randomBytes(24).toString("base64");
  const edit = await fixtureFetch(`${base}/api/ciphers/${item.id}`, {
    method: "PUT",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      ...seed,
      login: { ...seed.login, password: encrypt(Buffer.from(updated), userKey) },
    }),
  });
  assert.ok(edit.ok);
  assert.equal(
    (await akb(["credential", "get", ref, "--field", "password", "--raw"])).stdout,
    updated,
  );
  pass("online read observes another client's update");

  // A write based on an old copy is refused, and the refusal's text is what AKB recognizes.
  const staleWrite = await fixtureFetch(`${base}/api/ciphers/${item.id}`, {
    method: "PUT",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ ...seed, lastKnownRevisionDate: "2000-01-01T00:00:00.000Z" }),
  });
  assert.ok(!staleWrite.ok, "The server refuses a write made from an old copy");
  assert.match(await staleWrite.text(), /out of date|conflict/i);

  // The other client changes the item after AKB has synced and just before its first PUT.
  const cipherPath = `/api/ciphers/${item.id}`;
  const updatedName = "Renamed by the other client";
  let writes = 0;
  interceptVaultRequest = async (request, _response, url) => {
    if (request.method !== "PUT" || url.pathname !== cipherPath) {
      return false;
    }
    if (++writes === 1) {
      // Vaultwarden allows a small clock skew when comparing revisions.
      await new Promise((resolve) => setTimeout(resolve, 1200));
      const competing = await fixtureFetch(base + cipherPath, {
        method: "PUT",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          ...seed,
          name: encrypt(Buffer.from(updatedName), userKey),
          login: { ...seed.login, password: encrypt(Buffer.from(updated), userKey) },
        }),
      });
      assert.ok(competing.ok);
    }
    return false;
  };
  const retried = await akb(
    ["item", "set", ref, "--field", "notes", "--stdin", "--json"],
    "notes added by AKB",
  ).finally(() => (interceptVaultRequest = undefined));
  assert.equal(writes, 2, "The stale write is retried exactly once");
  assert.equal(retried.json.data.name, updatedName, "The retry preserves the other client's edit");
  assert.equal(
    (await akb(["credential", "get", ref, "--field", "notes", "--raw"])).stdout,
    "notes added by AKB",
  );
  pass("a real revision conflict retries against fresh vault data");

  const duplicate = await api("/api/ciphers", seed, token);
  await akb(
    ["credential", "get", "ref:test/account", "--field", "password", "--json"],
    undefined,
    6,
  );
  await fixtureFetch(`${base}/api/ciphers/${duplicate.id}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${token}` },
  });
  pass("duplicate references are rejected");
  const otherStatus = await akb(["--profile", "other", "status", "--json"]);
  assert.equal(otherStatus.json.data.status, "unauthenticated");
  assert.equal(otherStatus.json.data.profile, "other");
  const otherFind = await akb(["--profile", "other", "account", "list", "--json"], undefined, 3);
  assert.match(otherFind.json.error.message, /akb --profile other auth login/);
  for (const filename of ["README.md", "README.zh-CN.md"]) {
    const readme = readFileSync(new URL("../../../" + filename, import.meta.url), "utf8");
    const quickstartProfile = readme.match(/akb --profile (\S+) config server /)[1];
    const example = readme.match(/```json\s*([\s\S]*?"mcpServers"[\s\S]*?)```/)[1];
    const commandArgs = JSON.parse(example).mcpServers.agentkeybox.args;
    const connected = await mcp([initialize, toolCall(1, "akb_status", {})], commandArgs);
    assert.equal(toolBody(connected.replies.get(1)).profile, quickstartProfile, filename);
  }
  pass("profile isolation, recovery commands and both README MCP configurations");

  const snapshot = readFileSync(path.join(home, "profiles/default/bw/data.json"), "utf8");
  for (const value of [password, secret, updated]) {
    assert.ok(!snapshot.includes(value));
  }
  // Session files contain timing, policy and store metadata. The pending passkey file
  // holds identifiers for registrations that can still be discarded. The proxy files hold
  // the route table (references only) and the local token, never a credential value.
  const expected = [
    "audit.log",
    "bw",
    "pending-passkey.json",
    "proxy-routes.json",
    "proxy-token",
    "rotation-requests",
    "session-policy.json",
    "session-state.json",
    "session-store.json",
  ];
  // On a Linux host without a Secret Service the session key falls back to a private file.
  // That is a deliberate downgrade, so it is expected here and reported by `status`.
  const status = (await akb(["status", "--json"])).json.data;
  if (status.session_store === "file") {
    expected.push("session-key");
    assert.equal(status.session_store_weak, true);
    const mode = statSync(path.join(home, "profiles/default/session-key")).mode & 0o777;
    assert.equal(mode, 0o600, "A file session key is private");
  }
  assert.deepEqual(readdirSync(path.join(home, "profiles/default")).sort(), expected.sort());
  const storeState = JSON.parse(
    readFileSync(path.join(home, "profiles/default/session-store.json"), "utf8"),
  );
  assert.deepEqual(storeState, {
    store: status.session_store,
    revoked: false,
    secret_service_used: status.session_store === "secret_service",
  });
  pass("no plaintext password or secret persisted; the session store is reported");

  const help = await exec(binary || process.execPath, binary ? ["--help"] : [cli, "--help"], {
    env,
    windowsHide: true,
  });
  assert.doesNotMatch(help.stdout, /^\s+service\b/m, "No service command is offered");
  if (!windows) {
    const dir = realpathSync(path.join(home, "profiles/default"));
    const hash = createHash("sha256").update(dir).digest("hex").slice(0, 20);
    assert.ok(!existsSync(path.join(tmpdir(), `akb-${process.getuid()}-${hash}`)));
  }
  const reads = await Promise.all(
    Array.from({ length: 3 }, () =>
      akb(["credential", "get", ref, "--field", "password", "--raw"]),
    ),
  );
  assert.ok(reads.every(({ stdout }) => stdout === updated));
  pass("parallel foreground calls restore from the OS credential store");
  if (windows && process.env.AKB_TEST_SCREEN_LOCK === "1") {
    console.log("Press Win+L now, wait ten seconds, then unlock Windows.");
    await waitForWindowsScreen(4);
    const locked = await akb(
      ["--no-input", "credential", "get", ref, "--field", "password", "--json"],
      undefined,
      4,
    );
    assert.equal(locked.json.error.code, "SCREEN_LOCKED");
    await waitForWindowsScreen(0);
    await akb(["--no-input", "sync", "--json"]);
    const afterUnlock = await akb([
      "--no-input",
      "credential",
      "get",
      ref,
      "--field",
      "password",
      "--raw",
    ]);
    assert.equal(afterUnlock.stdout, updated);
    pass("Windows lock denies reads, and unlock restores sync and reads without a password");
  }
  await stopVaultProxy();
  execFileSync("docker", ["stop", name], { stdio: "pipe" });
  assert.equal(
    (await akb(["credential", "get", ref, "--field", "password", "--json"], undefined, 8)).json
      .error.code,
    "SYNC_FAILED",
  );
  pass("network failure never silently returns cached credentials");
  await akb(["auth", "logout", "--json"]);
  assert.equal((await akb(["status", "--json"])).json.data.status, "unauthenticated");
  await akb(["auth", "logout", "--json"]);
  pass("logout clears authentication and is idempotent");
  console.log(
    `${count} integration checks passed; all secrets were randomly generated and not printed.`,
  );
} finally {
  await akb(["auth", "logout", "--json"]).catch(() => {});
  await stopVaultProxy();
  try {
    await exec("docker", ["rm", "-f", name]);
  } catch {}
  await new Promise((resolve) => setTimeout(resolve, 300));
  rmSync(home, { recursive: true, force: true });
}
