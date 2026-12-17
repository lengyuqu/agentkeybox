import "core-js/proposals/explicit-resource-management";

import { Command, CommanderError } from "commander";
import * as inquirer from "inquirer";

import { fileAudit } from "./audit";
import { readSecretInput } from "./input";
import { lockedUseMinutes, lockedUseScreen, requireLockedUseSupport } from "./locked-use";
import { serveMcp } from "./mcp";
import { performer, runCommand, serialized } from "./operations";
import { loadPolicy, noSessionLimits, parseDuration, savePolicy } from "./policy";
import { profileDirectory, validateProfile } from "./profile";
import { AkbError, failure, parseSecretSpecs, Reply } from "./protocol";
import { serveProxy } from "./proxy";
import { buildRoute, ensureToken, loadRoutes, parseRouteName, saveRoutes } from "./proxy-config";
import {
  clearProxyState,
  loadProxyState,
  probeProxy,
  saveProxyState,
  startDetached,
  stopProxy,
} from "./proxy-daemon";
import { requireActiveScreen, screenState } from "./screen";
import { clearUnlockHook, loadUnlockHook, parseHookCommand, saveUnlockHook } from "./unlock-hook";

const program = new Command("akb")
  .description("AgentKeybox: source-based Bitwarden client for Vaultwarden (MVP)")
  .version("0.4.6 (Bitwarden cli-v2026.11.0)")
  .option("--profile <name>", "Isolated vault profile", "default")
  .option("--json", "Machine-readable output; never prompt")
  .option("--no-input", "Never prompt")
  .exitOverride();

function machineOutput(): boolean {
  return process.env.BW_RESPONSE === "true" || program.opts().json;
}

function print(reply: Reply, raw = false) {
  if (!reply.ok) {
    process.exitCode = process.env.BW_CLEANEXIT ? 0 : reply.error.exit_code;
  }
  if (raw && reply.ok && !machineOutput()) {
    process.stdout.write((reply.data as { value: string }).value);
  } else if (machineOutput() || reply.ok) {
    process.stdout.write(JSON.stringify(reply) + "\n");
  } else {
    const binding =
      reply.error.env_index === undefined
        ? ""
        : " (env[" +
          reply.error.env_index +
          "]" +
          (reply.error.env_name ? " " + reply.error.env_name : "") +
          ")";
    process.stderr.write(`${reply.error.code}${binding}: ${reply.error.message}\n`);
  }
}

function request(operation: string, args: Record<string, string> = {}): Promise<unknown> {
  return performer(program.opts().profile)(operation, args);
}

async function send(operation: string, args: Record<string, string> = {}, raw = false) {
  print({ schema_version: 1, ok: true, data: await request(operation, args) }, raw);
}

async function password(fromStdin: boolean, message = "Vault master password:"): Promise<string> {
  requireActiveScreen(await screenState());
  if (fromStdin) {
    return readSecretInput(process.stdin, 16384, "Password input exceeds limit.");
  }
  if (machineOutput() || program.opts().input === false || !process.stdin.isTTY) {
    throw new AkbError(
      "INPUT_REQUIRED",
      "Use --password-stdin or run interactively in your terminal.",
      2,
    );
  }
  const answer = await inquirer.createPromptModule({ output: process.stderr })({
    type: "password",
    name: "password",
    message,
  });
  return answer.password;
}

program.command("status").action(() => send("status"));
program.command("sync").action(() => send("sync"));
program
  .command("config")
  .command("server <url>")
  .action((server: string) => send("configure", { server }));
const auth = program.command("auth").description("Login and local unlock session");
auth.command("status").action(() => send("status"));
auth
  .command("login")
  .option("--email <email>", "Account email; omit with --apikey")
  .option("--password-stdin", "Read password from stdin")
  .option("--apikey", "Log in with a Bitwarden API key instead of a master password")
  .option("--client-id <id>", "API key client_id, for example user.xxxxxxxx")
  .option("--client-secret-stdin", "Read the API key client_secret from stdin")
  .option("--method <number>", "Bitwarden two-factor provider number")
  .option("--code <code>", "Two-factor code")
  .action(async (options) => {
    const args: Record<string, string> = {};
    if (options.apikey) {
      if (!options.clientId) {
        throw new AkbError("INPUT_REQUIRED", "Provide --client-id with --apikey.", 2);
      }
      args.client_id = options.clientId;
      args.client_secret = await password(options.clientSecretStdin);
      if (!args.client_secret) {
        throw new AkbError(
          "INPUT_REQUIRED",
          "Provide the API key secret with --client-secret-stdin.",
          2,
        );
      }
    } else {
      if (!options.email) {
        throw new AkbError("INPUT_REQUIRED", "Provide --email, or use --apikey.", 2);
      }
      args.email = options.email;
      args.password = await password(options.passwordStdin);
    }
    if (options.method) {
      args.method = options.method;
    }
    if (options.code) {
      args.code = options.code;
    }
    await send("login", args);
  });
auth
  .command("unlock")
  .option("--password-stdin")
  .action(async (options) => send("unlock", { password: await password(options.passwordStdin) }));
auth.command("lock").action(() => send("lock"));
auth.command("logout").action(() => send("logout"));
const account = program
  .command("account")
  .description("Discover accounts without exposing credentials");
account
  .command("list")
  .option("--search <text>", "Match name, reference or username")
  .option("--url <url>", "Only logins that match this address, using the vault's domain rules")
  .option("--folder <folder>", "Match an exact folder name or id:<uuid>")
  .option("--recursive", "Include subfolders of --folder")
  .option("--purpose <label>", "Filter by credential purpose")
  .option("--unfiled", "Match items outside a folder")
  .option("--trashed", "List deleted logins instead, so one can be restored")
  .action((options) =>
    send("list", {
      ...(options.search ? { search: options.search } : {}),
      ...(options.url === undefined ? {} : { url: options.url }),
      ...(options.folder === undefined ? {} : { folder: options.folder }),
      ...(options.recursive ? { recursive: "1" } : {}),
      ...(options.purpose === undefined ? {} : { purpose: options.purpose }),
      ...(options.unfiled ? { unfiled: "1" } : {}),
      ...(options.trashed ? { trashed: "1" } : {}),
    }),
  );
account.command("show <ref>").action((ref: string) => send("show", { ref }));
const folder = program.command("folder").description("Browse and create personal vault folders");
folder.command("list").action(() => send("folders"));
folder.command("create <name>").action((name: string) => send("folder-create", { name }));
program
  .command("credential")
  .command("get <ref>")
  .requiredOption(
    "--field <name>",
    "password, username, notes, private_key, public_key, totp, custom:<name>",
  )
  .option("--raw", "Output only the value, with no trailing newline")
  .action((ref: string, options) => {
    if (options.raw && machineOutput()) {
      throw new AkbError("INVALID_OPTIONS", "--raw and --json are mutually exclusive.", 2);
    }
    return send("get", { ref, field: options.field }, options.raw);
  });
program
  .command("run")
  .description("Run a command with credentials injected as environment variables")
  .usage("--env NAME=<ref>[#field] [--env ...] -- <command> [args...]")
  .requiredOption(
    "--env <NAME=ref>",
    "Inject a credential: NAME=ref:<name> or NAME=id:<uuid>, optional #field (default password)",
    (value: string, previous: string[]) => [...previous, value],
    [],
  )
  .argument("<command...>", "Command to run, after --")
  .action(async (command: string[], options: { env: string[] }) => {
    // Values are never printed by AKB. The command's own output is filtered before it is shown.
    const outcome = await runCommand(
      performer(program.opts().profile),
      fileAudit(profileDirectory(program.opts().profile)),
      (message) => process.stderr.write(`${message}\n`),
      command,
      parseSecretSpecs(options.env),
    );
    process.exitCode = process.env.BW_CLEANEXIT ? 0 : outcome.exit_code;
  });
const passkeys = program
  .command("passkey")
  .description("Create passkeys and sign in with them; the private key never leaves the vault");
passkeys
  .command("create <ref>")
  .description(
    "Create a passkey for a site and store it in an existing login that has none. Prints the public answer for the site.",
  )
  .requiredOption("--origin <url>", "The site's origin, for example https://example.com")
  .requiredOption("--challenge <base64url>", "The challenge the site sent, as base64url text")
  .requiredOption("--user-id <base64url>", "The site's user id for this account, as base64url text")
  .requiredOption("--user-name <name>", "The user name the site shows for this account")
  .option("--display-name <name>", "The display name the site shows")
  .option("--rp-id <host>", "The site's id; defaults to the origin's host")
  .option("--rp-name <name>", "The site's name for itself")
  .action(
    (
      ref: string,
      options: {
        origin: string;
        challenge: string;
        userId: string;
        userName: string;
        displayName?: string;
        rpId?: string;
        rpName?: string;
      },
    ) =>
      send("register", {
        ref,
        origin: options.origin,
        challenge: options.challenge,
        user_id: options.userId,
        user_name: options.userName,
        ...(options.displayName === undefined ? {} : { display_name: options.displayName }),
        ...(options.rpId === undefined ? {} : { rp_id: options.rpId }),
        ...(options.rpName === undefined ? {} : { rp_name: options.rpName }),
      }),
  );
passkeys
  .command("assert <ref>")
  .description(
    "Sign a site's challenge with the passkey of a login. Prints the signed response a browser would send.",
  )
  .requiredOption("--origin <url>", "The site's origin, for example https://example.com")
  .requiredOption("--challenge <base64url>", "The challenge the site sent, as base64url text")
  .action((ref: string, options: { origin: string; challenge: string }) =>
    send("assert", { ref, origin: options.origin, challenge: options.challenge }),
  );
passkeys
  .command("discard <registration_id>")
  .description(
    "Remove the passkey a failed registration left behind. Use it when the site rejected the registration; it only removes the passkey AKB just created.",
  )
  .action((registration_id: string) => send("discard", { registration_id }));
program
  .command("mcp")
  .description(
    "Serve AgentKeybox to an AI agent over MCP (standard input and output). No tool returns a credential value.",
  )
  .option("--read-only", "Offer discovery and credential use without vault write tools")
  .action(async (options: { readOnly?: boolean }) => {
    const profile: string = program.opts().profile;
    const audit = fileAudit(profileDirectory(profile));
    const perform = serialized(performer(profile));
    await serveMcp(process.stdin, process.stdout, {
      perform,
      readOnly: options.readOnly === true,
      version: "0.4.6",
      // Standard output belongs to the protocol, so a command run over MCP gets no stdin.
      run: (command, specs, sinks, timeoutMs, cwd) =>
        runCommand(perform, audit, () => {}, command, specs, sinks, {
          stdin: "ignore",
          cwd,
          timeoutMs,
        }),
    });
  });
/** Read a value from standard input. The value is never taken from a command-line argument. */
async function readValue(): Promise<string> {
  return readSecretInput(process.stdin, 65536, "Value exceeds the size limit.");
}

const item = program.command("item").description("Create and change vault items");
item
  .command("create")
  .description(
    "Create a login or SSH key item. Secret values are read from standard input or generated, and are never printed.",
  )
  .requiredOption("--name <name>", "Item name")
  .requiredOption("--ref <name>", "Reference for ref:<name>; must not be used by another item")
  .option("--type <type>", "Item type: login (default) or ssh", "login")
  .option("--folder <folder>", "Place the item in an existing folder by exact name or id:<uuid>")
  .option("--purpose <label>", "Set a non-secret credential purpose")
  .option("--username <username>")
  .option(
    "--url <url>",
    "Address the login is for; may be repeated",
    (value: string, previous: string[]) => [...previous, value],
    [],
  )
  .option("--password-stdin", "Read the password from standard input")
  .option("--generate-password", "Generate a password and store it without showing it")
  .option("--length <number>", "Generated password length, 8 to 128 (default 24)")
  .option("--private-key-stdin", "Read an SSH private key from standard input (ssh type)")
  .option(
    "--generate-key",
    "Generate an Ed25519 key pair and store it without showing it (ssh type)",
  )
  .action(async (options) => {
    if (options.type === "ssh") {
      if (
        options.username !== undefined ||
        options.url.length > 0 ||
        options.passwordStdin ||
        options.generatePassword ||
        options.length !== undefined
      ) {
        throw new AkbError(
          "INVALID_OPTIONS",
          "Username, url, password and length options are for logins.",
          2,
        );
      }
      if (options.privateKeyStdin && options.generateKey) {
        throw new AkbError(
          "INVALID_OPTIONS",
          "Use either --private-key-stdin or --generate-key.",
          2,
        );
      }
      await send("create", {
        type: "ssh",
        name: options.name,
        ref: options.ref,
        ...(options.folder === undefined ? {} : { folder: options.folder }),
        ...(options.purpose === undefined ? {} : { purpose: options.purpose }),
        ...(options.privateKeyStdin ? { privateKey: await readValue() } : {}),
        ...(options.generateKey ? { generate: "1" } : {}),
      });
      return;
    }
    if (options.type !== "login") {
      throw new AkbError("INVALID_ARGUMENT", "Item type must be login or ssh.", 2);
    }
    if (options.privateKeyStdin || options.generateKey) {
      throw new AkbError("INVALID_OPTIONS", "Key options need --type ssh.", 2);
    }
    if (options.passwordStdin && options.generatePassword) {
      throw new AkbError(
        "INVALID_OPTIONS",
        "Use either --password-stdin or --generate-password.",
        2,
      );
    }
    await send("create", {
      name: options.name,
      ref: options.ref,
      ...(options.folder === undefined ? {} : { folder: options.folder }),
      ...(options.purpose === undefined ? {} : { purpose: options.purpose }),
      urls: JSON.stringify(options.url),
      ...(options.username === undefined ? {} : { username: options.username }),
      ...(options.passwordStdin ? { password: await readValue() } : {}),
      ...(options.generatePassword ? { generate: "1" } : {}),
      ...(options.length === undefined ? {} : { length: options.length }),
    });
  });
item
  .command("set <ref>")
  .description("Change one field of an item and leave the rest of the item as it is")
  .requiredOption(
    "--field <name>",
    "password, username, notes, totp, private_key, purpose, custom:<name>",
  )
  .option("--stdin", "Read the new value from standard input")
  .option("--generate", "Generate a new value (password or private_key field only)")
  .option("--request-id <id>", "Use the same ID for retries of this generated rotation")
  .option("--length <number>", "Generated password length, 8 to 128 (default 24)")
  .action(async (ref: string, options) => {
    if (options.stdin && options.generate) {
      throw new AkbError("INVALID_OPTIONS", "Use either --stdin or --generate.", 2);
    }
    await send("set", {
      ref,
      field: options.field,
      ...(options.requestId === undefined ? {} : { request_id: options.requestId }),
      ...(options.stdin ? { value: await readValue() } : {}),
      ...(options.generate ? { generate: "1" } : {}),
      ...(options.length === undefined ? {} : { length: options.length }),
    });
  });
item
  .command("move <refs...>")
  .description("Move items by exact id: or ref: into a personal folder")
  .option("--folder <folder>", "Destination by exact folder name or id:<uuid>")
  .option("--unfiled", "Remove the folder assignment")
  .action((refs: string[], options) =>
    send("move", {
      refs: JSON.stringify(refs),
      ...(options.folder === undefined ? {} : { folder: options.folder }),
      ...(options.unfiled ? { unfiled: "1" } : {}),
    }),
  );
item
  .command("restore <ref>")
  .description("Bring a deleted login back from the trash. Needs an exact ref.")
  .action((ref: string) => send("restore", { ref }));
item
  .command("delete <ref>")
  .description("Move a login to the vault's trash, where it can be restored. Needs an exact ref.")
  .action((ref: string) => send("delete", { ref }));
const session = program.command("session").description("Unlock session controls");
const lockedUse = session
  .command("locked-use")
  .description("Manage time-limited locked-screen use");
lockedUse
  .command("enable")
  .description("Authorize locked-screen use with the vault master password in your terminal")
  .requiredOption("--minutes <minutes>", "Authorization lifetime, 1 to 1440 minutes")
  .allowExcessArguments(false)
  .action(async (options) => {
    const minutes = lockedUseMinutes(options.minutes);
    const profile = program.opts().profile;
    validateProfile(profile);
    if (
      machineOutput() ||
      program.opts().input === false ||
      process.env.BW_NOINTERACTION === "true" ||
      !process.stdin.isTTY ||
      !process.stderr.isTTY
    ) {
      throw new AkbError(
        "INPUT_REQUIRED",
        "Enable locked-screen use in your own interactive terminal.",
        2,
      );
    }
    await requireLockedUseSupport();
    requireActiveScreen(await lockedUseScreen());
    await send("unlock-for-locked-use", {
      minutes: String(minutes),
      password: await password(
        false,
        `Authorize vault access while the screen is locked (profile ${profile}, ${minutes} min). Vault master password:`,
      ),
    });
  });
lockedUse
  .command("revoke")
  .description("Revoke locked-screen use without ending the ordinary desktop session")
  .allowExcessArguments(false)
  .action(() => send("revoke-locked-use"));
const policy = session.command("policy").description("Persistent per-profile auto-lock policy");
policy.command("show").action(async () => {
  print({
    schema_version: 1,
    ok: true,
    data: {
      ...loadPolicy(profileDirectory(program.opts().profile), noSessionLimits),
      screen_state: await screenState(),
    },
  });
});
policy
  .command("set")
  .option("--idle <duration>", "Idle timeout, e.g. 30m or never")
  .option("--max <duration>", "Maximum unlock lifetime, e.g. 12h or never")
  .action(async (options) => {
    if (!options.idle && !options.max) {
      throw new AkbError("INPUT_REQUIRED", "Specify --idle and/or --max.", 2);
    }
    // Each command reads this file, so it applies to the next command with nothing to
    // restart. The desktop lock still ends access; these limits end it sooner.
    const dir = profileDirectory(program.opts().profile);
    const value = loadPolicy(dir, noSessionLimits);
    if (options.idle) {
      value.idle_ms = parseDuration(options.idle);
    }
    if (options.max) {
      value.max_ms = parseDuration(options.max);
    }
    savePolicy(dir, value);
    print({ schema_version: 1, ok: true, data: { policy: value, applied: true } });
  });
const unlockHook = session
  .command("unlock-hook")
  .description("Command to run when a command finds the vault locked");
const hookDirectory = () => profileDirectory(program.opts().profile);
unlockHook.command("show").action(async () => {
  print({ schema_version: 1, ok: true, data: loadUnlockHook(hookDirectory()) });
});
unlockHook
  .command("set <command>")
  .description("Program to run when an unlock is needed; never run through a shell")
  .option("--min-interval <duration>", "Minimum time between runs, e.g. 60s or 5m")
  .option("--disabled", "Keep the command but stop running it")
  .action(async (command: string, options) => {
    const dir = hookDirectory();
    const value = loadUnlockHook(dir);
    value.command = parseHookCommand(command);
    value.enabled = !options.disabled;
    if (options.minInterval) {
      const ms = parseDuration(options.minInterval);
      if (ms === null) {
        throw new AkbError("INVALID_HOOK", "The interval cannot be never.", 2);
      }
      value.min_interval_s = Math.ceil(ms / 1000);
    }
    saveUnlockHook(dir, value);
    print({ schema_version: 1, ok: true, data: value });
  });
unlockHook
  .command("clear")
  .description("Remove the unlock hook")
  .action(async () => {
    clearUnlockHook(hookDirectory());
    print({ schema_version: 1, ok: true, data: { removed: true } });
  });

const proxyDirectory = () => profileDirectory(program.opts().profile);
const collect = (value: string, previous: string[]) => [...previous, value];
const proxy = program
  .command("proxy")
  .description(
    "Local HTTP proxy that attaches a vault credential to requests, so the agent never holds the value",
  );
const proxyRoute = proxy
  .command("route")
  .description("A route maps a local path prefix to one upstream and one reference");
proxyRoute
  .command("add <name>")
  .description("Add a route: requests to /<name>/... get the credential in the declared headers")
  .requiredOption("--upstream <url>", "Upstream origin, for example https://api.github.com")
  .requiredOption("--ref <ref>", "Vault reference the route reads: ref:<name> or id:<uuid>")
  .option("--field <field>", "Field {value} expands to (default password)", "password")
  .requiredOption(
    "--header <name:template>",
    "Header the route sets, containing {value} or {field:<name>}; repeatable",
    collect,
    [],
  )
  .option(
    "--method <method>",
    "Allowed HTTP method; repeatable, defaults to the usual set",
    collect,
    [],
  )
  .option("--allow-http", "Permit a plain-http upstream, for a local test server only")
  .action(
    (
      name: string,
      options: {
        upstream: string;
        ref: string;
        field: string;
        header: string[];
        method: string[];
        allowHttp?: boolean;
      },
    ) => {
      const dir = proxyDirectory();
      const config = loadRoutes(dir);
      const route = buildRoute({
        name,
        upstream: options.upstream,
        ref: options.ref,
        field: options.field,
        headers: options.header,
        methods: options.method,
        allowHttp: options.allowHttp === true,
      });
      if (config.routes.some((existing) => existing.name === route.name)) {
        throw new AkbError(
          "INVALID_ROUTE",
          "A route with this name exists; remove it before adding it again.",
          2,
        );
      }
      config.routes.push(route);
      saveRoutes(dir, config);
      print({
        schema_version: 1,
        ok: true,
        data: {
          name: route.name,
          upstream: route.upstream,
          ref: route.ref,
          field: route.field,
          headers: route.headers.map((header) => header.name),
          methods: route.methods,
        },
      });
    },
  );
proxyRoute
  .command("list")
  .description("List routes. Only references are stored; no value is ever written to disk.")
  .action(() => {
    print({
      schema_version: 1,
      ok: true,
      data: { routes: loadRoutes(proxyDirectory()).routes },
    });
  });
proxyRoute
  .command("remove <name>")
  .description("Remove a route")
  .action((name: string) => {
    const dir = proxyDirectory();
    const config = loadRoutes(dir);
    const routeName = parseRouteName(name);
    const remaining = config.routes.filter((route) => route.name !== routeName);
    if (remaining.length === config.routes.length) {
      throw new AkbError("NO_ROUTE", "No route has this name.", 3);
    }
    saveRoutes(dir, { version: 1, routes: remaining });
    print({ schema_version: 1, ok: true, data: { removed: routeName } });
  });
proxy
  .command("token")
  .description(
    "Print the local proxy token. It authorises the proxy only, never the vault; rotate it if leaked.",
  )
  .option("--rotate", "Replace the current token; running proxies keep the old one")
  .action((options: { rotate?: boolean }) => {
    const token = ensureToken(proxyDirectory(), options.rotate === true);
    print({ schema_version: 1, ok: true, data: { token } });
  });
proxy
  .command("start")
  .description("Serve the proxy on loopback. The agent calls /<route>/<path> with X-AKB-Token.")
  .option("--port <number>", "Loopback port; the next free one is used when busy")
  .option("--cache <seconds>", "Reuse a resolved value for this many seconds (0 = never)", "0")
  .option("--timeout <seconds>", "Upstream deadline for one request", "60")
  .option("--no-redact", "Do not scan textual responses for injected values")
  .option("--detach", "Keep the proxy running after this command returns")
  .action(
    async (options: {
      port?: string;
      cache: string;
      timeout: string;
      redact?: boolean;
      detach?: boolean;
    }) => {
      const profile: string = program.opts().profile;
      const dir = proxyDirectory();
      const config = loadRoutes(dir);
      if (config.routes.length === 0) {
        throw new AkbError("NO_ROUTE", "Add a route first: akb proxy route add <name> ...", 2);
      }
      const existing = loadProxyState(dir);
      if (existing && (await probeProxy(existing, ensureToken(dir))).running) {
        throw new AkbError(
          "ALREADY_RUNNING",
          `A proxy is already running on 127.0.0.1:${existing.port}; stop it first.`,
          8,
        );
      }
      const cacheSeconds = Number(options.cache);
      const timeoutSeconds = Number(options.timeout);
      if (!Number.isSafeInteger(cacheSeconds) || cacheSeconds < 0) {
        throw new AkbError("INVALID_OPTIONS", "--cache must be a number of seconds.", 2);
      }
      if (!Number.isFinite(timeoutSeconds) || timeoutSeconds <= 0) {
        throw new AkbError("INVALID_OPTIONS", "--timeout must be a positive number of seconds.", 2);
      }
      let port: number | undefined;
      if (options.port !== undefined) {
        port = Number(options.port);
        if (!Number.isSafeInteger(port) || port < 0 || port > 65535) {
          throw new AkbError("INVALID_OPTIONS", "--port must be 0 to 65535.", 2);
        }
      }
      const token = ensureToken(dir);
      if (options.detach === true) {
        const args = [
          "--profile",
          profile,
          "proxy",
          "start",
          "--cache",
          options.cache,
          "--timeout",
          options.timeout,
          ...(port === undefined ? [] : ["--port", String(port)]),
          ...(options.redact === false ? ["--no-redact"] : []),
          "--json",
        ];
        const state = await startDetached(args, dir);
        print({
          schema_version: 1,
          ok: true,
          data: {
            url: `http://127.0.0.1:${state.port}`,
            port: state.port,
            pid: state.pid,
            routes: state.routes,
            detached: true,
          },
        });
        return;
      }
      // Both a control request and a signal end the same way: close, then remove the state.
      let requestedStop: () => void = () => {};
      const stopRequested = new Promise<void>((resolve) => {
        requestedStop = resolve;
      });
      const server = await serveProxy({
        config,
        token,
        perform: serialized(performer(profile)),
        audit: fileAudit(dir),
        cacheSeconds,
        timeoutMs: Math.ceil(timeoutSeconds * 1000),
        redact: options.redact !== false,
        readScreen: screenState,
        port,
        log: (message) => process.stderr.write(`${message}\n`),
        onStop: () => requestedStop(),
      });
      saveProxyState(dir, {
        version: 1,
        port: server.port,
        pid: process.pid,
        routes: config.routes.map((route) => route.name),
        started_at: new Date().toISOString(),
      });
      const url = `http://127.0.0.1:${server.port}`;
      process.stderr.write(
        `AKB proxy on ${url} (${config.routes.length} route${config.routes.length === 1 ? "" : "s"}); token: akb proxy token\n`,
      );
      print({
        schema_version: 1,
        ok: true,
        data: { url, port: server.port, routes: config.routes.map((route) => route.name) },
      });
      const signalled = new Promise<void>((resolve) => {
        process.once("SIGINT", resolve);
        process.once("SIGTERM", resolve);
      });
      await Promise.race([stopRequested, signalled]);
      clearProxyState(dir);
      await server.close();
    },
  );

proxy
  .command("status")
  .description("Report whether a proxy is running for this profile")
  .action(async () => {
    const dir = proxyDirectory();
    const state = loadProxyState(dir);
    if (!state) {
      print({ schema_version: 1, ok: true, data: { running: false } });
      return;
    }
    const probe = await probeProxy(state, ensureToken(dir));
    print({
      schema_version: 1,
      ok: true,
      data: {
        running: probe.running,
        url: `http://127.0.0.1:${state.port}`,
        port: state.port,
        pid: state.pid,
        routes: probe.routes ?? state.routes,
        ...(probe.status === 401 ? { token_stale: true } : {}),
      },
    });
  });

proxy
  .command("stop")
  .description("Stop the proxy that is running for this profile")
  .action(async () => {
    const dir = proxyDirectory();
    const state = loadProxyState(dir);
    if (!state) {
      throw new AkbError("NOT_RUNNING", "No proxy is running for this profile.", 5);
    }
    try {
      await stopProxy(state, ensureToken(dir));
    } finally {
      clearProxyState(dir);
    }
    print({ schema_version: 1, ok: true, data: { stopped: true, port: state.port } });
  });

void program.parseAsync().catch((error: unknown) => {
  if (error instanceof CommanderError) {
    process.exitCode = process.env.BW_CLEANEXIT ? 0 : error.exitCode;
    if (error.exitCode && machineOutput()) {
      print(failure(new AkbError("INVALID_ARGUMENT", "Invalid command arguments; see --help.", 2)));
    }
  } else {
    print(failure(error));
  }
});
