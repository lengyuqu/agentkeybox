import { isAbsolute } from "node:path";
import { Writable } from "node:stream";

import {
  AkbError,
  beforeRunFailure,
  bindingFailure,
  CREDENTIAL_PURPOSES,
  parsePurpose,
  parseSecretSpecsPayload,
  SecretSpec,
} from "./protocol";
import type { RunOutcome } from "./run";

/**
 * A small MCP server over standard input and output, written against the protocol directly:
 * a secrets tool should not pull a general SDK and its dependencies into its bundle.
 *
 * What it offers is chosen by what a model's context must never receive. No tool returns a
 * password, a token, a TOTP code or any other credential value. Values are only ever used
 * inside `akb_run`, whose output is filtered. Writes accept no values either: a value in a
 * tool call is already in the conversation, so passwords can only be generated.
 */

const SUPPORTED_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_MESSAGE_BYTES = 1024 * 1024;
const MAX_OUTPUT_BYTES = 64 * 1024;
const DEFAULT_TIMEOUT_SECONDS = 120;
const MAX_TIMEOUT_SECONDS = 600;

type Json = Record<string, unknown>;

const DEFAULT_FIND_LIMIT = 50;
const MAX_FIND_LIMIT = 100;

interface FindPage {
  items: unknown[];
  next_cursor: string | null;
}

export interface McpDeps {
  perform: (operation: string, args?: Record<string, string>) => Promise<unknown>;
  /** Run a command with secrets injected. The sinks receive output that is already filtered. */
  run: (
    command: string[],
    specs: SecretSpec[],
    sinks: { out: Writable; err: Writable },
    timeoutMs: number,
    cwd?: string,
  ) => Promise<RunOutcome>;
  readOnly: boolean;
  version: string;
}

interface Tool {
  name: string;
  description: string;
  inputSchema: Json;
  write?: boolean;
  call: (input: Json, deps: McpDeps) => Promise<unknown>;
}

const REF = {
  type: "string",
  description: "Exact reference: ref:<name> or id:<uuid>.",
} as const;

const FOLDER = {
  type: ["string", "null"],
  description: "Exact folder name or id:<uuid>. Use null for unfiled.",
};

const PURPOSE = {
  type: "string",
  enum: CREDENTIAL_PURPOSES,
  description: "An explicit non-secret credential purpose, for example api-token.",
};

function invalid(message: string): AkbError {
  return new AkbError("INVALID_ARGUMENT", message, 2);
}

function text(input: Json, key: string, required = false): string | undefined {
  const value = input[key];
  if (value === undefined && !required) {
    return undefined;
  }
  if (typeof value !== "string" || value.length === 0 || value.length > 2048) {
    throw invalid(`Provide ${key} as a non-empty string.`);
  }
  return value;
}

/** Enforce the same allowed keys advertised by tools/list, including env entries.
 * Error messages may name schema keys, never untrusted input or its values.
 */
function validateKeys(input: unknown, schema: Json, property?: string): void {
  if (schema.type === "array" && Array.isArray(input) && schema.items) {
    for (const [index, item] of input.entries()) {
      try {
        validateKeys(item, schema.items as Json);
      } catch (error) {
        if (property !== "env" || !(error instanceof AkbError)) {
          throw error;
        }
        throw new AkbError(
          error.code,
          error.message,
          error.exitCode,
          bindingFailure(index, item?.name),
        );
      }
    }
  } else if (schema.type === "object") {
    const properties = schema.properties as Json;
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      throw invalid("Provide an object.");
    }
    if (Object.keys(input).some((key) => !Object.prototype.hasOwnProperty.call(properties, key))) {
      const keys = Object.keys(properties);
      throw invalid(
        keys.length
          ? "Unknown argument. Allowed keys: " + keys.join(", ") + "."
          : "This tool takes no arguments.",
      );
    }
    for (const [key, value] of Object.entries(input)) {
      validateKeys(value, properties[key] as Json, key);
    }
  }
}

function folderArguments(input: Json): Record<string, string> {
  if (input.folder === null) {
    return { unfiled: "1" };
  }
  const folder = text(input, "folder");
  return folder === undefined ? {} : { folder };
}

function whole(input: Json, key: string): string | undefined {
  const value = input[key];
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw invalid(`Provide ${key} as a whole number.`);
  }
  return String(value);
}

function runArguments(input: Json) {
  const { command, env } = input;
  if (
    !Array.isArray(command) ||
    command.length === 0 ||
    command.some(
      (part, index) =>
        typeof part !== "string" ||
        part.length > 8192 ||
        part.includes("\0") ||
        (index === 0 && !part.trim()),
    )
  ) {
    throw invalid(
      "Provide a non-empty program and string arguments of up to 8192 characters without NUL bytes.",
    );
  }
  if (!Array.isArray(env)) {
    throw invalid("Provide env as a list.");
  }
  const specs = parseSecretSpecsPayload(
    JSON.stringify(
      env.map((entry: Json) => ({
        name: entry.name,
        ref: entry.ref,
        field: entry.field === undefined ? "password" : entry.field,
      })),
    ),
  );
  const seconds = Number(whole(input, "timeout_seconds") ?? DEFAULT_TIMEOUT_SECONDS);
  if (seconds < 1 || seconds > MAX_TIMEOUT_SECONDS) {
    throw invalid(`timeout_seconds must be from 1 to ${MAX_TIMEOUT_SECONDS}.`);
  }
  const cwd = text(input, "cwd");
  if (cwd !== undefined && (!isAbsolute(cwd) || cwd.includes("\0"))) {
    throw invalid("Provide cwd as an absolute directory path.");
  }
  return { command: command as string[], specs, timeoutMs: seconds * 1000, cwd };
}

/** Keep redacted bytes in owned, bounded storage. The suffix is a circular buffer. */
function capture() {
  const head = Buffer.alloc(MAX_OUTPUT_BYTES / 4);
  const tail = Buffer.alloc(MAX_OUTPUT_BYTES - head.length);
  let total = 0;
  let next = 0;
  const sink = new Writable({
    write(chunk: Buffer, _encoding, done) {
      const prefix = Math.min(chunk.length, Math.max(0, head.length - total));
      if (prefix) {
        chunk.copy(head, total, 0, prefix);
      }
      total += chunk.length;
      const remaining = chunk.length - prefix;
      if (remaining >= tail.length) {
        chunk.copy(tail, 0, chunk.length - tail.length);
        next = 0;
      } else if (remaining > 0) {
        const first = Math.min(remaining, tail.length - next);
        chunk.copy(tail, next, prefix, prefix + first);
        if (first < remaining) {
          chunk.copy(tail, 0, prefix + first);
        }
        next = (next + remaining) % tail.length;
      }
      done();
    },
  });
  return {
    sink,
    result: () => {
      if (total <= MAX_OUTPUT_BYTES) {
        return { text: Buffer.concat([head, tail], total).toString("utf8"), dropped: 0 };
      }
      const orderedTail = Buffer.concat([tail.subarray(next), tail.subarray(0, next)]);
      const gap = "\n[... omitted ...]\n";
      let end = head.length - Buffer.byteLength(gap);
      let start = 0;
      // Keep UTF-8 characters at both edges of the omission intact.
      while (end > 0 && (head[end] & 0xc0) === 0x80) {
        end--;
      }
      while (start < orderedTail.length && (orderedTail[start] & 0xc0) === 0x80) {
        start++;
      }
      return {
        text: head.toString("utf8", 0, end) + gap + orderedTail.toString("utf8", start),
        dropped: total - end - (orderedTail.length - start),
      };
    },
  };
}

const TOOLS: Tool[] = [
  {
    name: "akb_status",
    description:
      "Report the selected profile and its vault state. For a locked vault, have the user run akb --profile <profile> auth unlock in their own terminal. A locked screen requires unlocking the desktop. Never request the master password.",
    inputSchema: { type: "object", properties: {} },
    call: (_input, deps) => deps.perform("status"),
  },
  {
    name: "akb_find",
    description:
      "Find items by site, text, purpose or folder. Results include the item ID, folder, explicit purpose and available credential fields. Use recursive: true with a named folder to include its subfolders, or folder: null to find unfiled items. Use selector for the next tool, injectable_fields for akb_run, and operations for passkey signing. Continue with next_cursor and the same filters.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "A domain or address, for example github.com." },
        search: { type: "string", description: "Matches name, reference or username." },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: MAX_FIND_LIMIT,
          default: DEFAULT_FIND_LIMIT,
        },
        cursor: { type: "string", description: "Pass the next_cursor from the previous page." },
        folder: FOLDER,
        recursive: { type: "boolean", description: "Include subfolders of the specified folder." },
        purpose: PURPOSE,
        trashed: {
          type: "boolean",
          description: "List deleted logins instead (with search, not url), to restore one.",
        },
      },
    },
    call: (input, deps) => {
      const url = text(input, "url");
      const search = text(input, "search");
      const purpose = parsePurpose(text(input, "purpose"));
      const folder = folderArguments(input);
      if (input.trashed !== undefined && typeof input.trashed !== "boolean") {
        throw invalid("Provide trashed as true or false.");
      }
      if (input.recursive !== undefined && typeof input.recursive !== "boolean") {
        throw invalid("Provide recursive as true or false.");
      }
      if (input.recursive === true && folder.folder === undefined) {
        throw invalid("Recursive queries require a specific folder.");
      }
      const limit = Number(whole(input, "limit") ?? DEFAULT_FIND_LIMIT);
      if (limit < 1 || limit > MAX_FIND_LIMIT) {
        throw invalid("Provide a limit between 1 and 100.");
      }
      const cursor = text(input, "cursor");
      return deps.perform("list", {
        limit: String(limit),
        ...(cursor === undefined ? {} : { cursor }),
        ...(url === undefined ? {} : { url }),
        ...(search === undefined ? {} : { search }),
        ...folder,
        ...(input.recursive === true ? { recursive: "1" } : {}),
        ...(purpose === undefined ? {} : { purpose }),
        ...(input.trashed === true ? { trashed: "1" } : {}),
      });
    },
  },
  {
    name: "akb_show",
    description:
      "Describe an item's folder, explicit purpose, fields and addresses. Use its ID for an imported item.",
    inputSchema: { type: "object", properties: { ref: REF }, required: ["ref"] },
    call: (input, deps) => deps.perform("show", { ref: text(input, "ref", true) as string }),
  },
  {
    name: "akb_folders",
    description: "List personal vault folders and their IDs.",
    inputSchema: { type: "object", properties: {} },
    call: (_input, deps) => deps.perform("folders"),
  },
  {
    name: "akb_run",
    description:
      "Run a command with credentials in its environment. This is the only way to use a credential: you name the logins, AgentKeybox puts their values into environment variables for that command, and anything the command prints that contains a value is replaced with [REDACTED:NAME]. The command runs without a shell and without standard input. Pass the program and its arguments as separate items in `command`, and refer to values as environment variables. Check started and timed_out before retrying. child_exit_code is the observed child exit code or null.",
    inputSchema: {
      type: "object",
      properties: {
        env: {
          type: "array",
          minItems: 1,
          maxItems: 64,
          description: "Credentials to inject.",
          items: {
            type: "object",
            properties: {
              name: { type: "string", description: "Environment variable name, e.g. GH_TOKEN." },
              ref: REF,
              field: {
                type: "string",
                description:
                  "password (default), username, notes, totp, private_key or public_key (SSH key items), or custom:<name>. totp injects the current code.",
              },
            },
            additionalProperties: false,
            required: ["name", "ref"],
          },
        },
        cwd: {
          type: "string",
          description:
            "Absolute working directory for this command. Defaults to the MCP server directory.",
        },
        command: {
          type: "array",
          minItems: 1,
          items: { type: "string", maxLength: 8192 },
          description: "A non-empty program name, then its arguments. NUL bytes are invalid.",
        },
        timeout_seconds: {
          type: "integer",
          minimum: 1,
          maximum: MAX_TIMEOUT_SECONDS,
          description: `Total time for queuing, vault sync and command execution. Default ${DEFAULT_TIMEOUT_SECONDS}.`,
        },
      },
      required: ["env", "command"],
    },
    call: async (input, deps) => {
      let args: ReturnType<typeof runArguments>;
      try {
        args = runArguments(input);
      } catch (error) {
        throw beforeRunFailure(error);
      }
      const { command, specs, timeoutMs, cwd } = args;
      const out = capture();
      const err = capture();
      const outcome = await deps.run(
        command,
        specs,
        { out: out.sink, err: err.sink },
        timeoutMs,
        cwd,
      );
      const stdout = out.result();
      const stderr = err.result();
      return {
        ...outcome,
        stdout: stdout.text,
        stderr: stderr.text,
        ...(stdout.dropped + stderr.dropped > 0
          ? {
              truncated: "Output was cut in the middle.",
              stdout_dropped_bytes: stdout.dropped,
              stderr_dropped_bytes: stderr.dropped,
            }
          : {}),
      };
    },
  },
  {
    name: "akb_passkey_assert",
    description:
      "Sign in to a site with a passkey stored in the vault. Give the login and the site's origin and challenge; you get back the signed response (credential id, client data, authenticator data, signature) to hand to the site. The private key never leaves the vault. It does not claim user verification, so a site that requires it will refuse.",
    inputSchema: {
      type: "object",
      properties: {
        ref: REF,
        origin: {
          type: "string",
          description: "The site's origin, for example https://example.com.",
        },
        challenge: { type: "string", description: "The site's challenge, as base64url text." },
      },
      required: ["ref", "origin", "challenge"],
    },
    call: (input, deps) =>
      deps.perform("assert", {
        ref: text(input, "ref", true) as string,
        origin: text(input, "origin", true) as string,
        challenge: text(input, "challenge", true) as string,
      }),
  },
  {
    name: "akb_passkey_create",
    description:
      "Create a passkey for a site and store it in an existing login that has none (make one with akb_create first). Give the origin, the site's challenge and user id as it sent them, and the user name; keep the returned registration_id for a possible discard. You get back the public answer (credential id, client data, attestation object, public key) to hand to the site. The private key never leaves the vault. It does not claim user verification. A login that already has a passkey is never overwritten.",
    write: true,
    inputSchema: {
      type: "object",
      properties: {
        ref: REF,
        origin: {
          type: "string",
          description: "The site's origin, for example https://example.com.",
        },
        challenge: { type: "string", description: "The site's challenge, as base64url text." },
        user_id: { type: "string", description: "The site's user id for this account, base64url." },
        user_name: {
          type: "string",
          description: "The user name the site shows for this account.",
        },
        display_name: { type: "string" },
        rp_id: { type: "string", description: "The site's id; defaults to the origin's host." },
        rp_name: { type: "string", description: "The site's name for itself." },
      },
      required: ["ref", "origin", "challenge", "user_id", "user_name"],
    },
    call: (input, deps) => {
      const optional = (key: string) => {
        const value = text(input, key);
        return value === undefined ? {} : { [key]: value };
      };
      return deps.perform("register", {
        ref: text(input, "ref", true) as string,
        origin: text(input, "origin", true) as string,
        challenge: text(input, "challenge", true) as string,
        user_id: text(input, "user_id", true) as string,
        user_name: text(input, "user_name", true) as string,
        ...optional("display_name"),
        ...optional("rp_id"),
        ...optional("rp_name"),
      });
    },
  },
  {
    name: "akb_passkey_discard",
    description:
      "Undo a passkey registration that the site rejected. Creating a passkey stores it before the site confirms, so a failed registration leaves one behind that the site does not know about. Call this after a failed registration to remove exactly the passkey that was just created; it never touches a passkey the login already had.",
    write: true,
    inputSchema: {
      type: "object",
      properties: {
        registration_id: {
          type: "string",
          description: "registration_id returned by akb_passkey_create.",
        },
      },
      required: ["registration_id"],
    },
    call: (input, deps) =>
      deps.perform("discard", { registration_id: text(input, "registration_id", true) as string }),
  },
  {
    name: "akb_create",
    description:
      "Create a login with a generated password, or an SSH key item with a generated Ed25519 key pair (type: ssh). You cannot choose the secret: it is stored without being shown, and you use it through akb_run. The reference must not be used by another item.",
    write: true,
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string" },
        ref: { type: "string", description: "New reference name (without the ref: prefix)." },
        type: {
          type: "string",
          enum: ["login", "ssh"],
          description: "Default login. ssh takes no username, urls or length.",
        },
        username: { type: "string" },
        folder: FOLDER,
        purpose: PURPOSE,
        urls: { type: "array", maxItems: 16, items: { type: "string" } },
        length: { type: "integer", minimum: 8, maximum: 128, description: "Default 24." },
      },
      required: ["name", "ref"],
    },
    call: (input, deps) => {
      const type = text(input, "type") ?? "login";
      if (type !== "login" && type !== "ssh") {
        throw invalid("Item type must be login or ssh.");
      }
      const urls = input.urls ?? [];
      if (!Array.isArray(urls) || urls.some((url) => typeof url !== "string")) {
        throw invalid("Provide urls as a list of strings.");
      }
      const username = text(input, "username");
      const length = whole(input, "length");
      const destination = folderArguments(input);
      const purpose = parsePurpose(text(input, "purpose"));
      if (type === "ssh") {
        if (username !== undefined || urls.length > 0 || length !== undefined) {
          throw invalid("Username, urls and length are for logins.");
        }
        return deps.perform("create", {
          type: "ssh",
          name: text(input, "name", true) as string,
          ref: text(input, "ref", true) as string,
          generate: "1",
          ...destination,
          ...(purpose === undefined ? {} : { purpose }),
        });
      }
      return deps.perform("create", {
        name: text(input, "name", true) as string,
        ref: text(input, "ref", true) as string,
        urls: JSON.stringify(urls),
        generate: "1",
        ...destination,
        ...(purpose === undefined ? {} : { purpose }),
        ...(username === undefined ? {} : { username }),
        ...(length === undefined ? {} : { length }),
      });
    },
  },
  {
    name: "akb_folder_create",
    description: "Create a personal folder in the vault.",
    write: true,
    inputSchema: { type: "object", properties: { name: { type: "string" } }, required: ["name"] },
    call: (input, deps) =>
      deps.perform("folder-create", { name: text(input, "name", true) as string }),
  },
  {
    name: "akb_move",
    description:
      "Move existing items into a personal folder, or use folder: null to unfile them. Imports and manually created items can be moved by ID.",
    write: true,
    inputSchema: {
      type: "object",
      properties: {
        refs: { type: "array", items: REF, minItems: 1 },
        folder: FOLDER,
      },
      required: ["refs", "folder"],
    },
    call: (input, deps) => {
      if (
        !Array.isArray(input.refs) ||
        !input.refs.length ||
        input.refs.some((ref) => typeof ref !== "string")
      ) {
        throw invalid("Provide exact item references as a non-empty list.");
      }
      if (input.folder === undefined) {
        throw invalid("Provide the destination folder, or null to unfile.");
      }
      return deps.perform("move", { refs: JSON.stringify(input.refs), ...folderArguments(input) });
    },
  },
  {
    name: "akb_set_purpose",
    description:
      "Label an existing item's credential purpose. Use its ID for an imported item and null to clear the label.",
    write: true,
    inputSchema: {
      type: "object",
      properties: {
        ref: REF,
        purpose: { ...PURPOSE, type: ["string", "null"], enum: [...CREDENTIAL_PURPOSES, null] },
      },
      required: ["ref", "purpose"],
    },
    call: (input, deps) => {
      const ref = text(input, "ref", true) as string;
      const value =
        input.purpose === null ? "" : (parsePurpose(text(input, "purpose", true)) as string);
      return deps.perform("set", { ref, field: "purpose", value });
    },
  },
  {
    name: "akb_rotate",
    description:
      "Replace a login's password, or an SSH key item's key pair (field: private_key), with a newly generated one. Supply a new request_id for each intended rotation and reuse it on retries in the same profile. A replay confirms the previous write.",
    write: true,
    inputSchema: {
      type: "object",
      properties: {
        ref: REF,
        request_id: {
          type: "string",
          pattern: "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
          description: "Stable non-secret ID for retries of this rotation.",
        },
        field: {
          type: "string",
          enum: ["password", "private_key"],
          description: "Default password. private_key generates a new Ed25519 key pair.",
        },
        length: { type: "integer", minimum: 8, maximum: 128, description: "Default 24." },
      },
      required: ["ref"],
    },
    call: (input, deps) => {
      const field = text(input, "field") ?? "password";
      if (field !== "password" && field !== "private_key") {
        throw invalid("Field must be password or private_key.");
      }
      const length = whole(input, "length");
      if (field === "private_key" && length !== undefined) {
        throw invalid("Length is for passwords.");
      }
      const requestId = text(input, "request_id");
      return deps.perform("set", {
        ...(requestId === undefined ? {} : { request_id: requestId }),
        ref: text(input, "ref", true) as string,
        field,
        generate: "1",
        ...(length === undefined ? {} : { length }),
      });
    },
  },
  {
    name: "akb_restore",
    description:
      "Bring a deleted login back from the trash. Find it with akb_find and trashed: true. Fails if its reference has been used again since.",
    write: true,
    inputSchema: { type: "object", properties: { ref: REF }, required: ["ref"] },
    call: (input, deps) => deps.perform("restore", { ref: text(input, "ref", true) as string }),
  },
  {
    name: "akb_delete",
    description:
      "Move a login to the vault's trash. It is not destroyed: its owner can restore it. Needs an exact reference.",
    write: true,
    inputSchema: { type: "object", properties: { ref: REF }, required: ["ref"] },
    call: (input, deps) => deps.perform("delete", { ref: text(input, "ref", true) as string }),
  },
];

export function toolNames(readOnly: boolean): string[] {
  return TOOLS.filter((tool) => !(readOnly && tool.write)).map((tool) => tool.name);
}

function reply(id: unknown, result: unknown) {
  return { jsonrpc: "2.0", id, result };
}

function fault(id: unknown, code: number, message: string) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

/** Errors are shown to the model, so they are the fixed messages AKB already returns. */
function toolFailure(error: unknown) {
  const known = error instanceof AkbError;
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify({
          code: known ? error.code : "INTERNAL_ERROR",
          ...(known ? error.startFailure : undefined),
          message: known ? error.message : "Operation failed; no upstream payload was logged.",
        }),
      },
    ],
  };
}

/** Handle one JSON-RPC message. Notifications produce no response. */
export async function handleMessage(message: unknown, deps: McpDeps): Promise<Json | undefined> {
  const request = message as Json | null;
  if (!request || typeof request !== "object" || Array.isArray(request)) {
    return fault(null, -32600, "Invalid request.");
  }
  const { id, method } = request;
  const notification = id === undefined;
  if (typeof method !== "string") {
    return notification ? undefined : fault(id, -32600, "Invalid request.");
  }
  const params = (request.params ?? {}) as Json;
  switch (method) {
    case "initialize": {
      const wanted = params.protocolVersion;
      return reply(id, {
        protocolVersion: SUPPORTED_VERSIONS.includes(wanted as string)
          ? wanted
          : SUPPORTED_VERSIONS[0],
        capabilities: { tools: {} },
        serverInfo: { name: "agentkeybox", version: deps.version },
        instructions:
          "AgentKeybox never returns credential values. Find logins with akb_find, and use them through akb_run.",
      });
    }
    case "ping":
      return reply(id, {});
    case "tools/list":
      return reply(id, {
        tools: TOOLS.filter((tool) => !(deps.readOnly && tool.write)).map(
          ({ name, description, inputSchema }) => ({
            name,
            description,
            inputSchema: { ...inputSchema, additionalProperties: false },
          }),
        ),
      });
    case "tools/call": {
      const tool = TOOLS.find((candidate) => candidate.name === params.name);
      if (!tool || (deps.readOnly && tool.write)) {
        return fault(id, -32602, "Unknown tool.");
      }
      const input = params.arguments === undefined ? {} : params.arguments;
      try {
        if (!input || typeof input !== "object" || Array.isArray(input)) {
          throw invalid("Arguments must be an object.");
        }
        validateKeys(input, tool.inputSchema);
      } catch (error) {
        return reply(id, toolFailure(tool.name === "akb_run" ? beforeRunFailure(error) : error));
      }
      try {
        const data = await tool.call(input as Json, deps);
        if (tool.name === "akb_find") {
          const page = data as FindPage;
          // Keep the original first text block (an array) for existing MCP clients.
          const content = [{ type: "text", text: JSON.stringify(page.items) }];
          if (page.next_cursor !== null) {
            content.push({ type: "text", text: JSON.stringify({ next_cursor: page.next_cursor }) });
          }
          return reply(id, { structuredContent: page, content });
        }
        return reply(id, { content: [{ type: "text", text: JSON.stringify(data) }] });
      } catch (error) {
        return reply(id, toolFailure(error));
      }
    }
    default:
      // Notifications such as notifications/initialized need no answer.
      return notification ? undefined : fault(id, -32601, "Method not found.");
  }
}

/** Read newline-delimited JSON-RPC from `input` and write responses to `output`. */
export function serveMcp(
  input: NodeJS.ReadableStream,
  output: Writable,
  deps: McpDeps,
): Promise<void> {
  return new Promise((resolve) => {
    let buffer = "";
    let pending = 0;
    let ended = false;
    const finish = () => {
      if (ended && pending === 0) {
        resolve();
      }
    };
    const send = (message: Json) => output.write(JSON.stringify(message) + "\n");
    const handleLine = (line: string) => {
      if (!line.trim()) {
        return;
      }
      let message: unknown;
      try {
        message = JSON.parse(line);
      } catch {
        send(fault(null, -32700, "Parse error."));
        return;
      }
      // Calls run side by side; the vault serializes them where it must.
      pending++;
      void handleMessage(message, deps)
        .then((response) => response && send(response))
        .finally(() => {
          pending--;
          finish();
        });
    };
    input.setEncoding?.("utf8");
    input.on("data", (chunk: string) => {
      buffer += chunk;
      if (Buffer.byteLength(buffer) > MAX_MESSAGE_BYTES) {
        buffer = "";
        send(fault(null, -32600, "Message too large."));
        return;
      }
      let newline: number;
      while ((newline = buffer.indexOf("\n")) >= 0) {
        handleLine(buffer.slice(0, newline));
        buffer = buffer.slice(newline + 1);
      }
    });
    input.on("end", () => {
      handleLine(buffer);
      ended = true;
      finish();
    });
  });
}
