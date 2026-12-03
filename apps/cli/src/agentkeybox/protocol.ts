import { CipherRepromptType } from "@bitwarden/common/vault/enums/cipher-reprompt-type";
import { CipherType } from "@bitwarden/common/vault/enums/cipher-type";

interface StartFailure {
  env_index?: number;
  env_name?: string;
  started: false;
}

export class AkbError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly exitCode = 1,
    readonly startFailure?: StartFailure,
  ) {
    super(message);
  }
}

/** Use only when the command is known not to have started. */
export function beforeRunFailure(error: unknown): AkbError {
  if (error instanceof AkbError) {
    return error.startFailure
      ? error
      : new AkbError(error.code, error.message, error.exitCode, { started: false });
  }
  return new AkbError("INTERNAL_ERROR", "Operation failed; no upstream payload was logged.", 1, {
    started: false,
  });
}

export interface Request {
  operation: string;
  args?: Record<string, string>;
}

export interface Reply {
  schema_version: 1;
  ok: boolean;
  data?: unknown;
  error?: { code: string; message: string; exit_code: number } & Partial<StartFailure>;
}

export function failure(error: unknown): Reply {
  const known = error instanceof AkbError;
  return {
    schema_version: 1,
    ok: false,
    error: {
      code: known ? error.code : "INTERNAL_ERROR",
      message: known ? error.message : "Operation failed; no upstream payload was logged.",
      exit_code: known ? error.exitCode : 1,
      ...(known ? error.startFailure : undefined),
    },
  };
}

/** A deliberately narrow view: never serialize an upstream CipherView wholesale. */
export interface Item {
  id: string;
  name?: string;
  type?: number;
  folderId?: string;
  isDeleted?: boolean;
  deletedDate?: unknown;
  viewPassword?: boolean;
  reprompt?: number;
  login?: {
    username?: string;
    password?: string;
    totp?: string;
    uris?: { uri?: string }[];
    fido2Credentials?: { rpId?: string }[];
  };
  notes?: string;
  sshKey?: { privateKey?: string; publicKey?: string; keyFingerprint?: string };
  fields?: { name?: string; value?: string; type?: number }[];
}

export const PURPOSE_FIELD = "agentkeybox.purpose";
export const CREDENTIAL_PURPOSES = [
  "web-login",
  "ssh-login",
  "ssh-key",
  "api-token",
  "oauth",
  "cloud-credentials",
  "database-dsn",
  "service-account",
  "webhook-signing",
  "browser-session",
  "recovery-codes",
  "mtls",
  "other",
] as const;
export type CredentialPurpose = (typeof CREDENTIAL_PURPOSES)[number];

function knownPurpose(value: unknown): CredentialPurpose | undefined {
  return CREDENTIAL_PURPOSES.find((purpose) => purpose === value);
}

export function parsePurpose(value: string | undefined): CredentialPurpose | undefined {
  if (value === undefined) {
    return undefined;
  }
  const purpose = knownPurpose(value);
  if (!purpose) {
    throw new AkbError("INVALID_ARGUMENT", "Choose a supported credential purpose.", 2);
  }
  return purpose;
}

export function reference(item: Item): string | undefined {
  return item.fields?.find((field) => field.name === "agentkeybox.ref")?.value;
}

/** Accept an address or a bare domain. Returns undefined when none was given. */
export function normalizeUrl(input: string | undefined): string | undefined {
  if (input === undefined) {
    return undefined;
  }
  const value = input.trim();
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `https://${value}`;
  let valid = value.length > 0 && value.length <= 2048;
  try {
    valid = valid && new URL(withScheme).host !== "";
  } catch {
    valid = false;
  }
  if (!valid) {
    throw new AkbError("INVALID_URL", "Provide a valid URL or domain.", 2);
  }
  return withScheme;
}

/**
 * Where a login is used, reduced to scheme and host. Addresses can carry tokens in the path
 * or query, so discovery output never includes more than the origin.
 */
export function origins(item: Item): string[] {
  const found = new Set<string>();
  for (const { uri } of item.login?.uris ?? []) {
    try {
      const url = new URL(uri ?? "");
      if (url.host) {
        found.add(`${url.protocol}//${url.host}`);
      }
    } catch {
      // Not an address (for example a plain domain-less value); nothing safe to show.
    }
  }
  return [...found];
}

function requiresMasterPassword(item: Item): boolean {
  return (item.reprompt ?? CipherRepromptType.None) !== CipherRepromptType.None;
}

export function assertNoMasterPasswordReprompt(item: Item): void {
  if (requiresMasterPassword(item)) {
    throw new AkbError(
      "PERMISSION_DENIED",
      "This item asks for the master password each time; use it in an official client.",
      7,
    );
  }
}

function assertCredentialReadable(item: Item): void {
  assertNoMasterPasswordReprompt(item);
  if (item.viewPassword === false) {
    throw new AkbError("PERMISSION_DENIED", "Credential visibility is restricted.", 7);
  }
}

export function metadata(item: Item) {
  const labels = item.fields?.filter((field) => field.name === PURPOSE_FIELD);
  const purpose = labels?.length === 1 ? knownPurpose(labels[0].value) : undefined;
  const active = !item.isDeleted && !item.deletedDate;
  const custom =
    item.fields?.filter((field) => field.name && !field.name.startsWith("agentkeybox.")) ?? [];
  const names = new Set<string>();
  const ambiguous = new Set<string>();
  for (const { name } of custom) {
    if (names.has(name!)) {
      ambiguous.add(name!);
    }
    names.add(name!);
  }
  const injectable =
    active && item.viewPassword !== false && !requiresMasterPassword(item)
      ? [
          ...(item.login?.username != null ? ["username"] : []),
          ...(item.login?.password != null ? ["password"] : []),
          ...(item.login?.totp?.trim() ? ["totp"] : []),
          ...(item.notes != null ? ["notes"] : []),
          ...(item.sshKey?.privateKey != null ? ["private_key"] : []),
          ...(item.sshKey?.publicKey != null ? ["public_key"] : []),
          ...custom
            .filter((f) => f.type !== 3 && f.value != null && !ambiguous.has(f.name!))
            .map((f) => "custom:" + f.name)
            .filter((name) => SECRET_FIELD.test(name)),
        ]
      : [];
  const canSign =
    active &&
    item.type === CipherType.Login &&
    item.reprompt === CipherRepromptType.None &&
    !!item.login?.fido2Credentials?.[0]?.rpId;
  return {
    id: item.id,
    selector: "id:" + item.id,
    injectable_fields: injectable,
    operations: [
      ...(injectable.length ? ["akb_run"] : []),
      ...(canSign ? ["akb_passkey_assert"] : []),
    ],
    ref: reference(item),
    name: item.name,
    type: item.type,
    ...(purpose ? { purpose } : {}),
    username: item.login?.username,
    uris: origins(item),
    // Which sites a passkey is for. The key itself is never shown; `passkey assert` signs with it.
    passkey_rp_ids: (item.login?.fido2Credentials ?? []).flatMap((c) => (c.rpId ? [c.rpId] : [])),
    credential_fields: [
      ...(item.login?.password != null ? ["password"] : []),
      ...(item.login?.fido2Credentials?.length ? ["passkey"] : []),
      ...(item.login?.totp?.trim() ? ["totp"] : []),
      ...(item.notes != null ? ["notes"] : []),
      ...(item.sshKey?.privateKey != null ? ["private_key", "public_key"] : []),
      ...custom.map((f) => "custom:" + f.name),
    ],
  };
}

/** Find one item by exact reference. `trashed` looks among deleted items instead of live ones. */
export function selectItem<T extends Item>(items: T[], ref: string, trashed = false): T {
  if (!ref?.startsWith("id:") && !ref?.startsWith("ref:")) {
    throw new AkbError("INVALID_REFERENCE", "Use id:<uuid> or ref:<exact-reference>.", 2);
  }
  const matches = items.filter(
    (item) =>
      (!!item.isDeleted || !!item.deletedDate) === trashed &&
      (ref.startsWith("id:") ? item.id === ref.slice(3) : reference(item) === ref.slice(4)),
  );
  if (!matches.length) {
    throw new AkbError("NOT_FOUND", "Account not found.", 5);
  }
  if (matches.length !== 1) {
    throw new AkbError("AMBIGUOUS_MATCH", "Reference is not unique; use id:<uuid>.", 6);
  }
  return matches[0];
}

/** Operations that read vault contents. They need a fresh sync and an active desktop. */
export const VAULT_READS: readonly string[] = [
  "sync",
  "list",
  "show",
  "folders",
  "get",
  "resolve",
  "assert",
];
/** Operations that change vault contents. They also need a fresh sync and an active desktop. */
export const VAULT_WRITES: readonly string[] = [
  "create",
  "folder-create",
  "move",
  "set",
  "delete",
  "restore",
  "register",
  "discard",
];
export const VAULT_ACCESS: readonly string[] = [...VAULT_READS, ...VAULT_WRITES];

export interface SecretSpec {
  name: string;
  ref: string;
  field: string;
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
export function bindingFailure(env_index: number, name: unknown): StartFailure {
  return {
    env_index,
    ...(typeof name === "string" && ENV_NAME.test(name) ? { env_name: name } : {}),
    started: false,
  };
}

const SECRET_FIELD = /^(password|username|notes|private_key|public_key|totp|custom:.+)$/;

/**
 * Parse `NAME=<ref>[#<field>]`. The field defaults to `password`.
 * Item IDs cannot contain `#`. A named reference reserves `#custom:` as a field delimiter
 * and otherwise uses the trailing suffix if it is a built-in field name.
 */
export function parseSecretSpec(spec: string, index = 0): SecretSpec {
  const eq = spec.indexOf("=");
  const name = eq > 0 ? spec.slice(0, eq) : "";
  let ref = eq > 0 ? spec.slice(eq + 1) : "";
  if (!ENV_NAME.test(name) || !ref) {
    throw new AkbError(
      "INVALID_SECRET_SPEC",
      "Use NAME=ref:<name>[#field] or NAME=id:<uuid>[#field].",
      2,
      bindingFailure(index, name),
    );
  }
  let field = "password";
  const custom = ref.indexOf("#custom:", 1);
  const hash = ref.startsWith("id:")
    ? ref.indexOf("#")
    : custom > 0 && SECRET_FIELD.test(ref.slice(custom + 1))
      ? custom
      : ref.lastIndexOf("#");
  if (hash > 0 && SECRET_FIELD.test(ref.slice(hash + 1))) {
    field = ref.slice(hash + 1);
    ref = ref.slice(0, hash);
  }
  return { name, ref, field };
}

function validateSecretSpecs(specs: SecretSpec[]): SecretSpec[] {
  if (specs.length === 0) {
    throw new AkbError("INPUT_REQUIRED", "Specify at least one --env NAME=<ref>.", 2);
  }
  const names = new Set<string>();
  for (const [index, spec] of specs.entries()) {
    if (!ENV_NAME.test(spec.name) || !spec.ref || !SECRET_FIELD.test(spec.field)) {
      throw new AkbError(
        "INVALID_SECRET_SPEC",
        "Invalid secret specification.",
        2,
        bindingFailure(index, spec.name),
      );
    }
    // Windows environment names are case-insensitive. Use the same rule everywhere.
    const name = spec.name.toUpperCase();
    if (names.has(name)) {
      throw new AkbError(
        "INVALID_SECRET_SPEC",
        "Each environment variable may be set once.",
        2,
        bindingFailure(index, spec.name),
      );
    }
    names.add(name);
  }
  return specs;
}

export function parseSecretSpecs(specs: string[]): SecretSpec[] {
  return validateSecretSpecs(specs.map(parseSecretSpec));
}

/** Validate specs that arrive over the local service socket as a JSON string. */
export function parseSecretSpecsPayload(payload: string | undefined): SecretSpec[] {
  let value: unknown;
  try {
    value = JSON.parse(payload ?? "");
  } catch {
    value = undefined;
  }
  if (!Array.isArray(value) || value.length > 64) {
    throw new AkbError("INVALID_REQUEST", "Invalid secret specifications.", 2);
  }
  return validateSecretSpecs(
    value.map((spec, index) => {
      if (
        typeof spec?.name !== "string" ||
        typeof spec.ref !== "string" ||
        typeof spec.field !== "string"
      ) {
        throw new AkbError(
          "INVALID_REQUEST",
          "Invalid secret specifications.",
          2,
          bindingFailure(index, spec?.name),
        );
      }
      return { name: spec.name, ref: spec.ref, field: spec.field };
    }),
  );
}

export interface TotpCode {
  code: string;
  /** Whole seconds until the code stops being valid. */
  expiresIn: number;
}

/**
 * Produce a one-time code for a TOTP seed. `minValidSeconds` lets the caller ask for a code that
 * will stay valid for at least that long (the generator waits for the next window if needed).
 */
export type TotpGenerator = (
  seed: string,
  minValidSeconds: number,
) => Promise<TotpCode | undefined>;

/** Read one field. Unlike `credential`, this can also produce a TOTP code. */
export async function credentialValue(
  item: Item,
  field: string,
  totp?: TotpGenerator,
  minValidSeconds = 0,
): Promise<{ value: string; expiresIn?: number }> {
  if (field !== "totp") {
    return { value: credential(item, field) };
  }
  assertCredentialReadable(item);
  const seed = item.login?.totp;
  if (!seed?.trim()) {
    throw new AkbError("FIELD_NOT_FOUND", "Credential field not found.", 5);
  }
  const generated = totp ? await totp(seed, minValidSeconds) : undefined;
  if (!generated?.code) {
    // The seed is a secret; never include it, or the upstream error, in the message.
    throw new AkbError("TOTP_FAILED", "Could not generate a one-time code.");
  }
  return { value: generated.code, expiresIn: generated.expiresIn };
}

/** Resolve every spec or none: a missing item must not yield a half-injected command. */
export async function resolveSecrets(
  items: Item[],
  specs: SecretSpec[],
  totp?: TotpGenerator,
  minTotpSeconds = 3,
): Promise<Record<string, string>> {
  const values = Object.create(null) as Record<string, string>;
  for (const [index, spec] of specs.entries()) {
    try {
      const item = selectItem(items, spec.ref);
      values[spec.name] = (await credentialValue(item, spec.field, totp, minTotpSeconds)).value;
    } catch (error) {
      const safe =
        error instanceof AkbError
          ? error
          : new AkbError("INTERNAL_ERROR", "Credential resolution failed.");
      throw new AkbError(safe.code, safe.message, safe.exitCode, bindingFailure(index, spec.name));
    }
  }
  return values;
}

export function credential(item: Item, field: string): string {
  assertCredentialReadable(item);
  let value: string | undefined;
  switch (field) {
    case "password":
      value = item.login?.password;
      break;
    case "username":
      value = item.login?.username;
      break;
    case "notes":
      value = item.notes;
      break;
    case "private_key":
      value = item.sshKey?.privateKey;
      break;
    case "public_key":
      value = item.sshKey?.publicKey;
      break;
    default: {
      if (!field?.startsWith("custom:")) {
        throw new AkbError("INVALID_FIELD", "Use a built-in field or custom:<name>.", 2);
      }
      const fields = (item.fields ?? []).filter((f) => f.name === field.slice(7));
      if (fields.length > 1) {
        throw new AkbError("AMBIGUOUS_FIELD", "Custom field name is not unique.", 6);
      }
      if (fields[0]?.type === 3) {
        throw new AkbError("UNSUPPORTED_FIELD", "Linked fields are not supported in this MVP.", 10);
      }
      value = fields[0]?.value;
    }
  }
  if (value == null) {
    throw new AkbError("FIELD_NOT_FOUND", "Credential field not found.", 5);
  }
  return value;
}
