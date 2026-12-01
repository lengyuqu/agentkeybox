import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";

import { of } from "rxjs";

import { AuthenticationStatus } from "@bitwarden/common/auth/enums/authentication-status";
import { CipherRepromptType } from "@bitwarden/common/vault/enums";

import type { ServiceContainer } from "../service-container/service-container";

import { AuditRecord } from "./audit";
import { Backend } from "./backend";
import { loadPendingPasskey, savePendingPasskey } from "./pending-passkey";

jest.mock("../auth/commands/lock.command", () => ({ LockCommand: jest.fn() }));
jest.mock("../auth/commands/login.command", () => ({ LoginCommand: jest.fn() }));
jest.mock("../key-management/commands/unlock.command", () => ({ UnlockCommand: jest.fn() }));
jest.mock("../platform/commands/config.command", () => ({ ConfigCommand: jest.fn() }));
jest.mock("@bitwarden/common/vault/models/domain/cipher", () => ({
  Cipher: jest.fn().mockImplementation((data) => ({ ...data })),
}));

const challenge = randomBytes(32).toString("base64url");
const request = {
  ref: "ref:site/login",
  origin: "https://example.com",
  challenge,
  user_id: randomBytes(16).toString("base64url"),
  user_name: "alice@example.com",
};

/** A login with no passkey, unless a test says otherwise. */
function fixture(overrides: Record<string, unknown> = {}) {
  const login = {
    id: "login-1",
    name: "Example",
    type: 1,
    login: { username: "alice", password: "pw", fido2Credentials: [] as { rpId: string }[] },
    reprompt: CipherRepromptType.None,
    fields: [{ name: "agentkeybox.ref", value: "site/login", type: 0 }],
    ...overrides,
  };
  const services = {
    authService: { getAuthStatus: jest.fn().mockResolvedValue(AuthenticationStatus.Unlocked) },
    accountService: { activeAccount$: of({ id: "test" }) },
    environmentService: { environment$: of({ getUrls: () => ({}) }) },
    syncService: { fullSync: jest.fn().mockResolvedValue(true), getLastSync: jest.fn() },
    stateProvider: { getUser: () => ({ state$: of({ [login.id]: { deletedDate: null } }) }) },
    cipherService: {
      decrypt: jest.fn().mockResolvedValue(login),
      updateWithServer: jest.fn(),
    },
  } as unknown as ServiceContainer;
  const records: AuditRecord[] = [];
  const backend = new Backend(services, null, null, jest.fn().mockResolvedValue("unlocked"));
  backend.setAudit((record) => records.push(record));
  return { backend, records, services, login };
}

const register = (backend: Backend, args: Record<string, string> = {}) =>
  backend.dispatch({ operation: "register", args: { ...request, ...args } });

const withPasskey = {
  login: { username: "alice", password: "pw", fido2Credentials: [{ rpId: "example.com" }] },
};

describe("registering a passkey: what is refused before anything is created", () => {
  it("never overwrites a login that already has a passkey", async () => {
    const { backend, services } = fixture(withPasskey);
    await expect(register(backend)).rejects.toMatchObject({ code: "PASSKEY_EXISTS", exitCode: 6 });
    expect(services.cipherService.updateWithServer).not.toHaveBeenCalled();
  });

  it("refuses an item that is read-only, asks for the master password, or is not a login", async () => {
    await expect(register(fixture({ edit: false }).backend)).rejects.toMatchObject({
      code: "PERMISSION_DENIED",
    });
    await expect(
      register(fixture({ reprompt: CipherRepromptType.Password }).backend),
    ).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
    await expect(register(fixture({ type: 2 }).backend)).rejects.toMatchObject({
      code: "UNSUPPORTED_FIELD",
    });
  });

  it("refuses a site id that does not belong to the origin", async () => {
    const { backend } = fixture();
    await expect(register(backend, { rp_id: "other.test" })).rejects.toMatchObject({
      code: "INVALID_ORIGIN",
    });
  });

  it("refuses an unknown login and a malformed request", async () => {
    const { backend } = fixture();
    await expect(register(backend, { ref: "ref:nothing" })).rejects.toMatchObject({
      code: "NOT_FOUND",
    });
    await expect(register(backend, { user_id: "not base64url!" })).rejects.toMatchObject({
      code: "INVALID_ARGUMENT",
    });
    await expect(register(backend, { origin: "http://example.com" })).rejects.toMatchObject({
      code: "INVALID_ORIGIN",
    });
  });

  it("records each attempt in the audit log, by reference, item and origin", async () => {
    const { backend, records } = fixture(withPasskey);
    await expect(register(backend)).rejects.toBeDefined();
    expect(records).toEqual([
      {
        op: "register",
        outcome: "error",
        code: "PASSKEY_EXISTS",
        targets: [
          { ref: "ref:site/login", id: "login-1", field: "passkey", origin: "https://example.com" },
        ],
      },
    ]);
  });
});

describe("discarding a passkey whose registration failed", () => {
  const storedId = "00000000-0000-4000-8000-000000000123";
  const pending = {
    cipher_id: "login-1",
    credential_id: Buffer.from(storedId.replace(/-/g, ""), "hex").toString("base64url"),
    created_at: "2026-11-26T00:00:00.000Z",
  };

  function discardFixture(credentials: { rpId: string; credentialId?: string }[]) {
    const dir = mkdtempSync(path.join(tmpdir(), "akb-discard-"));
    const state = fixture({
      login: { username: "alice", password: "pw", fido2Credentials: credentials },
    });
    state.backend.setUnlockHook(dir, undefined);
    savePendingPasskey(dir, pending);
    return { ...state, dir };
  }

  it.each([storedId, `b64.${pending.credential_id}`])(
    "matches the WebAuthn ID to the stored credential %s and removes only that credential",
    async (credentialId) => {
      const other = { rpId: "example.com", credentialId: "00000000-0000-4000-8000-000000000456" };
      const { backend, dir, login } = discardFixture([
        other,
        { rpId: "example.com", credentialId },
      ]);
      const result = await backend.dispatch({
        operation: "discard",
        args: { registration_id: "reg:" + pending.credential_id },
      });
      expect(result).toEqual({ discarded: true, id: "login-1" });
      expect(login.login.fido2Credentials).toEqual([other]);
      expect(loadPendingPasskey(dir, pending.credential_id)).toBeUndefined();
      expect(fs.existsSync(path.join(dir, "pending-passkey.json"))).toBe(false);
    },
  );

  it("refuses when no registration is pending", async () => {
    const state = fixture();
    state.backend.setUnlockHook(mkdtempSync(path.join(tmpdir(), "akb-discard-")), undefined);
    await expect(
      state.backend.dispatch({
        operation: "discard",
        args: { registration_id: pending.credential_id },
      }),
    ).rejects.toMatchObject({
      code: "NO_PENDING_PASSKEY",
    });
  });

  it("never removes a passkey someone else put there in the meantime", async () => {
    const { backend, dir } = discardFixture([
      { rpId: "example.com", credentialId: "00000000-0000-4000-8000-000000000456" },
    ]);
    await expect(
      backend.dispatch({ operation: "discard", args: { registration_id: pending.credential_id } }),
    ).rejects.toMatchObject({
      code: "PASSKEY_CHANGED",
    });
    expect(loadPendingPasskey(dir, pending.credential_id)).toBeUndefined();
  });
});
