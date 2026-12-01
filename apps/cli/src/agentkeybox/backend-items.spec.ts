import { BehaviorSubject, of } from "rxjs";

import { AuthenticationStatus } from "@bitwarden/common/auth/enums/authentication-status";
import { CipherView } from "@bitwarden/common/vault/models/view/cipher.view";

import type { ServiceContainer } from "../service-container/service-container";

import { Backend } from "./backend";

jest.mock("../auth/commands/lock.command", () => ({ LockCommand: jest.fn() }));
jest.mock("../auth/commands/login.command", () => ({ LoginCommand: jest.fn() }));
jest.mock("../key-management/commands/unlock.command", () => ({ UnlockCommand: jest.fn() }));
jest.mock("../platform/commands/config.command", () => ({ ConfigCommand: jest.fn() }));
jest.mock("@bitwarden/common/vault/models/domain/cipher", () => ({
  Cipher: jest.fn().mockImplementation((data) => ({ ...data })),
}));

function item(id: string, ref = "test/item") {
  return Object.assign(new CipherView(), {
    id,
    fields: [{ name: "agentkeybox.ref", value: ref }],
    notes: "test note",
    edit: true,
  });
}

function fixture(items: Record<string, CipherView>, signal?: AbortSignal) {
  const state = new BehaviorSubject(items);
  const sync = jest.fn().mockResolvedValue(true);
  const decrypt = jest.fn(async (record: CipherView) =>
    Object.assign(new CipherView(), state.value[record.id]),
  );
  const update = jest.fn(async (view: CipherView) => view);
  const services = {
    authService: { getAuthStatus: jest.fn().mockResolvedValue(AuthenticationStatus.Unlocked) },
    accountService: { activeAccount$: of({ id: "test" }) },
    syncService: { fullSync: sync },
    stateProvider: { getUser: () => ({ state$: state }) },
    cipherService: { decrypt, updateWithServer: update },
  } as unknown as ServiceContainer;
  const backend = new Backend(services, null, null, async () => "unlocked", signal);
  return { backend, state, sync, decrypt, update };
}

it("decrypts only the requested ID after an online sync", async () => {
  const { backend, sync, decrypt } = fixture({ one: item("one"), other: item("other") });
  await expect(
    backend.dispatch({ operation: "get", args: { ref: "id:one", field: "notes" } }),
  ).resolves.toMatchObject({ id: "one", value: "test note" });
  expect(sync).toHaveBeenCalledWith(true, true);
  expect(decrypt.mock.calls.map(([record]) => record.id)).toEqual(["one"]);
});

it("decrypts a shared ID only once for a run with several fields", async () => {
  const { backend, decrypt } = fixture({ one: item("one"), other: item("other") });
  const specs = JSON.stringify([
    { name: "FIRST", ref: "id:one", field: "notes" },
    { name: "SECOND", ref: "id:one", field: "notes" },
  ]);
  await expect(backend.dispatch({ operation: "resolve", args: { specs } })).resolves.toEqual({
    values: { FIRST: "test note", SECOND: "test note" },
  });
  expect(decrypt.mock.calls.map(([record]) => record.id)).toEqual(["one"]);
});

it("keeps ambiguous references and unavailable IDs out of credential lookup", async () => {
  const trashed = Object.assign(item("trashed"), { deletedDate: new Date() });
  const partial = Object.assign(item("partial"), { isPartial: true });
  const { backend, decrypt } = fixture({ one: item("one"), two: item("two"), trashed, partial });
  for (const ref of ["id:trashed", "id:partial", "id:constructor"]) {
    await expect(
      backend.dispatch({ operation: "get", args: { ref, field: "notes" } }),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
  }
  expect(decrypt).not.toHaveBeenCalled();
  await expect(
    backend.dispatch({ operation: "get", args: { ref: "ref:test/item", field: "notes" } }),
  ).rejects.toMatchObject({ code: "AMBIGUOUS_MATCH" });
});

it("retries a field change using the new revision and keeps the other client's data", async () => {
  const original = Object.assign(item("one"), { revisionDate: new Date(1000), name: "before" });
  const fresh = Object.assign(item("one"), { revisionDate: new Date(2000), name: "after" });
  const { backend, update, state, sync } = fixture({ one: original });
  sync.mockResolvedValueOnce(true).mockImplementationOnce(async () => {
    state.next({ one: fresh });
    return true;
  });
  update.mockRejectedValueOnce({ statusCode: 409 });

  await expect(
    backend.dispatch({
      operation: "set",
      args: { ref: "ref:test/item", field: "notes", value: "changed" },
    }),
  ).resolves.toMatchObject({ id: "one", name: "after" });
  expect(sync).toHaveBeenCalledTimes(2);
  expect(update.mock.calls.map(([view]) => [view.revisionDate, view.name, view.notes])).toEqual([
    [original.revisionDate, "before", "changed"],
    [fresh.revisionDate, "after", "changed"],
  ]);
});

it("does not switch to a different item when a reference is reused during a retry", async () => {
  const { backend, update, state, sync } = fixture({ one: item("one") });
  sync.mockResolvedValueOnce(true).mockImplementationOnce(async () => {
    state.next({ one: item("one", "test/renamed"), two: item("two") });
    return true;
  });
  update.mockRejectedValueOnce({ statusCode: 409 });

  await expect(
    backend.dispatch({
      operation: "set",
      args: { ref: "ref:test/item", field: "notes", value: "changed" },
    }),
  ).rejects.toMatchObject({ code: "NOT_FOUND" });
  expect(update).toHaveBeenCalledTimes(1);
});

it("stops a request canceled by its deadline before decrypting a synced item", async () => {
  const controller = new AbortController();
  const { backend, sync, decrypt } = fixture({ one: item("one") }, controller.signal);
  sync.mockImplementationOnce(async () => {
    controller.abort();
    return true;
  });
  await expect(
    backend.dispatch({ operation: "get", args: { ref: "id:one", field: "notes" } }),
  ).rejects.toMatchObject({ name: "AbortError" });
  expect(decrypt).not.toHaveBeenCalled();
});
