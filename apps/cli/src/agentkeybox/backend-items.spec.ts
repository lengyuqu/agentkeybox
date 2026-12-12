import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { BehaviorSubject, of } from "rxjs";

import { AuthenticationStatus } from "@bitwarden/common/auth/enums/authentication-status";
import { CipherView } from "@bitwarden/common/vault/models/view/cipher.view";

import type { ServiceContainer } from "../service-container/service-container";

import { Backend } from "./backend";
import { FolderInfo } from "./folders";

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

function fixture(
  items: Record<string, CipherView>,
  signal?: AbortSignal,
  folders: FolderInfo[] = [],
) {
  const state = new BehaviorSubject(items);
  const sync = jest.fn().mockResolvedValue(true);
  const decrypt = jest.fn(async (record: CipherView) =>
    Object.assign(new CipherView(), state.value[record.id]),
  );
  const update = jest.fn(async (view: CipherView) => view);
  const create = jest.fn(async (view: CipherView) => Object.assign(view, { id: "new-item" }));
  const move = jest.fn().mockResolvedValue(undefined);
  const saveFolder = jest.fn().mockResolvedValue({ id: "new-folder" });
  const services = {
    authService: { getAuthStatus: jest.fn().mockResolvedValue(AuthenticationStatus.Unlocked) },
    accountService: { activeAccount$: of({ id: "test" }) },
    syncService: { fullSync: sync },
    stateProvider: { getUser: () => ({ state$: state }) },
    cipherService: {
      decrypt,
      updateWithServer: update,
      createWithServer: create,
      moveManyWithServer: move,
    },
    environmentService: { environment$: of({ getUrls: () => ({ base: "https://fixture.test" }) }) },
    passwordGenerationService: {
      generatePassword: jest.fn().mockResolvedValue("fixture-generated"),
    },
    keyService: { userKey$: () => of({}) },
    folderService: { folderViews$: () => of(folders), encrypt: jest.fn(async (view) => view) },
    folderApiService: { save: saveFolder },
  } as unknown as ServiceContainer;
  const backend = new Backend(services, null, null, async () => "unlocked", signal);
  return { backend, state, sync, decrypt, update, create, move, saveFolder };
}

it("decrypts only the requested ID after an online sync", async () => {
  const { backend, sync, decrypt } = fixture({ one: item("one"), other: item("other") });
  await expect(
    backend.dispatch({ operation: "get", args: { ref: "id:one", field: "notes" } }),
  ).resolves.toMatchObject({ id: "one", value: "test note" });
  expect(sync).toHaveBeenCalledWith(true, true);
  expect(decrypt.mock.calls.map(([record]) => record.id)).toEqual(["one"]);
});

it("decrypts only the requested page after folder, trash and partial checks", async () => {
  const { backend, sync, decrypt } = fixture({
    z: item("z"),
    b: item("b"),
    a: item("a"),
    c: Object.assign(item("c"), { deletedDate: new Date() }),
    d: Object.assign(item("d"), { isPartial: true }),
    e: Object.assign(item("e"), { folderId: "another" }),
    f: item("f"),
  });
  const args = { limit: "2", cursor: "a", unfiled: "1" };
  await expect(backend.dispatch({ operation: "list", args })).resolves.toMatchObject({
    items: [{ id: "b" }, { id: "f" }],
    next_cursor: "f",
  });
  expect(decrypt.mock.calls.map(([record]) => record.id)).toEqual(["b", "f"]);
  await expect(
    backend.dispatch({ operation: "list", args: { ...args, cursor: "f" } }),
  ).resolves.toMatchObject({ items: [{ id: "z" }], next_cursor: null });
  expect(decrypt.mock.calls.map(([record]) => record.id)).toEqual(["b", "f", "z"]);
  expect(sync).toHaveBeenCalledTimes(2);
});

it("bounds decryption by the page size and fails closed on a requested decryption error", async () => {
  const records = Object.fromEntries(
    Array.from({ length: 1000 }, (_, index) => {
      const id = String(index).padStart(4, "0");
      return [id, item(id)];
    }),
  );
  const { backend, decrypt } = fixture(records);
  await expect(
    backend.dispatch({ operation: "list", args: { limit: "50" } }),
  ).resolves.toMatchObject({ next_cursor: "0049" });
  expect(decrypt).toHaveBeenCalledTimes(50);

  decrypt.mockRejectedValueOnce(new Error("fixture"));
  await expect(
    backend.dispatch({ operation: "list", args: { limit: "50", cursor: "0049" } }),
  ).rejects.toMatchObject({ code: "DECRYPT_FAILED" });
  expect(decrypt.mock.calls[50][0].id).toBe("0050");
});

it("pages matching IDs in stable order after filtering and tolerates a removed cursor item", async () => {
  const { backend, state } = fixture({
    z: item("z"),
    b: item("b"),
    a: item("a"),
    x: item("x", "other"),
  });
  const args = { limit: "2", search: "test/item" };
  await expect(backend.dispatch({ operation: "list", args })).resolves.toMatchObject({
    items: [{ selector: "id:a" }, { selector: "id:b" }],
    next_cursor: "b",
  });
  state.next({ z: item("z"), a: item("a"), x: item("x", "other") });
  await expect(
    backend.dispatch({ operation: "list", args: { ...args, cursor: "b" } }),
  ).resolves.toMatchObject({
    items: [{ selector: "id:z" }],
    next_cursor: null,
  });
  await expect(
    backend.dispatch({ operation: "list", args: { ...args, cursor: "z" } }),
  ).resolves.toEqual({
    items: [],
    next_cursor: null,
  });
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

it("does not resend an unconfirmed rotation or reuse its ID for different inputs", async () => {
  const dir = mkdtempSync(join(tmpdir(), "akb-rotation-"));
  const login = (id: string) =>
    Object.assign(item(id), { type: 1, login: { password: "fixture-before" } });
  const args = { ref: "id:a", field: "password", generate: "1", request_id: "test-request" };
  try {
    const first = fixture({ a: login("a") });
    first.backend.setUnlockHook(dir, undefined);
    first.update.mockRejectedValueOnce(new Error("connection closed after a possible conflict"));
    await expect(first.backend.dispatch({ operation: "set", args })).rejects.toMatchObject({
      code: "ROTATION_UNCONFIRMED",
    });
    expect(first.update).toHaveBeenCalledTimes(1);
    const fresh = fixture({ a: login("a"), b: login("b") });
    fresh.backend.setUnlockHook(dir, undefined);
    await expect(fresh.backend.dispatch({ operation: "set", args })).rejects.toMatchObject({
      code: "ROTATION_UNCONFIRMED",
    });
    for (const different of [{ ref: "id:b" }, { length: "40" }, { field: "private_key" }]) {
      await expect(
        fresh.backend.dispatch({ operation: "set", args: { ...args, ...different } }),
      ).rejects.toMatchObject({ code: "REQUEST_ID_CONFLICT" });
    }
    expect(fresh.update).not.toHaveBeenCalled();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("retries a confirmed rotation conflict against the fresh item and keeps the request ID bound", async () => {
  const dir = mkdtempSync(join(tmpdir(), "akb-rotation-conflict-"));
  const args = { ref: "id:a", field: "password", generate: "1", request_id: "test-request" };
  const login = (id: string, name: string) =>
    Object.assign(item(id), { type: 1, name, login: { password: "fixture-before" } });
  try {
    const first = fixture({ a: login("a", "before") });
    first.backend.setUnlockHook(dir, undefined);
    first.sync.mockResolvedValueOnce(true).mockImplementationOnce(async () => {
      first.state.next({ a: login("a", "after") });
      return true;
    });
    first.update.mockRejectedValue({ statusCode: 409 });
    await expect(first.backend.dispatch({ operation: "set", args })).rejects.toMatchObject({
      code: "WRITE_CONFLICT",
    });
    expect(first.update.mock.calls.map(([view]) => [view.name, view.login?.password])).toEqual([
      ["before", "fixture-generated"],
      ["after", "fixture-generated"],
    ]);

    const fresh = fixture({ a: login("a", "after"), b: login("b", "other") });
    fresh.backend.setUnlockHook(dir, undefined);
    await expect(
      fresh.backend.dispatch({ operation: "set", args: { ...args, ref: "id:b" } }),
    ).rejects.toMatchObject({ code: "REQUEST_ID_CONFLICT" });
    await expect(fresh.backend.dispatch({ operation: "set", args })).resolves.toMatchObject({
      id: "a",
      replayed: false,
    });
    await expect(fresh.backend.dispatch({ operation: "set", args })).resolves.toMatchObject({
      id: "a",
      replayed: true,
    });
    expect(fresh.update).toHaveBeenCalledTimes(1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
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

describe("folders", () => {
  const folder = { id: "personal-folder", name: "Infrastructure/SSH" };

  it("filters before decryption and returns the folder name and ID", async () => {
    const filed = Object.assign(item("filed"), { folderId: folder.id });
    const { backend, decrypt } = fixture({ filed, unfiled: item("unfiled") }, undefined, [folder]);
    await expect(
      backend.dispatch({ operation: "list", args: { folder: folder.name } }),
    ).resolves.toEqual([
      expect.objectContaining({ id: "filed", folder_id: folder.id, folder_name: folder.name }),
    ]);
    expect(decrypt.mock.calls.map(([record]) => record.id)).toEqual(["filed"]);
    await expect(
      backend.dispatch({ operation: "show", args: { ref: "id:filed" } }),
    ).resolves.toMatchObject({ folder_id: folder.id, folder_name: folder.name });
  });

  it("filters a folder subtree before decryption and supports filtering by purpose", async () => {
    const child = { id: "child", name: folder.name + "/Production" };
    const grandchild = { id: "grandchild", name: child.name + "/Deploy" };
    const neighbor = { id: "neighbor", name: folder.name + "-old" };
    const { backend, decrypt } = fixture(
      {
        root: Object.assign(item("root"), { folderId: folder.id }),
        nested: Object.assign(item("nested"), {
          folderId: child.id,
          fields: [{ name: "agentkeybox.purpose", value: "api-token" }],
        }),
        deeper: Object.assign(item("deeper"), { folderId: grandchild.id }),
        neighbor: Object.assign(item("neighbor"), { folderId: neighbor.id }),
      },
      undefined,
      [folder, child, grandchild, neighbor],
    );
    await expect(
      backend.dispatch({
        operation: "list",
        args: { folder: folder.name, recursive: "1", purpose: "api-token" },
      }),
    ).resolves.toEqual([
      expect.objectContaining({ id: "nested", purpose: "api-token", folder_name: child.name }),
    ]);
    expect(decrypt.mock.calls.map(([record]) => record.id)).toEqual(["root", "nested", "deeper"]);
  });

  it("requires a folder for recursive queries before syncing", async () => {
    const { backend, sync } = fixture({});
    await expect(
      backend.dispatch({ operation: "list", args: { recursive: "1", unfiled: "1" } }),
    ).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    expect(sync).not.toHaveBeenCalled();
  });

  it("shows unfiled imports even when they have no AKB reference", async () => {
    const imported = Object.assign(item("browser-import"), { fields: [] });
    const filed = Object.assign(item("filed"), { folderId: folder.id });
    const { backend, decrypt } = fixture({ "browser-import": imported, filed }, undefined, [
      folder,
    ]);
    await expect(backend.dispatch({ operation: "list", args: { unfiled: "1" } })).resolves.toEqual([
      expect.objectContaining({
        id: "browser-import",
        ref: undefined,
        folder_id: null,
        folder_name: null,
      }),
    ]);
    expect(decrypt.mock.calls.map(([record]) => record.id)).toEqual(["browser-import"]);
  });

  it("lists real folders and resolves duplicate names by ID", async () => {
    const duplicate = { id: "second-folder", name: folder.name };
    const { backend } = fixture({}, undefined, [folder, duplicate, { id: "", name: "None" }]);
    await expect(backend.dispatch({ operation: "folders" })).resolves.toEqual([folder, duplicate]);
    await expect(
      backend.dispatch({ operation: "list", args: { folder: folder.name } }),
    ).rejects.toMatchObject({ code: "AMBIGUOUS_FOLDER" });
    await expect(
      backend.dispatch({ operation: "list", args: { folder: "id:" + duplicate.id } }),
    ).resolves.toEqual([]);
    await expect(
      backend.dispatch({
        operation: "list",
        args: { folder: "id:" + duplicate.id, recursive: "1" },
      }),
    ).rejects.toMatchObject({ code: "AMBIGUOUS_FOLDER" });
  });

  it("uses the folder service for creation and rejects an existing name", async () => {
    const { backend, saveFolder } = fixture({}, undefined, [folder]);
    await expect(
      backend.dispatch({ operation: "folder-create", args: { name: folder.name } }),
    ).rejects.toMatchObject({ code: "FOLDER_EXISTS" });
    expect(saveFolder).not.toHaveBeenCalled();
    await expect(
      backend.dispatch({ operation: "folder-create", args: { name: "Databases" } }),
    ).resolves.toEqual({ id: "new-folder", name: "Databases", created: true });
    expect(saveFolder).toHaveBeenCalledWith(expect.objectContaining({ name: "Databases" }), "test");
  });

  it("sets the folder on a newly created item", async () => {
    const { backend, create } = fixture({}, undefined, [folder]);
    await expect(
      backend.dispatch({
        operation: "create",
        args: { name: "Example", ref: "test/new", password: "fixture value", folder: folder.name },
      }),
    ).resolves.toMatchObject({ folder_id: folder.id, folder_name: folder.name });
    expect(create).toHaveBeenCalledWith(expect.objectContaining({ folderId: folder.id }), "test");
  });

  it("bulk moves imported IDs without decrypting credentials and skips duplicate IDs", async () => {
    const imported = Object.assign(item("browser-import"), { fields: [] });
    const manual = Object.assign(item("manual"), { fields: [] });
    const { backend, decrypt, move } = fixture({ "browser-import": imported, manual }, undefined, [
      folder,
    ]);
    await expect(
      backend.dispatch({
        operation: "move",
        args: {
          refs: JSON.stringify(["id:browser-import", "id:manual", "id:manual"]),
          folder: folder.name,
        },
      }),
    ).resolves.toMatchObject({ moved: 2, folder_id: folder.id, ids: ["browser-import", "manual"] });
    expect(decrypt).not.toHaveBeenCalled();
    expect(move).toHaveBeenCalledTimes(1);
    expect(move).toHaveBeenCalledWith(["browser-import", "manual"], folder.id, "test");
  });

  it("validates all requested moves before clearing any folder assignments", async () => {
    const filed = Object.assign(item("filed"), { folderId: folder.id });
    const { backend, move } = fixture({ filed }, undefined, [folder]);
    await expect(
      backend.dispatch({
        operation: "move",
        args: { refs: JSON.stringify(["id:filed", "id:missing"]), unfiled: "1" },
      }),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    expect(move).not.toHaveBeenCalled();
    await expect(
      backend.dispatch({
        operation: "move",
        args: { refs: JSON.stringify(["id:filed"]), unfiled: "1" },
      }),
    ).resolves.toMatchObject({ moved: 1, folder_id: null, folder_name: null });
    expect(move).toHaveBeenCalledWith(["filed"], null, "test");
  });
});
