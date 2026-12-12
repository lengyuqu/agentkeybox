import { spawn } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";

import { filter, firstValueFrom, timeout } from "rxjs";

import { AuthenticationStatus } from "@bitwarden/common/auth/enums/authentication-status";
import { Fido2AlgorithmIdentifier } from "@bitwarden/common/platform/abstractions/fido2/fido2-authenticator.service.abstraction";
import { parseCredentialId } from "@bitwarden/common/platform/services/fido2/credential-id-utils";
import { isValidRpId } from "@bitwarden/common/platform/services/fido2/domain-utils";
import { Fido2AuthenticatorService } from "@bitwarden/common/platform/services/fido2/fido2-authenticator.service";
import { Fido2Utils } from "@bitwarden/common/platform/services/fido2/fido2-utils";
import { UserId } from "@bitwarden/common/types/guid";
import { CipherType } from "@bitwarden/common/vault/enums";
import { Cipher } from "@bitwarden/common/vault/models/domain/cipher";
import { CipherView } from "@bitwarden/common/vault/models/view/cipher.view";
import { FolderView } from "@bitwarden/common/vault/models/view/folder.view";
import { ENCRYPTED_CIPHERS } from "@bitwarden/common/vault/services/key-state/ciphers.state";
import { generate_ssh_key, import_ssh_key } from "@bitwarden/sdk-internal";

import { LockCommand } from "../auth/commands/lock.command";
import { LoginCommand } from "../auth/commands/login.command";
import { UnlockCommand } from "../key-management/commands/unlock.command";
import { ConfigCommand } from "../platform/commands/config.command";
import { ServiceContainer } from "../service-container/service-container";

import { AuditRecord, auditField, AuditSink, auditSelector, AuditTarget, noAudit } from "./audit";
import {
  FolderInfo,
  folderMetadata,
  folderTreeIds,
  parseFolderSelection,
  selectFolder,
  validateFolderName,
} from "./folders";
import {
  assertionReply,
  clientData,
  FixedCredentialInterface,
  parsePasskeyRegistration,
  parsePasskeyRequest,
  PasskeyRegistration,
  PasskeyRequest,
  registrationReply,
} from "./passkey";
import { clearPendingPasskey, loadPendingPasskey, savePendingPasskey } from "./pending-passkey";
import { deadline, defaultPolicy, SessionPolicy } from "./policy";
import {
  AkbError,
  assertNoMasterPasswordReprompt,
  credentialValue,
  Item,
  metadata,
  normalizeUrl,
  parsePurpose,
  parseSecretSpecsPayload,
  reference,
  Request,
  resolveSecrets,
  selectItem,
  TotpCode,
  TotpGenerator,
  VAULT_ACCESS,
  VAULT_WRITES,
} from "./protocol";
import { RotationRequest } from "./rotation";
import { requireActiveScreen, screenState } from "./screen";
import type { SessionState } from "./session-state";
import { sessionStore, sessionStoreIsWeak } from "./session-store";
import { claimUnlockHook, UnlockHook } from "./unlock-hook";
import {
  applyField,
  applySshKey,
  assertEditable,
  assertReferenceFree,
  FieldChange,
  isConfirmedWriteConflict,
  NewLogin,
  newLoginView,
  NewSshKey,
  newSshKeyView,
  parseExactRef,
  parseFieldChange,
  parseMoveRefs,
  parseNewLogin,
  parseNewSshKey,
  SshKeyMaterial,
  writeFailure,
} from "./write";

/** Operations that hand out or change a credential. Discovery (list, show) is not recorded. */
const AUDITED: readonly string[] = [
  "get",
  "resolve",
  "create",
  "folder-create",
  "move",
  "set",
  "delete",
  "restore",
  "assert",
  "register",
  "discard",
];

function exactItemIds(refs: string[]): string[] | undefined {
  return refs.length > 0 && refs.every((ref) => ref.startsWith("id:"))
    ? refs.map((ref) => ref.slice(3))
    : undefined;
}

/** Use the same immutable ID ordering whether paging encrypted records or filtered metadata. */
function pageById<T extends { id: string }>(entries: T[], limit: number, cursor?: string) {
  const ordered = entries
    .filter((entry) => cursor === undefined || entry.id > cursor)
    .sort((left, right) => (left.id < right.id ? -1 : left.id > right.id ? 1 : 0));
  const items = ordered.slice(0, limit);
  return { items, next_cursor: ordered.length > limit ? items[items.length - 1].id : null };
}

/** One instance per process/profile: upstream secure storage uses process.env.BW_SESSION. */
export class Backend {
  private unlockedAt = 0;
  private accessedAt = 0;
  private audit: AuditSink = noAudit;
  /** Runs when a command finds the vault locked; configured by the profile owner. */
  private unlockHook: UnlockHook | undefined;
  private profileDir = "";

  constructor(
    private readonly services: ServiceContainer,
    private idleMs: number | null = defaultPolicy.idle_ms,
    private maxMs: number | null = defaultPolicy.max_ms,
    private readonly readScreen = screenState,
    private readonly signal?: AbortSignal,
    private readonly profile = "default",
    private readonly readActualScreen = readScreen,
  ) {}

  /** TOTP codes come from the upstream SDK; AKB only handles timing. */
  private readonly totp: TotpGenerator = async (seed, minValidSeconds) => {
    const generate = async (): Promise<TotpCode | undefined> => {
      this.signal?.throwIfAborted();
      // Take the time first: the code belongs to the window that was current when it was made.
      const now = Math.floor(Date.now() / 1000);
      try {
        const { code, period } = await firstValueFrom(this.services.totpService.getCode$(seed));
        const length = period > 0 ? period : 30;
        return { code, expiresIn: length - (now % length) };
      } catch {
        return undefined;
      }
    };
    let result = await generate();
    if (result && result.expiresIn < minValidSeconds) {
      // A code about to expire may be rejected by the time the command uses it.
      await delay(result.expiresIn * 1000 + 250, undefined, { signal: this.signal });
      result = await generate();
    }
    return result;
  };

  /** Select synced records before decrypting them. */
  private async loadRecords(
    userId: UserId,
    trashed = false,
    ids?: readonly string[],
    folderIds?: ReadonlySet<string | null>,
  ): Promise<Cipher[]> {
    const s = this.services;
    // Do not use getAllDecrypted's list cache: it can return [] on SDK errors,
    // which would misreport decryption failures as missing accounts. Decrypt the
    // freshly synced encrypted records explicitly using upstream crypto instead.
    // fullSync clears the state to null before replacing it. Lowdb's update
    // observable can lag behind the completed write; getAll maps that null to {},
    // causing intermittent false NOT_FOUND results in a long-lived process.
    const encrypted = await firstValueFrom(
      s.stateProvider.getUser(userId, ENCRYPTED_CIPHERS).state$.pipe(
        filter((value) => value != null),
        timeout(5000),
      ),
    ).catch(() => {
      throw new AkbError("SYNC_STATE_TIMEOUT", "Synced vault state is not ready.", 8);
    });
    requireActiveScreen(await this.readScreen());
    this.signal?.throwIfAborted();
    const data =
      ids === undefined
        ? Object.values(encrypted)
        : [...new Set(ids)].flatMap((id) =>
            Object.prototype.hasOwnProperty.call(encrypted, id) ? [encrypted[id]] : [],
          );
    return data
      .map((data) => new Cipher(data))
      .filter(
        (item) =>
          (item.deletedDate != null) === trashed &&
          !item.isPartial &&
          (folderIds === undefined || folderIds.has(item.folderId ?? null)),
      );
  }

  private async loadItems(
    userId: UserId,
    trashed = false,
    ids?: readonly string[],
  ): Promise<CipherView[]> {
    return this.decryptRecords(await this.loadRecords(userId, trashed, ids), userId);
  }

  private async decryptRecords(records: Cipher[], userId: UserId): Promise<CipherView[]> {
    const items: CipherView[] = [];
    try {
      for (const record of records) {
        this.signal?.throwIfAborted();
        items.push(await this.services.cipherService.decrypt(record, userId));
      }
    } catch {
      this.signal?.throwIfAborted();
      throw new AkbError(
        "DECRYPT_FAILED",
        "Unable to decrypt vault records; no credentials returned.",
      );
    }
    return items;
  }

  private async loadFolders(userId: UserId): Promise<Map<string, FolderInfo>> {
    const folders = await firstValueFrom(
      this.services.folderService.folderViews$(userId).pipe(timeout(5000)),
    ).catch(() => {
      throw new AkbError("FOLDERS_UNAVAILABLE", "Synced folders could not be loaded.", 8);
    });
    return new Map(folders.filter(({ id }) => id).map(({ id, name }) => [id, { id, name }]));
  }

  private async createFolder(
    name: string,
    folders: Map<string, FolderInfo>,
    userId: UserId,
    target: AuditTarget,
  ) {
    if ([...folders.values()].some((folder) => folder.name === name)) {
      throw new AkbError("FOLDER_EXISTS", "A folder with this name already exists.", 6);
    }
    const s = this.services;
    const key = await firstValueFrom(s.keyService.userKey$(userId));
    if (!key) {
      throw this.unlockRequired();
    }
    const view = new FolderView();
    view.name = name;
    try {
      requireActiveScreen(await this.readScreen());
      const folder = await s.folderService.encrypt(view, key);
      const saved = await s.folderApiService.save(folder, userId);
      if (!saved?.id) {
        throw new Error("No folder was returned");
      }
      target.folder_id = saved.id;
      return { id: saved.id, name, created: true };
    } catch (error) {
      throw writeFailure(error);
    }
  }

  private async moveItems(
    refs: string[],
    folderId: string | null,
    folders: Map<string, FolderInfo> | undefined,
    userId: UserId,
    targets: AuditTarget[],
  ) {
    const ids = exactItemIds(refs);
    // Imports have native IDs even when they have no AKB reference. The folder assignment
    // can be changed using encrypted records, since the folder ID is an unencrypted field.
    const items: Item[] = ids
      ? (await this.loadRecords(userId, false, ids)).map(({ id, folderId }) => ({ id, folderId }))
      : await this.loadItems(userId);
    const selected = refs.map((ref, index) => {
      const item = selectItem(items, ref);
      Object.assign(targets[index], { id: item.id, folder_id: folderId });
      return item;
    });
    const changes = [
      ...new Set(
        selected.filter((item) => (item.folderId ?? null) !== folderId).map(({ id }) => id),
      ),
    ];
    if (changes.length > 0) {
      requireActiveScreen(await this.readScreen());
      try {
        await this.services.cipherService.moveManyWithServer(changes, folderId, userId);
      } catch (error) {
        throw writeFailure(error);
      }
    }
    return { moved: changes.length, ids: changes, ...folderMetadata(folderId, folders) };
  }

  /** Generated secrets are made here and returned to nobody: they are only stored. */
  private generatePassword(length: number): Promise<string> {
    return this.services.passwordGenerationService.generatePassword({
      type: "password",
      length,
      uppercase: true,
      lowercase: true,
      number: true,
      special: true,
      minNumber: 1,
      minSpecial: 1,
    });
  }

  private async create(items: CipherView[], login: NewLogin, userId: UserId, folderId?: string) {
    assertReferenceFree(items, login.ref);
    const password = login.generate
      ? await this.generatePassword(login.length)
      : (login.password as string);
    try {
      const view = newLoginView(login, password);
      view.folderId = folderId;
      const created = await this.services.cipherService.createWithServer(view, userId);
      if (!created?.id) {
        throw new Error("No item was returned");
      }
      // The reply describes the item. It never contains the password, generated or given.
      return { ...metadata(created), folder_id: created.folderId ?? null, created: true };
    } catch (error) {
      throw writeFailure(error);
    }
  }

  /** SSH key pairs come from the upstream SDK, like TOTP codes. Nothing here prints them. */
  private generateSshKey(): SshKeyMaterial {
    try {
      const { privateKey, publicKey, fingerprint } = generate_ssh_key("Ed25519");
      return { privateKey, publicKey, keyFingerprint: fingerprint };
    } catch {
      throw new AkbError("SSH_KEY_FAILED", "The SSH key pair could not be generated.", 8);
    }
  }

  private importSshKey(privateKey: string): SshKeyMaterial {
    try {
      const material = import_ssh_key(privateKey);
      return {
        privateKey: material.privateKey,
        publicKey: material.publicKey,
        keyFingerprint: material.fingerprint,
      };
    } catch {
      // The SDK error can quote the key; only a fixed message leaves this process.
      throw new AkbError(
        "INVALID_SSH_KEY",
        "Provide an unencrypted OpenSSH or PKCS8 private key (ed25519 or RSA).",
        2,
      );
    }
  }

  private async createSsh(items: CipherView[], key: NewSshKey, userId: UserId, folderId?: string) {
    assertReferenceFree(items, key.ref);
    const material = key.generate
      ? this.generateSshKey()
      : this.importSshKey(key.privateKey as string);
    try {
      const view = newSshKeyView(key, material);
      view.folderId = folderId;
      const created = await this.services.cipherService.createWithServer(view, userId);
      if (!created?.id) {
        throw new Error("No item was returned");
      }
      // The reply describes the item. It never contains the private key.
      return { ...metadata(created), folder_id: created.folderId ?? null, created: true };
    } catch (error) {
      throw writeFailure(error);
    }
  }

  private async set(items: CipherView[], change: FieldChange, userId: UserId): Promise<unknown> {
    // Reject a seed that cannot produce codes now, rather than store one that never works.
    if (change.field === "totp" && !(await this.totp((change.value ?? "").trim(), 0))) {
      throw new AkbError("INVALID_TOTP", "The one-time code seed is not valid.", 2);
    }
    let view = selectItem(items, change.ref);
    const id = view.id;
    let rotation: RotationRequest | undefined;
    if (change.requestId !== undefined) {
      assertEditable(view);
      const env = await firstValueFrom(this.services.environmentService.environment$);
      rotation = new RotationRequest(
        this.profileDir,
        change.requestId,
        env.getUrls().base ?? "",
        userId,
        id,
        change.field,
        change.length,
      );
      if (rotation.replayed(view)) {
        return { ...metadata(view), request_id: change.requestId, replayed: true };
      }
    }
    // Made once, so a retry after a conflict stores the same value.
    let value: string | undefined;
    let sshMaterial: SshKeyMaterial | undefined;
    if (change.field === "private_key") {
      sshMaterial = change.generate
        ? this.generateSshKey()
        : this.importSshKey(change.value as string);
    } else {
      value = change.generate
        ? await this.generatePassword(change.length)
        : (change.value as string);
    }
    for (let attempt = 0; ; attempt++) {
      if (sshMaterial) {
        applySshKey(view, sshMaterial);
      } else {
        applyField(view, change.field, value as string);
      }
      if (rotation) {
        rotation.stamp(view);
        rotation.reserve();
      }
      let updated: CipherView;
      try {
        updated = await this.services.cipherService.updateWithServer(view, userId);
      } catch (error) {
        // With an unknown outcome, preserve the pending receipt for a later sync.
        if (rotation && !isConfirmedWriteConflict(error)) {
          throw RotationRequest.unconfirmed();
        }
        rotation?.markConflict();
        const failure = writeFailure(error);
        if (failure.code !== "WRITE_CONFLICT" || attempt > 0) {
          throw failure;
        }
        // Refresh revisions and permissions, then reapply the change to the same item.
        await this.syncVault();
        view = selectItem(await this.loadItems(userId, false, [id]), change.ref);
        if (rotation?.replayed(view)) {
          return { ...metadata(view), request_id: change.requestId, replayed: true };
        }
        continue;
      }
      if (!updated?.id) {
        throw rotation
          ? RotationRequest.unconfirmed()
          : writeFailure(new Error("No item was returned"));
      }
      rotation?.confirm();
      return {
        ...metadata(updated),
        ...(rotation ? { request_id: change.requestId, replayed: false } : {}),
      };
    }
  }

  /**
   * Sign a site's challenge with a login's passkey. The upstream authenticator does the
   * signing and keeps the counter; the private key never leaves the vault.
   */
  private async assertPasskey(
    items: CipherView[],
    request: PasskeyRequest,
    userId: UserId,
    target: AuditTarget,
  ): Promise<unknown> {
    const view = items.find((item) => item.id === selectItem(items, request.ref).id) as CipherView;
    target.id = view.id;
    const credential =
      view.type === CipherType.Login ? view.login?.fido2Credentials?.[0] : undefined;
    if (!credential) {
      throw new AkbError("FIELD_NOT_FOUND", "This item has no passkey.", 5);
    }
    assertNoMasterPasswordReprompt(view);
    if (!(await isValidRpId(credential.rpId, request.origin))) {
      throw new AkbError("INVALID_ORIGIN", "This passkey is not for that site.", 2);
    }
    const { json, hash } = clientData(request.origin, request.challenge);
    const s = this.services;
    const authenticator = new Fido2AuthenticatorService<void>(
      s.cipherService,
      new FixedCredentialInterface(view.id),
      s.syncService,
      s.accountService,
    );
    let signed;
    try {
      signed = await authenticator.getAssertion(
        {
          rpId: credential.rpId,
          hash,
          // Naming the credential keeps the authenticator from picking a different login.
          allowCredentialDescriptorList: [
            { id: parseCredentialId(credential.credentialId), type: "public-key" },
          ],
          // AKB does not verify a person, so it never claims to have. A site that requires
          // verification will refuse the response.
          requireUserVerification: false,
          extensions: {},
          fallbackSupported: false,
          assumeUserPresence: true,
        },
        undefined,
      );
    } catch (error) {
      throw error instanceof AkbError
        ? error
        : new AkbError("PASSKEY_FAILED", "The passkey could not sign the challenge.", 8);
    }
    return assertionReply(signed, json, credential.rpId);
  }

  /**
   * Create a passkey for a site and store it in an existing login. The upstream authenticator
   * makes the key and saves it with the login; only the public answer leaves this process.
   * A login that already has a passkey is never overwritten: that would lock its owner out of
   * the site if the new one is not completed there.
   */
  private async registerPasskey(
    items: CipherView[],
    request: PasskeyRegistration,
    userId: UserId,
    target: AuditTarget,
  ): Promise<unknown> {
    const view = items.find((item) => item.id === selectItem(items, request.ref).id) as CipherView;
    target.id = view.id;
    if (view.type !== CipherType.Login || !view.login) {
      throw new AkbError("UNSUPPORTED_FIELD", "A passkey can only be added to a login.", 10);
    }
    assertEditable(view);
    assertNoMasterPasswordReprompt(view);
    if (view.login.fido2Credentials?.length) {
      throw new AkbError("PASSKEY_EXISTS", "This login already has a passkey.", 6);
    }
    const rpId = request.rpId ?? new URL(request.origin).hostname;
    if (!(await isValidRpId(rpId, request.origin))) {
      throw new AkbError("INVALID_ORIGIN", "That site id is not valid for this origin.", 2);
    }
    const { json, hash } = clientData(request.origin, request.challenge, "webauthn.create");
    const s = this.services;
    const authenticator = new Fido2AuthenticatorService<void>(
      s.cipherService,
      new FixedCredentialInterface(view.id),
      s.syncService,
      s.accountService,
    );
    let made;
    try {
      made = await authenticator.makeCredential(
        {
          hash,
          rpEntity: { id: rpId, name: request.rpName ?? rpId },
          userEntity: {
            id: new Uint8Array(Buffer.from(request.userId, "base64url")),
            name: request.userName,
            displayName: request.displayName,
          },
          credTypesAndPubKeyAlgs: [{ alg: Fido2AlgorithmIdentifier.ES256, type: "public-key" }],
          excludeCredentialDescriptorList: [],
          extensions: {},
          // A passkey: one the site can find without being told which account it is for.
          requireResidentKey: true,
          // AKB does not verify a person, so it never claims to have.
          requireUserVerification: false,
          fallbackSupported: false,
        },
        undefined,
      );
    } catch (error) {
      throw error instanceof AkbError
        ? error
        : new AkbError("PASSKEY_FAILED", "The passkey could not be created.", 8);
    }
    // The site has not confirmed yet. Remember which credential this was, so a failed
    // registration can be undone without touching anything else on the login.
    const created = registrationReply(made, json, rpId);
    savePendingPasskey(this.profileDir, {
      cipher_id: view.id,
      credential_id: created.credential_id,
      created_at: new Date().toISOString(),
    });
    return { ...created, registration_id: "reg:" + created.credential_id };
  }

  /**
   * Undo a passkey whose site-side registration failed. The upstream authenticator stores a
   * passkey while making it, so the failure leaves one behind that the site will never
   * recognise. This removes exactly that credential, and refuses when the login's current
   * passkey is not the one AKB created.
   */
  private async discardPasskey(userId: UserId, registrationId: string): Promise<unknown> {
    // The prefix keeps a base64url ID starting with "-" usable as a CLI argument.
    // Older clients can supply the public credential_id from their creation response.
    const credentialId = registrationId.replace(/^reg:/, "");
    const pending = loadPendingPasskey(this.profileDir, credentialId);
    if (!pending) {
      throw new AkbError("NO_PENDING_PASSKEY", "There is no passkey registration to discard.", 5);
    }
    const items = await this.loadItems(userId, false, [pending.cipher_id]);
    const view = items.find((item) => item.id === pending.cipher_id);
    if (!view || view.type !== CipherType.Login || !view.login) {
      clearPendingPasskey(this.profileDir, credentialId);
      throw new AkbError("NOT_FOUND", "The login that held the pending passkey is gone.", 5);
    }
    assertEditable(view);
    const credentials = view.login.fido2Credentials ?? [];
    const index = credentials.findIndex(({ credentialId }) => {
      const id = credentialId ? parseCredentialId(credentialId) : undefined;
      return id != null && Fido2Utils.arrayToString(id) === pending.credential_id;
    });
    if (index === -1) {
      // Someone replaced the passkey in between: leave their credential alone.
      clearPendingPasskey(this.profileDir, credentialId);
      throw new AkbError(
        "PASSKEY_CHANGED",
        "The login no longer holds the pending passkey; nothing was removed.",
        6,
      );
    }
    view.login.fido2Credentials = credentials.filter((_, position) => position !== index);
    try {
      await this.services.cipherService.updateWithServer(view, userId);
    } catch (error) {
      throw writeFailure(error);
    }
    clearPendingPasskey(this.profileDir, credentialId);
    return { discarded: true, id: view.id };
  }

  /**
   * Bring a deleted login back from the trash. `items` are the live ones: a reference that
   * has been used again since the delete must not end up on two logins.
   */
  private async restore(items: CipherView[], ref: string, userId: UserId): Promise<unknown> {
    const trashed = await this.loadItems(userId, true);
    const found = selectItem(trashed, ref, true);
    const view = trashed.find((candidate) => candidate.id === found.id) as CipherView;
    assertEditable(view);
    const name = reference(view);
    if (name !== undefined) {
      assertReferenceFree(items, name);
    }
    try {
      await this.services.cipherService.restoreWithServer(view.id, userId);
    } catch (error) {
      throw writeFailure(error);
    }
    return { ...metadata(view), restored: true };
  }

  /**
   * Move a login to the trash. It is not destroyed: the vault keeps it, and its owner can
   * restore it from any official client. Its reference is free to use again straight away.
   */
  private async remove(items: CipherView[], ref: string, userId: UserId): Promise<unknown> {
    const item = selectItem(items, ref);
    const view = items.find((candidate) => candidate.id === item.id) as CipherView;
    assertEditable(view);
    try {
      await this.services.cipherService.softDeleteWithServer(view.id, userId);
    } catch (error) {
      throw writeFailure(error);
    }
    return { ...metadata(view), deleted: true };
  }

  /** Restore the original clocks, never restart a persisted session's lifetime. */
  restoreSessionState(state: SessionState | undefined) {
    this.unlockedAt = state?.unlocked_at ?? 0;
    this.accessedAt = state?.accessed_at ?? 0;
  }

  setPolicy(policy: SessionPolicy) {
    this.idleMs = policy.idle_ms;
    this.maxMs = policy.max_ms;
  }

  private policy(): SessionPolicy {
    return { idle_ms: this.idleMs, max_ms: this.maxMs };
  }

  async expire() {
    const end = deadline(this.unlockedAt, this.accessedAt, this.policy());
    if (end !== null && Date.now() >= end) {
      await this.lock();
    }
  }

  private loginRequired() {
    return new AkbError(
      "AUTH_REQUIRED",
      `Run akb --profile ${this.profile} auth login --email <email> in your terminal.`,
      3,
    );
  }

  private unlockRequired() {
    return new AkbError(
      "VAULT_LOCKED",
      `Run akb --profile ${this.profile} auth unlock in your terminal.`,
      4,
    );
  }

  private async lock() {
    const s = this.services;
    if (await firstValueFrom(s.accountService.activeAccount$)) {
      await new LockCommand(s.lockService, s.accountService).run();
    }
    delete process.env.BW_SESSION;
    this.unlockedAt = this.accessedAt = 0;
  }

  private async status() {
    const s = this.services;
    const state = await s.authService.getAuthStatus();
    const account = await firstValueFrom(s.accountService.activeAccount$);
    const env = await firstValueFrom(s.environmentService.environment$);
    const screen = await this.readActualScreen();
    const accessScreen =
      screen === "locked" && this.readScreen !== this.readActualScreen
        ? await this.readScreen()
        : screen;
    const screenBlocksAccess = accessScreen === "locked" || accessScreen === "unavailable";
    return {
      profile: this.profile,
      status:
        state === AuthenticationStatus.Unlocked && screenBlocksAccess
          ? "locked"
          : ["unauthenticated", "locked", "unlocked"][state],
      screen_state: screen,
      lock_reason:
        state === AuthenticationStatus.LoggedOut
          ? null
          : screen === "unavailable"
            ? "screen_state_unavailable"
            : screen === "locked" && screenBlocksAccess
              ? "screen_locked"
              : state === AuthenticationStatus.Locked
                ? "vault_locked"
                : null,
      server: env.getUrls().base,
      email: account?.email,
      session_store: sessionStore(this.profileDir),
      session_store_weak: sessionStoreIsWeak(this.profileDir),
      last_sync_at: await s.syncService.getLastSync(),
      session_policy: this.policy(),
      expires_at:
        deadline(this.unlockedAt, this.accessedAt, this.policy()) === null
          ? null
          : new Date(deadline(this.unlockedAt, this.accessedAt, this.policy())).toISOString(),
    };
  }

  async dispatch(request: Request): Promise<unknown> {
    this.signal?.throwIfAborted();
    await this.expire();
    const s = this.services;
    const a = request.args ?? {};
    const state = await s.authService.getAuthStatus();
    switch (request.operation) {
      case "status":
        return this.status();
      case "configure": {
        if (state !== AuthenticationStatus.LoggedOut) {
          throw new AkbError("LOGOUT_REQUIRED", "Log out before changing servers.", 3);
        }
        let url: URL;
        try {
          url = new URL(a.server);
        } catch {
          throw new AkbError("INVALID_SERVER", "A valid HTTPS server URL is required.", 2);
        }
        if (url.username || url.password || url.search || url.hash || url.protocol !== "https:") {
          throw new AkbError(
            "INVALID_SERVER",
            "Use HTTPS; the upstream SDK requires TLS even for loopback servers.",
            2,
          );
        }
        const result = await new ConfigCommand(s.environmentService, s.accountService).run(
          "server",
          url.toString().replace(/\/$/, ""),
          {},
        );
        if (!result.success) {
          throw new AkbError("CONFIG_FAILED", "Server configuration failed.");
        }
        return this.status();
      }
      case "login": {
        if (state !== AuthenticationStatus.LoggedOut) {
          throw new AkbError(
            "ALREADY_LOGGED_IN",
            `Use akb --profile ${this.profile} auth unlock or akb --profile ${this.profile} auth logout.`,
            3,
          );
        }
        const environment = await firstValueFrom(s.environmentService.environment$);
        if (!environment.getUrls().base) {
          throw new AkbError(
            "NOT_CONFIGURED",
            `Run akb --profile ${this.profile} config server <url> first.`,
            2,
          );
        }
        if (!a.email && !a.client_id) {
          throw new AkbError("INPUT_REQUIRED", "Email and password are required.", 2);
        }
        if (a.client_id && !a.client_secret) {
          throw new AkbError("INPUT_REQUIRED", "The API key secret is required.", 2);
        }
        if (!a.client_id && !a.password) {
          throw new AkbError("INPUT_REQUIRED", "Email and password are required.", 2);
        }
        requireActiveScreen(await this.readScreen());
        const command = new LoginCommand(
          s.loginStrategyService,
          s.authService,
          s.twoFactorApiService,
          s.cryptoFunctionService,
          s.environmentService,
          s.passwordGenerationService,
          s.platformUtilsService,
          s.accountService,
          s.twoFactorService,
          s.syncService,
          s.keyConnectorService,
          s.logoutService,
          s.ssoUrlService,
          s.i18nService,
          s.masterPasswordService,
          s.userDecryptionOptionsService,
          s.encryptedMigrator,
        );
        // The upstream login command reads API key credentials from the environment when it
        // cannot prompt. They are set for this call only and removed again below.
        const apiKey = Boolean(a.client_id);
        if (apiKey) {
          process.env.BW_CLIENTID = a.client_id;
          process.env.BW_CLIENTSECRET = a.client_secret;
        }
        let result: { success: boolean };
        try {
          result = await command.run(apiKey ? null : a.email, apiKey ? null : a.password, {
            method: a.method,
            code: a.code,
            ...(apiKey ? { apikey: true } : {}),
          });
        } finally {
          if (apiKey) {
            delete process.env.BW_CLIENTID;
            delete process.env.BW_CLIENTSECRET;
          }
        }
        // Login responses contain the session key. Never forward them or upstream errors.
        if (!result.success) {
          const account = await firstValueFrom(s.accountService.activeAccount$);
          if (account) {
            await s.logoutService.logout(account.id, "loginFailed");
          }
          delete process.env.BW_SESSION;
          throw new AkbError(
            "LOGIN_FAILED",
            "Login failed; check credentials, network and 2FA requirements.",
            3,
          );
        }
        if ((await s.authService.getAuthStatus()) === AuthenticationStatus.Unlocked) {
          this.unlockedAt = this.accessedAt = Date.now();
        }
        return this.status();
      }
      case "unlock":
      case "unlock-for-locked-use": {
        if (state === AuthenticationStatus.LoggedOut) {
          throw this.loginRequired();
        }
        requireActiveScreen(await this.readScreen());
        if (state === AuthenticationStatus.Unlocked && request.operation === "unlock") {
          return this.status();
        }
        if (!a.password) {
          throw new AkbError("INPUT_REQUIRED", "Password is required.", 2);
        }
        const command = new UnlockCommand(
          s.accountService,
          s.logService,
          s.keyConnectorService,
          s.environmentService,
          s.organizationApiService,
          s.logoutService,
          s.i18nService,
          s.encryptedMigrator,
          s.unlockService,
          s.biometricsService,
        );
        const result = await command.run(a.password, {}).catch(async () => {
          // Migrations can fail after the user key was installed. Never leave an
          // unlocked service without a session deadline after such a failure.
          await this.lock();
          throw new AkbError("UNLOCK_FAILED", "Unlock or post-unlock migration failed.", 4);
        });
        if (!result.success) {
          await this.lock();
          throw new AkbError("UNLOCK_FAILED", "Unable to unlock with the supplied password.", 4);
        }
        this.unlockedAt = this.accessedAt = Date.now();
        return this.status();
      }
      case "lock":
        await this.lock();
        return this.status();
      case "logout": {
        const account = await firstValueFrom(s.accountService.activeAccount$);
        if (account) {
          await s.logoutService.logout(account.id, "userInitiated");
        }
        delete process.env.BW_SESSION;
        this.unlockedAt = this.accessedAt = 0;
        return this.status();
      }
    }
    if (!VAULT_ACCESS.includes(request.operation)) {
      throw new AkbError("INVALID_OPERATION", "Unsupported operation.", 2);
    }
    if (!AUDITED.includes(request.operation)) {
      return this.access(request, state, []);
    }
    const targets: AuditTarget[] = [];
    let result: unknown;
    try {
      result = await this.access(request, state, targets);
    } catch (error) {
      this.signal?.throwIfAborted();
      this.record({
        op: request.operation,
        outcome: "error",
        code: error instanceof AkbError ? error.code : "INTERNAL_ERROR",
        targets,
      });
      throw error;
    }
    const recorded = this.record({ op: request.operation, outcome: "ok", targets });
    if (recorded) {
      return result;
    }
    if (VAULT_WRITES.includes(request.operation)) {
      // The change is already stored. Report it, and say the record is missing.
      return { ...(result as object), audit_failed: true };
    }
    // Nothing has been handed out yet, so an access that cannot be recorded is withheld.
    throw new AkbError("AUDIT_FAILED", "The access could not be recorded; no value returned.", 10);
  }

  setAudit(sink: AuditSink) {
    this.audit = sink;
  }

  setUnlockHook(dir: string, hook: UnlockHook | undefined) {
    this.profileDir = dir;
    this.unlockHook = hook;
  }

  /**
   * Tell the person that an unlock is needed, using the command they configured. The hook is
   * best effort: a broken notification must never replace the real error, and it gets no
   * arguments, no secrets and no output back into the agent's context.
   */
  private notifyLocked() {
    const hook = this.unlockHook;
    if (!hook || !claimUnlockHook(this.profileDir, hook)) {
      return;
    }
    try {
      const child = spawn(hook.command[0], hook.command.slice(1), {
        stdio: "ignore",
        windowsHide: true,
        detached: true,
        // The command is a notification, not a task: it must not hold the CLI open.
        env: {},
      });
      child.on("error", () => {});
      child.unref();
      setTimeout(() => child.kill(), 10_000).unref();
    } catch {
      // Nothing to report: the command is a courtesy, not part of the operation.
    }
  }

  /** Returns false when the record could not be written. */
  private record(entry: AuditRecord): boolean {
    try {
      this.audit(entry);
      return true;
    } catch {
      return false;
    }
  }

  private async syncVault() {
    this.signal?.throwIfAborted();
    try {
      if (!(await this.services.syncService.fullSync(true, true))) {
        throw new Error("Incomplete sync");
      }
    } catch {
      this.signal?.throwIfAborted();
      throw new AkbError(
        "SYNC_FAILED",
        "Online sync failed; cached credentials were not returned.",
        8,
      );
    }
    this.signal?.throwIfAborted();
  }

  private async finishAccess(result: unknown): Promise<unknown> {
    // The desktop can lock while the network request or decryption is in flight.
    requireActiveScreen(await this.readScreen());
    this.signal?.throwIfAborted();
    this.accessedAt = Date.now();
    return result;
  }

  private async access(
    request: Request,
    state: AuthenticationStatus,
    targets: AuditTarget[],
  ): Promise<unknown> {
    const s = this.services;
    const a = request.args ?? {};
    // Reject malformed requests before spending a network sync on them.
    const secretSpecs =
      request.operation === "resolve" ? parseSecretSpecsPayload(a.specs) : undefined;
    const folderSelection = ["create", "list", "move"].includes(request.operation)
      ? parseFolderSelection(a, request.operation === "move")
      : undefined;
    if (request.operation === "discard" && !a.registration_id) {
      throw new AkbError(
        "INVALID_ARGUMENT",
        "Provide the registration_id returned by passkey create.",
        2,
      );
    }
    const recursive = request.operation === "list" && a.recursive === "1";
    if (recursive && typeof folderSelection !== "string") {
      throw new AkbError("INVALID_ARGUMENT", "Recursive queries require a specific folder.", 2);
    }
    const purposeFilter = request.operation === "list" ? parsePurpose(a.purpose) : undefined;
    const newFolder =
      request.operation === "folder-create" ? validateFolderName(a.name) : undefined;
    const moveRefs = request.operation === "move" ? parseMoveRefs(a.refs) : undefined;
    const url = request.operation === "list" ? normalizeUrl(a.url) : undefined;
    const trashed = request.operation === "list" && a.trashed === "1";
    if (trashed && url) {
      throw new AkbError("INVALID_ARGUMENT", "Use --trashed with --search, not with --url.", 2);
    }
    if (
      request.operation === "create" &&
      a.type !== undefined &&
      a.type !== "login" &&
      a.type !== "ssh"
    ) {
      throw new AkbError("INVALID_ARGUMENT", "Item type must be login or ssh.", 2);
    }
    const newSshKey =
      request.operation === "create" && a.type === "ssh" ? parseNewSshKey(a) : undefined;
    const newLogin =
      request.operation === "create" && a.type !== "ssh" ? parseNewLogin(a) : undefined;
    const change = request.operation === "set" ? parseFieldChange(a) : undefined;
    const doomed = request.operation === "delete" ? parseExactRef(a.ref) : undefined;
    const revived = request.operation === "restore" ? parseExactRef(a.ref) : undefined;
    const passkey = request.operation === "assert" ? parsePasskeyRequest(a) : undefined;
    const registration = request.operation === "register" ? parsePasskeyRegistration(a) : undefined;
    if (moveRefs) {
      targets.push(...moveRefs.map((ref) => ({ ref: auditSelector(ref) })));
    } else if (newFolder !== undefined) {
      targets.push({});
    } else if (doomed || revived) {
      targets.push({ ref: auditSelector((doomed ?? revived) as string) });
    } else if (passkey || registration) {
      const asked = (passkey ?? registration) as PasskeyRequest;
      targets.push({ ref: auditSelector(asked.ref), field: "passkey", origin: asked.origin });
    } else if (secretSpecs) {
      targets.push(
        ...secretSpecs.map((spec) => ({
          env: spec.name,
          ref: auditSelector(spec.ref),
          field: auditField(spec.field),
        })),
      );
    } else if (newSshKey) {
      targets.push({ ref: auditSelector(`ref:${newSshKey.ref}`), field: "private_key" });
    } else if (newLogin) {
      targets.push({ ref: auditSelector(`ref:${newLogin.ref}`), field: "password" });
    } else if (change) {
      targets.push({ ref: auditSelector(change.ref), field: auditField(change.field) });
    } else if (request.operation === "get") {
      targets.push({ ref: auditSelector(a.ref), field: auditField(a.field) });
    }
    if (state === AuthenticationStatus.LoggedOut) {
      throw this.loginRequired();
    }
    requireActiveScreen(await this.readScreen());
    if (state !== AuthenticationStatus.Unlocked) {
      this.notifyLocked();
      throw this.unlockRequired();
    }
    await this.syncVault();
    if (request.operation === "sync") {
      requireActiveScreen(await this.readScreen());
      this.accessedAt = Date.now();
      return this.status();
    }
    const account = await firstValueFrom(s.accountService.activeAccount$);
    if (!account) {
      throw this.loginRequired();
    }
    const needsFolders =
      typeof folderSelection === "string" ||
      request.operation === "folders" ||
      newFolder !== undefined;
    const folders = needsFolders ? await this.loadFolders(account.id) : undefined;
    const selectedFolder =
      typeof folderSelection === "string" ? selectFolder(folders!, folderSelection) : undefined;
    const folderId = selectedFolder?.id ?? (folderSelection === null ? null : undefined);
    if (request.operation === "folders") {
      return this.finishAccess([...folders!.values()]);
    }
    if (newFolder !== undefined) {
      return this.finishAccess(
        await this.createFolder(newFolder, folders!, account.id, targets[0]),
      );
    }
    if (moveRefs) {
      return this.finishAccess(
        await this.moveItems(moveRefs, folderId ?? null, folders, account.id, targets),
      );
    }
    if (request.operation === "list") {
      const folderIds =
        folderId === undefined
          ? undefined
          : recursive
            ? folderTreeIds(folders!, selectedFolder!)
            : new Set([folderId]);
      const records = await this.loadRecords(account.id, trashed, undefined, folderIds);
      // URL, purpose and text matches require decrypted fields. All other filters
      // have already been applied, so unrelated pages can stay encrypted.
      const page =
        a.limit !== undefined && !url && purposeFilter === undefined && !a.search
          ? pageById(records, Number(a.limit), a.cursor)
          : undefined;
      const items = await this.decryptRecords(page?.items ?? records, account.id);
      // Upstream's matcher applies the vault's equivalent-domain and URI match rules. It is
      // given our explicitly decrypted items rather than its list cache (see above).
      const matched = url ? await s.cipherService.filterCiphersForUrl(items, url) : items;
      const matchedFolders =
        folders ??
        (matched.some((item) => item.folderId) ? await this.loadFolders(account.id) : undefined);
      const entries = matched
        .map((item) => ({
          ...metadata(item),
          ...folderMetadata(item.folderId, matchedFolders),
          ...(trashed ? { deleted_at: new Date(item.deletedDate as Date).toISOString() } : {}),
        }))
        .filter(
          (item) =>
            (purposeFilter === undefined || item.purpose === purposeFilter) &&
            (!a.search ||
              [item.name, item.ref, item.username].some((v) =>
                v?.toLowerCase().includes(a.search.toLowerCase()),
              )),
        );
      if (page) {
        return this.finishAccess({ items: entries, next_cursor: page.next_cursor });
      }
      return this.finishAccess(
        a.limit === undefined ? entries : pageById(entries, Number(a.limit), a.cursor),
      );
    }
    const directRef =
      doomed ??
      passkey?.ref ??
      registration?.ref ??
      change?.ref ??
      (["show", "get"].includes(request.operation) ? a.ref : undefined);
    const refs = secretSpecs?.map((spec) => spec.ref) ?? (directRef ? [directRef] : []);
    const items =
      request.operation === "discard"
        ? []
        : await this.loadItems(account.id, false, exactItemIds(refs));
    let result: unknown;
    if (doomed) {
      result = await this.remove(items, doomed, account.id);
      targets[0].id = (result as { id: string }).id;
    } else if (revived) {
      result = await this.restore(items, revived, account.id);
      targets[0].id = (result as { id: string }).id;
    } else if (passkey) {
      result = await this.assertPasskey(items, passkey, account.id, targets[0]);
    } else if (registration) {
      result = await this.registerPasskey(items, registration, account.id, targets[0]);
    } else if (request.operation === "discard") {
      result = await this.discardPasskey(account.id, a.registration_id);
    } else if (secretSpecs) {
      result = { values: await resolveSecrets(items, secretSpecs, this.totp) };
      secretSpecs.forEach((spec, index) => {
        targets[index].id = selectItem(items, spec.ref).id;
      });
    } else if (newSshKey) {
      const created = await this.createSsh(items, newSshKey, account.id, folderId ?? undefined);
      targets[0].id = created.id;
      if (created.folder_id) {
        targets[0].folder_id = created.folder_id;
      }
      result = { ...created, ...folderMetadata(created.folder_id, folders) };
    } else if (newLogin) {
      const created = await this.create(items, newLogin, account.id, folderId ?? undefined);
      targets[0].id = created.id;
      if (created.folder_id) {
        targets[0].folder_id = created.folder_id;
      }
      result = { ...created, ...folderMetadata(created.folder_id, folders) };
    } else if (change) {
      result = await this.set(items, change, account.id);
      targets[0].id = (result as { id: string }).id;
    } else {
      const item = selectItem(items, a.ref);
      if (targets[0]) {
        targets[0].id = item.id;
      }
      if (request.operation === "show") {
        const itemFolders = item.folderId ? await this.loadFolders(account.id) : undefined;
        result = { ...metadata(item), ...folderMetadata(item.folderId, itemFolders) };
      } else {
        const read = await credentialValue(item, a.field, this.totp, 0);
        result = {
          id: item.id,
          field: a.field,
          value: read.value,
          ...(read.expiresIn === undefined ? {} : { expires_in: read.expiresIn }),
        };
      }
    }
    return this.finishAccess(result);
  }
}
