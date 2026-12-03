import {
  type LinuxBinding,
  type LinuxObservation,
  leaseScreen,
  observeLinuxSession,
  readBootId,
  readBoottimeUs,
} from "./linux-logind";
import { LOCKED_USE_SERVICE, secretServiceAvailable, secretServiceItem } from "./linux-secret-service";
import { AkbError } from "./protocol";
import { requireActiveScreen } from "./screen";
import { isSessionKey } from "./session-key";

const MINUTE_US = 60_000_000;
const MAX_MINUTES = 1440;
const MAX_LEASE_BYTES = 512;

function storeUnavailable(): AkbError {
  return new AkbError(
    "LOCKED_USE_STORE_UNAVAILABLE",
    "Could not access the system's locked-use lease.",
    4,
  );
}

interface Lease {
  boot: string;
  uid: number;
  sid: string;
  started: number;
  start: number;
  end: number;
  key: string;
}

function sameBinding(left: LinuxBinding, right: LinuxBinding): boolean {
  return left.uid === right.uid && left.sessionId === right.sessionId && left.startedUs === right.startedUs;
}

function stop(state: "locked" | "unavailable"): never {
  requireActiveScreen(state);
  throw new AkbError(
    state === "locked" ? "SCREEN_LOCKED" : "SCREEN_STATE_UNAVAILABLE",
    state === "locked"
      ? "Unlock the desktop session to use AgentKeybox."
      : "AgentKeybox could not verify an active desktop session.",
    4,
  );
}

/** The grant exists only for the foreground local graphical session. */
async function requireLeaseScreen(expected: "unlocked" | "locked"): Promise<LinuxBinding> {
  const observed = await observeLinuxSession();
  const screen = leaseScreen(observed);
  if (screen !== expected || observed.kind !== "graphical") {
    stop(screen === "locked" ? "locked" : "unavailable");
  }
  return observed.binding;
}

function parseStored(raw: string, now: number): Lease | undefined {
  if (raw.length > MAX_LEASE_BYTES || raw !== raw.trim()) {
    return undefined;
  }
  let value: unknown;
  try {
    value = JSON.parse(raw) as unknown;
  } catch {
    return undefined;
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return undefined;
  }
  const record = value as Record<string, unknown>;
  if (Object.keys(record).sort().join(",") !== "boot,end,key,sid,start,started,uid,v") {
    return undefined;
  }
  const { v, boot, uid, sid, started, start, end, key } = record;
  if (
    v !== 1 ||
    typeof boot !== "string" ||
    typeof sid !== "string" ||
    typeof key !== "string" ||
    !Number.isSafeInteger(uid) ||
    !Number.isSafeInteger(started) ||
    !Number.isSafeInteger(start) ||
    !Number.isSafeInteger(end)
  ) {
    return undefined;
  }
  const duration = (end as number) - (start as number);
  if (
    !isSessionKey(key) ||
    (start as number) <= 0 ||
    duration <= 0 ||
    duration > MAX_MINUTES * MINUTE_US ||
    duration % MINUTE_US !== 0 ||
    now < (start as number) ||
    now >= (end as number)
  ) {
    return undefined;
  }
  return {
    boot,
    uid: uid as number,
    sid,
    started: started as number,
    start: start as number,
    end: end as number,
    key,
  };
}

function matches(lease: Lease, binding: LinuxBinding, boot: string): boolean {
  return (
    lease.boot === boot &&
    lease.uid === binding.uid &&
    lease.sid === binding.sessionId &&
    lease.started === binding.startedUs
  );
}

async function forget(account: string) {
  await secretServiceItem(LOCKED_USE_SERVICE, account, "remove", undefined, undefined, storeUnavailable);
}

export async function linuxLockedUseSupported(): Promise<boolean> {
  if (!secretServiceAvailable()) {
    return false;
  }
  const observed = await observeLinuxSession();
  return observed.kind === "graphical" && !observed.remote;
}

export async function linuxLease(
  account: string,
  operation: "read" | "save" | "remove",
  input?: string,
): Promise<string | undefined> {
  if (!/^[0-9a-f]{64}$/.test(account)) {
    throw storeUnavailable();
  }
  if (operation === "remove") {
    // Headless hosts never stored a lease. Missing secret-tool must not break auth lock.
    if (!secretServiceAvailable()) {
      return undefined;
    }
    await forget(account);
    return undefined;
  }
  if (operation === "save") {
    await saveLease(account, input ?? "");
    return undefined;
  }
  return readLease(account);
}

async function saveLease(account: string, input: string) {
  const match = /^(\d{4})\n([A-Za-z0-9+/]{86}==)$/.exec(input);
  const minutes = match ? Number(match[1]) : 0;
  if (!match || minutes < 1 || minutes > MAX_MINUTES) {
    throw storeUnavailable();
  }
  const binding = await requireLeaseScreen("unlocked");
  const boot = readBootId();
  const start = readBoottimeUs();
  if (!boot || start === undefined) {
    stop("unavailable");
  }
  const end = start + minutes * MINUTE_US;
  if (!Number.isSafeInteger(end)) {
    throw storeUnavailable();
  }
  const again = await requireLeaseScreen("unlocked");
  if (!sameBinding(binding, again)) {
    stop("unavailable");
  }
  const body = JSON.stringify({
    v: 1,
    boot,
    uid: again.uid,
    sid: again.sessionId,
    started: again.startedUs,
    start,
    end,
    key: match[2],
  });
  if (body.length > MAX_LEASE_BYTES) {
    throw storeUnavailable();
  }
  try {
    await secretServiceItem(
      LOCKED_USE_SERVICE,
      account,
      "save",
      body,
      `AgentKeybox locked-use ${account}`,
      storeUnavailable,
    );
    const confirmed = await requireLeaseScreen("unlocked");
    const stored = await secretServiceItem(
      LOCKED_USE_SERVICE,
      account,
      "read",
      undefined,
      undefined,
      storeUnavailable,
    );
    if (!sameBinding(again, confirmed) || stored !== body) {
      stop("unavailable");
    }
  } catch (error) {
    try {
      await forget(account);
    } catch {
      // Keep the original failure. A second cleanup error must not replace it.
    }
    throw error;
  }
}

async function readLease(account: string): Promise<string | undefined> {
  const observed = await observeLinuxSession();
  const screen = leaseScreen(observed);
  if (screen === "unavailable") {
    // SSH, a TTY, or no logind session has nothing to redeem. An unreadable
    // graphical session must not fall through to the secret.
    if (observed.kind === "absent" || observed.kind === "ignored") {
      return undefined;
    }
    stop("unavailable");
  }
  if (observed.kind !== "graphical") {
    stop("unavailable");
  }
  const binding = observed.binding;
  const boot = readBootId();
  const now = readBoottimeUs();
  if (!boot || now === undefined) {
    stop("unavailable");
  }
  const raw = await secretServiceItem(
    LOCKED_USE_SERVICE,
    account,
    "read",
    undefined,
    undefined,
    storeUnavailable,
  );
  if (raw === undefined) {
    return undefined;
  }
  const lease = parseStored(raw, now);
  if (!lease || !matches(lease, binding, boot)) {
    return undefined;
  }
  const after = await observeLinuxSession();
  const later = readBoottimeUs();
  if (
    after.kind !== "graphical" ||
    !after.foreground ||
    after.remote ||
    !sameBinding(binding, after.binding) ||
    later === undefined
  ) {
    stop("unavailable");
  }
  if (!parseStored(raw, later)) {
    // The lease ended between the two reads. A locked desktop stays locked;
    // an unlocked one simply has no grant left.
    if (after.locked) {
      stop("locked");
    }
    return undefined;
  }
  return lease.key;
}
