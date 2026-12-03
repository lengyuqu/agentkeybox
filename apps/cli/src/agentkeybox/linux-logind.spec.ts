import { execFile } from "node:child_process";

import {
  classifySession,
  legacyScreen,
  leaseScreen,
  linuxScreenState,
  parseBootId,
  parseBoottimeUs,
  type SessionFields,
  sessionFields,
} from "./linux-logind";

jest.mock("node:child_process", () => ({ execFile: jest.fn() }));

const uid = typeof process.getuid === "function" ? process.getuid() : undefined;

function fields(overrides: Partial<SessionFields> = {}): SessionFields {
  return {
    id: "3",
    uid: uid ?? 1000,
    active: true,
    state: "active",
    remote: false,
    type: "wayland",
    className: "user",
    locked: false,
    startedUs: 50_000_000,
    ...overrides,
  };
}

function payload(value: SessionFields, shape: "pairs" | "object" = "pairs", uidFrom: "UID" | "User" = "UID") {
  const entries: Array<[string, unknown]> = [
    ["Id", { type: "s", data: value.id }],
    uidFrom === "UID"
      ? ["UID", { type: "u", data: value.uid }]
      : ["User", { type: "(uo)", data: [value.uid, "/org/freedesktop/login1/user/_1000"] }],
    ["Active", { type: "b", data: value.active }],
    ["State", { type: "s", data: value.state }],
    ["Remote", { type: "b", data: value.remote }],
    ["Type", { type: "s", data: value.type }],
    ["Class", { type: "s", data: value.className }],
    ["LockedHint", { type: "b", data: value.locked }],
    ["TimestampMonotonic", { type: "t", data: value.startedUs }],
  ];
  return {
    type: "a{sv}",
    data: shape === "pairs" ? entries : Object.fromEntries(entries),
  };
}

function script(responses: Array<{ status?: number; stdout?: string; code?: string }>) {
  const queue = [...responses];
  jest.mocked(execFile).mockImplementation((...args: unknown[]) => {
    const callback = args[3] as (error: unknown, stdout: string, stderr: string) => void;
    const next = queue.shift() ?? { status: 1, stdout: "" };
    const error =
      next.code !== undefined
        ? { code: next.code }
        : next.status
          ? { code: next.status }
          : null;
    callback(error, next.stdout ?? "", "");
    return { stdin: { on: jest.fn(), end: jest.fn() } } as never;
  });
}

it.each([
  ["12345.67 89.01\n", 12_345_670_000],
  ["0.01 0.00\n", 10_000],
])("reads boot time including the centiseconds in %s", (text, expected) => {
  expect(parseBoottimeUs(text)).toBe(expected);
});

it.each(["12345.678 1.00\n", "12345.67 1.0\n", "12345.67\n", "0.00 0.00\n", ""])(
  "rejects uptime %j",
  (text) => expect(parseBoottimeUs(text)).toBeUndefined(),
);

it("accepts a boot id with or without its trailing newline", () => {
  const id = "0e0a396a-150c-4615-9fff-7699a48eb952";
  expect(parseBootId(`${id}\n`)).toBe(id);
  expect(parseBootId(id)).toBe(id);
  expect(parseBootId(`${id.toUpperCase()}\n`)).toBeUndefined();
});

it("keeps a local lock, and does not treat SSH or a switched-away seat as one", () => {
  const local = classifySession(fields({ locked: true }), uid ?? 1000);
  expect(legacyScreen(local)).toBe("locked");
  expect(leaseScreen(local)).toBe("locked");

  const away = classifySession(fields({ active: false, locked: true }), uid ?? 1000);
  expect(legacyScreen(away)).toBe("locked");
  expect(leaseScreen(away)).toBe("unavailable");

  const remote = classifySession(fields({ remote: true }), uid ?? 1000);
  expect(legacyScreen(remote)).toBe("unlocked");
  expect(leaseScreen(remote)).toBe("unavailable");

  const ssh = classifySession(fields({ type: "tty", remote: true }), uid ?? 1000);
  expect(legacyScreen(ssh)).toBe("not_applicable");
  expect(leaseScreen(ssh)).toBe("unavailable");
});

it("fails closed when the caller's uid is not the session uid", () => {
  expect(classifySession(fields({ uid: 0 }), 1000).kind).toBe("unreadable");
  expect(legacyScreen(classifySession(undefined, 1000))).toBe("unavailable");
});

it.each(["pairs", "object"] as const)("parses a %s logind dictionary", (shape) => {
  expect(sessionFields(payload(fields(), shape))?.id).toBe("3");
});

it("reads the uid from the older User struct", () => {
  expect(sessionFields(payload(fields(), "pairs", "User"))?.uid).toBe(uid ?? 1000);
});

it("rejects a dictionary that repeats a property", () => {
  const body = payload(fields());
  (body.data as unknown[]).push(["Id", { type: "s", data: "9" }]);
  expect(sessionFields(body)).toBeUndefined();
});

(uid === undefined ? it.skip : it)("leaves a host without logind on the historical path", async () => {
  script([{ code: "ENOENT" }]);
  await expect(linuxScreenState()).resolves.toBe("not_applicable");
});

(uid === undefined ? it.skip : it)(
  "reports a confirmed local lock from the caller's session",
  async () => {
    script([
      {
        stdout: JSON.stringify({
          type: "o",
          data: "/org/freedesktop/login1/session/_33",
        }),
      },
      { stdout: JSON.stringify(payload(fields({ locked: true }))) },
    ]);
    await expect(linuxScreenState()).resolves.toBe("locked");
    expect(execFile).toHaveBeenCalledWith(
      "busctl",
      expect.arrayContaining(["GetSessionByPID", "u", String(process.pid)]),
      expect.objectContaining({ env: expect.not.objectContaining({ DBUS_SESSION_BUS_ADDRESS: expect.anything() }) }),
      expect.any(Function),
    );
  },
);

(uid === undefined ? it.skip : it)("does not treat a successful but unreadable session as absent", async () => {
  script([{ stdout: JSON.stringify({ type: "o", data: "/tmp/not-a-session" }) }]);
  await expect(linuxScreenState()).resolves.toBe("unavailable");
});
