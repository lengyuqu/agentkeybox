import { PassThrough, Writable } from "node:stream";

import { handleMessage, McpDeps, serveMcp, toolNames } from "./mcp";
import { AkbError } from "./protocol";
import { runWithSecrets } from "./run";

const SECRET = "s3cr3t-value-123";

function deps(overrides: Partial<McpDeps> = {}): McpDeps & {
  perform: jest.Mock;
  run: jest.Mock;
} {
  return {
    perform: jest
      .fn()
      .mockImplementation(async (op) =>
        op === "list" ? { items: [], next_cursor: null } : { ok: true },
      ),
    run: jest.fn().mockImplementation(async (_command, _specs, sinks) => {
      sinks.out.write(Buffer.from("hello [REDACTED:TOKEN]\n"));
      sinks.err.write(Buffer.from("warn\n"));
      return { exit_code: 0, child_exit_code: 0, started: true, timed_out: false };
    }),
    readOnly: false,
    version: "test",
    ...overrides,
  } as never;
}

const call = (name: string, args: unknown) => ({
  jsonrpc: "2.0",
  id: 1,
  method: "tools/call",
  params: { name, arguments: args },
});

async function result(d: McpDeps, name: string, args: unknown) {
  const response = (await handleMessage(call(name, args), d)) as {
    result: { isError?: boolean; content: { text: string }[] };
  };
  return {
    isError: response.result.isError === true,
    body: JSON.parse(response.result.content[0].text),
  };
}

describe("MCP handshake", () => {
  it("answers initialize with a supported version and the tools capability", async () => {
    const response = (await handleMessage(
      { jsonrpc: "2.0", id: 7, method: "initialize", params: { protocolVersion: "2025-03-26" } },
      deps(),
    )) as { id: number; result: { protocolVersion: string; capabilities: object } };
    expect(response.id).toBe(7);
    expect(response.result.protocolVersion).toBe("2025-03-26");
    expect(response.result.capabilities).toEqual({ tools: {} });
  });

  it("offers its newest version when the client asks for one it does not know", async () => {
    const response = (await handleMessage(
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "1999-01-01" } },
      deps(),
    )) as { result: { protocolVersion: string } };
    expect(response.result.protocolVersion).toBe("2025-06-18");
  });

  it("stays silent on notifications and refuses unknown methods", async () => {
    expect(
      await handleMessage({ jsonrpc: "2.0", method: "notifications/initialized" }, deps()),
    ).toBeUndefined();
    expect(await handleMessage({ jsonrpc: "2.0", id: 1, method: "nope" }, deps())).toMatchObject({
      error: { code: -32601 },
    });
    expect(await handleMessage([], deps())).toMatchObject({ error: { code: -32600 } });
  });
});

describe("MCP tools", () => {
  it("lists tools, and leaves out the writing ones when read-only", async () => {
    const all = (await handleMessage({ jsonrpc: "2.0", id: 1, method: "tools/list" }, deps())) as {
      result: { tools: { name: string }[] };
    };
    expect(all.result.tools.map((tool) => tool.name)).toEqual(toolNames(false));
    expect(toolNames(false)).toEqual(
      expect.arrayContaining([
        "akb_run",
        "akb_passkey_create",
        "akb_create",
        "akb_folder_create",
        "akb_move",
        "akb_set_purpose",
        "akb_rotate",
        "akb_restore",
        "akb_delete",
      ]),
    );
    expect(toolNames(true)).toEqual([
      "akb_status",
      "akb_find",
      "akb_show",
      "akb_folders",
      "akb_run",
      "akb_passkey_assert",
    ]);
    const refused = await handleMessage(
      call("akb_delete", { ref: "ref:x" }),
      deps({ readOnly: true }),
    );
    expect(refused).toMatchObject({ error: { code: -32602 } });
    for (const name of ["akb_move", "akb_folder_create", "akb_set_purpose"]) {
      const readOnly = deps({ readOnly: true });
      expect(await handleMessage(call(name, {}), readOnly)).toMatchObject({
        error: { code: -32602 },
      });
      expect(readOnly.perform).not.toHaveBeenCalled();
    }
  });

  it("has no tool that returns a credential value", () => {
    for (const name of toolNames(false)) {
      expect(name).not.toMatch(/get|reveal|password|secret|totp/);
    }
  });

  it("finds and shows logins through discovery operations", async () => {
    const d = deps();
    await result(d, "akb_find", { url: "github.com", search: "ci" });
    expect(d.perform).toHaveBeenLastCalledWith("list", {
      limit: "50",
      url: "github.com",
      search: "ci",
    });
    await result(d, "akb_show", { ref: "ref:github/ci" });
    expect(d.perform).toHaveBeenLastCalledWith("show", { ref: "ref:github/ci" });
  });

  it("returns a cursor in both structured and text-only clients", async () => {
    const page = { items: [{ id: "b", selector: "id:b" }], next_cursor: "b" };
    const d = deps({ perform: jest.fn().mockResolvedValue(page) });
    const response = await handleMessage(call("akb_find", { cursor: "a", limit: 1 }), d);
    expect(d.perform).toHaveBeenCalledWith("list", { cursor: "a", limit: "1" });
    expect(response).toMatchObject({
      result: {
        structuredContent: page,
        content: [
          { type: "text", text: JSON.stringify(page.items) },
          { type: "text", text: JSON.stringify({ next_cursor: "b" }) },
        ],
      },
    });
  });

  it("offers folders and filters imported items by their folder", async () => {
    const d = deps({ readOnly: true });
    await result(d, "akb_folders", {});
    expect(d.perform).toHaveBeenLastCalledWith("folders");
    await result(d, "akb_find", { folder: null });
    expect(d.perform).toHaveBeenLastCalledWith("list", { limit: "50", unfiled: "1" });
    await result(d, "akb_find", { folder: "SSH", search: "deploy" });
    expect(d.perform).toHaveBeenLastCalledWith("list", {
      limit: "50",
      folder: "SSH",
      search: "deploy",
    });
    await result(d, "akb_find", { folder: "SSH", recursive: true, purpose: "ssh-key" });
    expect(d.perform).toHaveBeenLastCalledWith("list", {
      limit: "50",
      folder: "SSH",
      recursive: "1",
      purpose: "ssh-key",
    });
  });

  it("uses purpose labels on new and imported items", async () => {
    const d = deps();
    await result(d, "akb_create", { name: "CI Token", ref: "ci", purpose: "api-token" });
    expect(d.perform).toHaveBeenLastCalledWith(
      "create",
      expect.objectContaining({ purpose: "api-token" }),
    );
    await result(d, "akb_set_purpose", { ref: "id:imported", purpose: "api-token" });
    expect(d.perform).toHaveBeenLastCalledWith("set", {
      ref: "id:imported",
      field: "purpose",
      value: "api-token",
    });
    await result(d, "akb_set_purpose", { ref: "id:imported", purpose: null });
    expect(d.perform).toHaveBeenLastCalledWith("set", {
      ref: "id:imported",
      field: "purpose",
      value: "",
    });
  });

  it("creates folders and moves imported IDs as one operation", async () => {
    const d = deps();
    const refs = ["id:browser-import", "id:manual"];
    await result(d, "akb_folder_create", { name: "SSH" });
    expect(d.perform).toHaveBeenLastCalledWith("folder-create", { name: "SSH" });
    await result(d, "akb_move", { refs, folder: "SSH" });
    expect(d.perform).toHaveBeenLastCalledWith("move", {
      refs: JSON.stringify(refs),
      folder: "SSH",
    });
    await result(d, "akb_move", { refs, folder: null });
    expect(d.perform).toHaveBeenLastCalledWith("move", {
      refs: JSON.stringify(refs),
      unfiled: "1",
    });
  });

  it("creates a passkey only from what a site sends, and is a writing tool", async () => {
    const d = deps();
    await result(d, "akb_passkey_create", {
      ref: "ref:site/login",
      origin: "https://example.com",
      challenge: "c".repeat(43),
      user_id: "dXNlcg",
      user_name: "alice",
      rp_name: "Example",
    });
    expect(d.perform).toHaveBeenLastCalledWith("register", {
      ref: "ref:site/login",
      origin: "https://example.com",
      challenge: "c".repeat(43),
      user_id: "dXNlcg",
      user_name: "alice",
      rp_name: "Example",
    });
    await result(d, "akb_passkey_discard", { registration_id: "receipt-a" });
    expect(d.perform).toHaveBeenLastCalledWith("discard", { registration_id: "receipt-a" });
    expect((await result(d, "akb_passkey_create", { ref: "ref:x" })).isError).toBe(true);
    const refused = await handleMessage(
      call("akb_passkey_create", { ref: "ref:x" }),
      deps({ readOnly: true }),
    );
    expect(refused).toMatchObject({ error: { code: -32602 } });
  });

  it("creates and rotates only with generated passwords", async () => {
    const d = deps();
    await result(d, "akb_create", { name: "GH", ref: "gh", urls: ["github.com"], length: 32 });
    expect(d.perform).toHaveBeenLastCalledWith("create", {
      name: "GH",
      ref: "gh",
      urls: '["github.com"]',
      generate: "1",
      length: "32",
    });
    await result(d, "akb_rotate", { ref: "ref:gh" });
    expect(d.perform).toHaveBeenLastCalledWith("set", {
      ref: "ref:gh",
      field: "password",
      generate: "1",
    });
    const rejected = await result(d, "akb_create", { name: "GH", ref: "gh2", password: SECRET });
    expect(rejected.body.code).toBe("INVALID_ARGUMENT");
    expect(JSON.stringify(rejected)).not.toContain(SECRET);
    expect(d.perform).toHaveBeenCalledTimes(2);
    expect(JSON.stringify(d.perform.mock.calls)).not.toContain(SECRET);
    await result(d, "akb_delete", { ref: "ref:gh" });
    expect(d.perform).toHaveBeenLastCalledWith("delete", { ref: "ref:gh" });
    await result(d, "akb_restore", { ref: "ref:gh" });
    expect(d.perform).toHaveBeenLastCalledWith("restore", { ref: "ref:gh" });
    await result(d, "akb_find", { trashed: true, search: "gh" });
    expect(d.perform).toHaveBeenLastCalledWith("list", { limit: "50", search: "gh", trashed: "1" });
    expect((await result(d, "akb_find", { trashed: "yes" })).isError).toBe(true);
  });

  it("creates and rotates SSH keys only by generation", async () => {
    const d = deps();
    await result(d, "akb_create", { name: "Deploy", ref: "ssh/deploy", type: "ssh" });
    expect(d.perform).toHaveBeenLastCalledWith("create", {
      type: "ssh",
      name: "Deploy",
      ref: "ssh/deploy",
      generate: "1",
    });
    await result(d, "akb_rotate", { ref: "ref:ssh/deploy", field: "private_key" });
    expect(d.perform).toHaveBeenLastCalledWith("set", {
      ref: "ref:ssh/deploy",
      field: "private_key",
      generate: "1",
    });
    for (const args of [
      { name: "x", ref: "r", type: "ssh", username: "me" },
      { name: "x", ref: "r", type: "ssh", urls: ["a.test"] },
      { name: "x", ref: "r", type: "ssh", length: 32 },
      { name: "x", ref: "r", type: "card" },
    ]) {
      expect((await result(d, "akb_create", args)).isError).toBe(true);
    }
    expect((await result(d, "akb_rotate", { ref: "ref:x", field: "totp" })).isError).toBe(true);
    expect(
      (await result(d, "akb_rotate", { ref: "ref:x", field: "private_key", length: 32 })).isError,
    ).toBe(true);
  });

  it("reports failures as tool errors with only the fixed message", async () => {
    const d = deps({
      perform: jest.fn().mockRejectedValue(new AkbError("NOT_FOUND", "Account not found.", 5)),
    });
    expect(await result(d, "akb_show", { ref: "ref:x" })).toEqual({
      isError: true,
      body: { code: "NOT_FOUND", message: "Account not found." },
    });
    const broken = deps({ perform: jest.fn().mockRejectedValue(new Error(`boom ${SECRET}`)) });
    const failed = await result(broken, "akb_show", { ref: "ref:x" });
    expect(failed.body.code).toBe("INTERNAL_ERROR");
    expect(JSON.stringify(failed)).not.toContain(SECRET);
  });

  it("rejects malformed arguments before doing anything", async () => {
    const d = deps();
    for (const [name, args] of [
      ["akb_show", {}],
      ["akb_show", { ref: 5 }],
      ["akb_find", { query: "ci", limit: 1 }],
      ["akb_find", { limit: 0 }],
      ["akb_find", { limit: 101 }],
      ["akb_find", { limit: 1.5 }],
      ["akb_find", { cursor: "" }],
      ["akb_passkey_discard", {}],
      ["akb_status", { extra: true }],
      ["akb_run", { env: [{ name: "A", ref: "ref:x", feild: "username" }], command: ["x"] }],
      ["akb_run", { env: [{ name: "A", ref: "ref:x" }], command: ["x"], cwd: "relative" }],
      ["akb_find", { url: "" }],
      ["akb_find", { folder: 5 }],
      ["akb_find", { recursive: true }],
      ["akb_find", { folder: null, recursive: true }],
      ["akb_find", { folder: "test", recursive: "yes" }],
      ["akb_find", { purpose: SECRET }],
      ["akb_set_purpose", { ref: "id:imported", purpose: SECRET }],
      ["akb_move", { refs: ["id:imported"] }],
      ["akb_move", { refs: [], folder: "SSH" }],
      ["akb_create", { name: "x", ref: "r", urls: "not a list" }],
      ["akb_create", { name: "x", ref: "r", length: "32" }],
      ["akb_run", { env: [], command: ["x"] }],
      ["akb_run", { env: [{ name: "A", ref: "ref:x" }], command: [] }],
      ["akb_run", { env: [{ name: "A", ref: "ref:x" }], command: [1] }],
      ["akb_run", { env: [{ name: "bad name", ref: "ref:x" }], command: ["x"] }],
      ["akb_run", { env: [{ name: "A", ref: "ref:x" }], command: ["x"], timeout_seconds: 0 }],
      ["akb_run", { env: [{ name: "A", ref: "ref:x" }], command: ["x"], timeout_seconds: 601 }],
      ["akb_show", [] as unknown],
    ] as [string, unknown][]) {
      expect((await result(d, name, args)).isError).toBe(true);
    }
    expect(d.perform).not.toHaveBeenCalled();
    expect(d.run).not.toHaveBeenCalled();
  });
});

describe("akb_run", () => {
  it("runs the command with the named credentials and returns filtered output", async () => {
    const d = deps();
    const outcome = await result(d, "akb_run", {
      env: [
        { name: "TOKEN", ref: "ref:github/ci" },
        { name: "OTP", ref: "ref:github/ci", field: "totp" },
      ],
      command: ["gh", "pr", "list"],
      timeout_seconds: 30,
    });
    expect(outcome.body).toEqual({
      exit_code: 0,
      started: true,
      child_exit_code: 0,
      timed_out: false,
      stdout: "hello [REDACTED:TOKEN]\n",
      stderr: "warn\n",
    });
    expect(d.run).toHaveBeenCalledWith(
      ["gh", "pr", "list"],
      [
        { name: "TOKEN", ref: "ref:github/ci", field: "password" },
        { name: "OTP", ref: "ref:github/ci", field: "totp" },
      ],
      expect.anything(),
      30_000,
      undefined,
    );
  });

  it("identifies a misspelled field in a later env entry before dispatch", async () => {
    const d = deps();
    const r = await result(d, "akb_run", {
      command: ["fixture"],
      env: [
        { name: "FIRST", ref: "id:one" },
        { name: "SECOND", ref: "id:two", feild: SECRET },
      ],
    });
    expect(r.body).toMatchObject({
      code: "INVALID_ARGUMENT",
      env_index: 1,
      env_name: "SECOND",
      started: false,
    });
    expect(JSON.stringify(r)).not.toContain(SECRET);
    expect(d.run).not.toHaveBeenCalled();
  });

  it.each([[], [""], ["  "], ["program", "arg\0rest"]])(
    "rejects a malformed command before resolving credentials",
    async (...command) => {
      const d = deps();
      const r = await result(d, "akb_run", {
        command,
        env: [{ name: "TOKEN", ref: "id:one" }],
      });
      expect(r.body).toMatchObject({ code: "INVALID_ARGUMENT", started: false });
      expect(d.run).not.toHaveBeenCalled();
    },
  );

  const validRunArgs = { command: ["fixture"], env: [{ name: "A", ref: "ref:x" }] };
  it.each([
    { input: null },
    { input: { ...validRunArgs, extra: SECRET } },
    { input: { ...validRunArgs, env: SECRET } },
    { input: { ...validRunArgs, env: [] }, code: "INPUT_REQUIRED" },
    { input: { ...validRunArgs, cwd: "relative" } },
    { input: { ...validRunArgs, timeout_seconds: 601 } },
  ])("marks rejected preflight arguments as not started (%#)", async ({ input, code }) => {
    const d = deps();
    const response = await result(d, "akb_run", input);
    expect(response).toMatchObject({
      isError: true,
      body: { code: code ?? "INVALID_ARGUMENT", started: false },
    });
    expect(JSON.stringify(response)).not.toContain(SECRET);
    expect(d.run).not.toHaveBeenCalled();
  });

  it("reports a timeout, and cuts very long output", async () => {
    const d = deps({
      run: jest.fn().mockImplementation(async (_c, _s, sinks) => {
        sinks.out.write(Buffer.from("x".repeat(100_000)));
        return { exit_code: 124, child_exit_code: null, started: true, timed_out: true };
      }),
    });
    const outcome = await result(d, "akb_run", {
      env: [{ name: "A", ref: "ref:x" }],
      command: ["slow"],
    });
    expect(outcome.body.timed_out).toBe(true);
    expect(outcome.body.stdout).toHaveLength(64 * 1024);
    expect(outcome.body.truncated).toContain("cut");
  });

  it("keeps owned head and tail bytes and counts omissions independently per stream", async () => {
    const head = Buffer.alloc(16 * 1024, "a");
    const bulk = Buffer.alloc(1024 * 1024, "b");
    const tail = Buffer.alloc(20 * 1024, "z");
    const d = deps({
      run: jest.fn(async (_cmd, _env, sinks) => {
        sinks.out.write(head);
        for (let i = 0; i < 8; i++) {
          sinks.out.write(bulk);
        }
        sinks.out.write(tail);
        sinks.err.write("diagnostic");
        head.fill("0");
        bulk.fill("0");
        tail.fill("0");
        return { exit_code: 1, child_exit_code: 1, started: true, timed_out: false };
      }),
    });
    const { body } = await result(d, "akb_run", {
      env: [{ name: "A", ref: "ref:x" }],
      command: ["example"],
    });
    const gap = "\n[... omitted ...]\n";
    const kept = 64 * 1024;
    expect(body.stdout).toBe(
      "a".repeat(head.length - gap.length) + gap + "b".repeat(28 * 1024) + "z".repeat(tail.length),
    );
    expect(body.stdout_dropped_bytes).toBe(
      head.length + 8 * bulk.length + tail.length - (kept - gap.length),
    );
    expect(body.stderr).toBe("diagnostic");
    expect(body.stderr_dropped_bytes).toBe(0);
  });

  it("keeps UTF-8 intact at both cut points and the last diagnostic after redaction", async () => {
    const d = deps({
      run: (cmd, _env, sinks, timeoutMs) =>
        runWithSecrets(cmd, { TOKEN: SECRET }, sinks, { timeoutMs }),
    });
    const diagnostic = "\nfinal diagnostic [REDACTED:TOKEN]";
    const stream = "认证".repeat(18000);
    const { body } = await result(d, "akb_run", {
      env: [{ name: "TOKEN", ref: "ref:fixture" }],
      command: [
        process.execPath,
        "-e",
        "process.stderr.write('认证'.repeat(18000)); process.stderr.write('\\nfinal diagnostic '+process.env.TOKEN)",
      ],
    });
    expect(body.stderr).toMatch(/^认证/);
    expect(body.stderr.endsWith(diagnostic)).toBe(true);
    expect(body.stderr).not.toContain("\uFFFD");
    expect(body.stderr).not.toContain(SECRET);
    expect(body.stdout_dropped_bytes).toBe(0);
    expect(Buffer.byteLength(body.stderr)).toBeLessThanOrEqual(65536);
    expect(body.stderr_dropped_bytes).toBe(
      Buffer.byteLength(stream + diagnostic) -
        Buffer.byteLength(body.stderr.replace("\n[... omitted ...]\n", "")),
    );
  });

  it("passes a spawn failure on as a tool error with started false", async () => {
    const d = deps({ run: (command, _specs, sinks) => runWithSecrets(command, {}, sinks) });
    expect(
      await result(d, "akb_run", { ...validRunArgs, command: ["definitely-not-a-command-akb"] }),
    ).toEqual({
      isError: true,
      body: { code: "RUN_FAILED", message: "Command not found.", started: false },
    });
  });

  it("does not claim a command never started when the run fails with an unknown error", async () => {
    const d = deps({ run: jest.fn().mockRejectedValue(new Error(SECRET)) });
    const response = await result(d, "akb_run", validRunArgs);
    expect(response).toEqual({
      isError: true,
      body: {
        code: "INTERNAL_ERROR",
        message: "Operation failed; no upstream payload was logged.",
      },
    });
  });
});

describe("serveMcp", () => {
  function session(d: McpDeps) {
    const input = new PassThrough();
    const lines: string[] = [];
    const output = new Writable({
      write(chunk, _encoding, done) {
        lines.push(...chunk.toString().split("\n").filter(Boolean));
        done();
      },
    });
    return { input, lines, finished: serveMcp(input, output, d) };
  }

  it("answers newline-delimited requests, including ones split across chunks", async () => {
    const { input, lines, finished } = session(deps());
    const ping = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" });
    input.write(ping.slice(0, 10));
    input.write(ping.slice(10) + "\n");
    input.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
    input.write("not json\n");
    input.end(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }));
    await finished;
    const replies = lines.map((line) => JSON.parse(line));
    expect(replies).toEqual(
      expect.arrayContaining([
        { jsonrpc: "2.0", id: 1, result: {} },
        { jsonrpc: "2.0", id: 2, result: {} },
        expect.objectContaining({ error: expect.objectContaining({ code: -32700 }) }),
      ]),
    );
    expect(replies).toHaveLength(3);
  });

  it("finishes the call in progress before it ends", async () => {
    let release: () => void = () => {};
    const slow = deps({
      perform: jest
        .fn()
        .mockImplementation(
          () => new Promise((resolve) => (release = () => resolve({ done: true }))),
        ),
    });
    const { input, lines, finished } = session(slow);
    input.end(JSON.stringify(call("akb_status", {})) + "\n");
    await new Promise((resolve) => setImmediate(resolve));
    expect(lines).toHaveLength(0);
    release();
    await finished;
    expect(lines).toHaveLength(1);
  });
});
