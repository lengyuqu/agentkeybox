import {
  credential,
  failure,
  metadata,
  parseSecretSpecs,
  resolveSecrets,
  selectItem,
} from "./protocol";

describe("AgentKeybox credential boundary", () => {
  const item = {
    id: "one",
    name: "Test",
    login: { username: "user", password: "secret-password" },
    notes: "secret-note",
    fields: [
      { name: "agentkeybox.ref", value: "test/work" },
      { name: "token", value: "secret-token" },
    ],
  };
  it("never includes secret values in discovery metadata", () => {
    const output = JSON.stringify(metadata(item));
    expect(output).not.toContain("secret-");
    expect(metadata(item).credential_fields).toContain("custom:token");
  });
  it("only publishes a unique known purpose and keeps its storage field out of the credential fields", () => {
    const labelled = {
      ...item,
      fields: [...item.fields, { name: "agentkeybox.purpose", value: "api-token" }],
    };
    expect(metadata(labelled)).toMatchObject({ purpose: "api-token" });
    expect(metadata(labelled).credential_fields).not.toContain("custom:agentkeybox.purpose");
    expect(
      metadata({
        ...labelled,
        fields: [...labelled.fields, { name: "agentkeybox.purpose", value: "ssh-key" }],
      }),
    ).not.toHaveProperty("purpose");
    const unknown = {
      ...item,
      fields: [...item.fields, { name: "agentkeybox.purpose", value: "secret-unexpected-value" }],
    };
    expect(metadata(unknown)).not.toHaveProperty("purpose");
    expect(JSON.stringify(metadata(unknown))).not.toContain("secret-");
  });
  it("reads only an explicitly selected field", () => {
    expect(credential(item, "custom:token")).toBe("secret-token");
    expect(() => credential(item, "token")).toThrow("custom:");
    expect(() => credential({ ...item, viewPassword: false }, "password")).toThrow("restricted");
  });
  it("requires stable references and rejects ambiguity and deleted entries", () => {
    expect(selectItem([item], "ref:test/work")).toBe(item);
    expect(() => selectItem([item], "Test")).toThrow("id:");
    expect(() => selectItem([item, { ...item, id: "two" }], "ref:test/work")).toThrow("not unique");
    expect(() => selectItem([{ ...item, isDeleted: true }], "id:one")).toThrow("not found");
  });
  it("does not echo unknown upstream error payloads", () => {
    expect(JSON.stringify(failure(new Error("secret-token")))).not.toContain("secret-token");
  });
  it("handles empty values, duplicate names and linked fields explicitly", () => {
    expect(credential({ ...item, login: { password: "" } }, "password")).toBe("");
    expect(() => credential(item, "custom:missing")).toThrow("not found");
    expect(() =>
      credential(
        {
          ...item,
          fields: [
            { name: "x", value: "a" },
            { name: "x", value: "b" },
          ],
        },
        "custom:x",
      ),
    ).toThrow("not unique");
    expect(() =>
      credential({ ...item, fields: [{ name: "x", value: "100", type: 3 }] }, "custom:x"),
    ).toThrow("Linked fields");
  });
});

describe("binding failure diagnostics", () => {
  const value = "fixture-sensitive";
  const items = [{ id: "ok", login: { password: value } }];
  it.each([0, 1, 2])("identifies only failing binding %i", async (index) => {
    const specs = ["A", "B", "C"].map((name, i) => ({
      name,
      ref: i === index ? "id:missing" : "id:ok",
      field: "password",
    }));
    const reply = await resolveSecrets(items, specs).then(() => {
      throw new Error("expected failure");
    }, failure);
    expect(reply.error).toEqual({
      code: "NOT_FOUND",
      message: "Account not found.",
      exit_code: 5,
      env_index: index,
      env_name: specs[index].name,
      started: false,
    });
    expect(JSON.stringify(reply)).not.toContain(value);
  });
  it("omits an invalid variable name and identifies a duplicate before resolving", () => {
    for (const [bad, expected] of [
      ["not safe=ref:x", undefined],
      ["a=id:y", "a"],
    ]) {
      try {
        parseSecretSpecs(["A=id:x", bad as string]);
        throw new Error("expected binding failure");
      } catch (error) {
        expect(failure(error).error).toMatchObject({ env_index: 1, started: false });
        expect(failure(error).error?.env_name).toBe(expected);
      }
    }
  });
});
