import { readSecretInput } from "./input";

async function* input(chunks: (Buffer | string)[]) {
  yield* chunks;
}

describe("readSecretInput", () => {
  it.each([16384, 65536])("preserves split UTF-8 for the %i byte input limit", async (limit) => {
    const value = "密码pässwörd🔒";
    const bytes = Buffer.from(value + "\r\n");
    for (let split = 1; split < bytes.length; split++) {
      await expect(
        readSecretInput(
          input([bytes.subarray(0, split), bytes.subarray(split)]),
          limit,
          "Too big.",
        ),
      ).resolves.toBe(value);
    }
    await expect(
      readSecretInput(input([...bytes].map((byte) => Buffer.from([byte]))), limit, "Too big."),
    ).resolves.toBe(value);
  });

  it("accepts decoded streams and empty input", async () => {
    await expect(readSecretInput(input(["密", "码\n"]), 7, "Too big.")).resolves.toBe("密码");
    await expect(readSecretInput(input([]), 1, "Too big.")).resolves.toBe("");
  });

  it("removes just one trailing line ending and keeps other whitespace", async () => {
    await expect(readSecretInput(input([" secret \n\n"]), 20, "Too big.")).resolves.toBe(
      " secret \n",
    );
  });

  it("enforces raw byte limits without echoing the secret", async () => {
    await expect(readSecretInput(input([Buffer.from("密码")]), 6, "Too big.")).resolves.toBe(
      "密码",
    );
    await expect(
      readSecretInput(input([Buffer.from("密"), Buffer.from("码")]), 5, "Too big."),
    ).rejects.toMatchObject({
      code: "INPUT_TOO_LARGE",
      message: "Too big.",
      exitCode: 2,
    });
  });
});
