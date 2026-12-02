import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { CipherView } from "@bitwarden/common/vault/models/view/cipher.view";

import { RotationRequest } from "./rotation";

describe("rotation receipts", () => {
  let dir: string;
  const request = (id: string) =>
    new RotationRequest(dir, id, "https://example.test", "user", "cipher", "password", 24);
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "akb-rotation-"));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it("requires server proof before confirming a pending request, and remembers a confirmed request after another rotation", () => {
    const view = new CipherView();
    const first = request("first");
    expect(first.replayed(view)).toBe(false);
    first.reserve();
    expect(() => request("first").reserve()).toThrow();
    expect(() => request("first").replayed(view)).toThrow("Cannot confirm");
    first.stamp(view);
    expect(request("first").replayed(view)).toBe(true);
    const second = request("second");
    second.reserve();
    second.stamp(view);
    expect(request("first").replayed(view)).toBe(true);
    expect(request("second").replayed(view)).toBe(true);
    const files = readdirSync(join(dir, "rotation-requests"));
    expect(files).toHaveLength(2);
    for (const file of files) {
      expect(JSON.parse(readFileSync(join(dir, "rotation-requests", file), "utf8"))).toEqual({
        state: "applied",
        binding: expect.stringMatching(/^[0-9a-f]{64}$/),
      });
    }
  });

  it("leaves a superseded pending request unconfirmed and accepts a matching remote marker after local recovery", () => {
    const view = new CipherView();
    request("older").reserve();
    request("newer").stamp(view);
    expect(() => request("older").replayed(view)).toThrow("Cannot confirm");
    expect(request("newer").replayed(view)).toBe(true);
  });
});
