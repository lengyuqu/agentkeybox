import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { FieldType } from "@bitwarden/common/vault/enums";
import { CipherView } from "@bitwarden/common/vault/models/view/cipher.view";
import { FieldView } from "@bitwarden/common/vault/models/view/field.view";

import { AkbError } from "./protocol";

const MARKER = "agentkeybox.rotation";
type ReceiptState = "pending" | "applied" | "conflict";

/** The profile lock serializes callers. Persist the intent before sending a PUT,
 * and store its proof in the same encrypted cipher update as the generated value.
 * Only request and target identifiers participate in these digests.
 */
export class RotationRequest {
  private readonly path: string;
  private readonly binding: string;
  private retryAfterConflict = false;

  constructor(
    dir: string,
    requestId: string,
    server: string,
    user: string,
    item: string,
    field: string,
    length: number,
  ) {
    const directory = join(dir, "rotation-requests");
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    this.path = join(directory, createHash("sha256").update(requestId).digest("hex"));
    this.binding = createHash("sha256")
      .update(JSON.stringify([requestId, server, user, item, field, length]))
      .digest("hex");
  }

  static unconfirmed() {
    return new AkbError(
      "ROTATION_UNCONFIRMED",
      "Cannot confirm this rotation. Retry with the same request ID and profile to check its status.",
      8,
    );
  }

  replayed(view: CipherView): boolean {
    let receipt: { binding: string; state: ReceiptState } | undefined;
    try {
      receipt = JSON.parse(readFileSync(this.path, "utf8"));
      if (
        !receipt ||
        typeof receipt.binding !== "string" ||
        !["pending", "applied", "conflict"].includes(receipt.state)
      ) {
        throw RotationRequest.unconfirmed();
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        throw RotationRequest.unconfirmed();
      }
    }
    if (receipt && receipt.binding !== this.binding) {
      throw new AkbError("REQUEST_ID_CONFLICT", "This request ID is bound to another rotation.", 6);
    }
    if (receipt?.state === "applied") {
      return true;
    }
    const confirmed = view.fields?.some((f) => f.name === MARKER && f.value === this.binding);
    if (!confirmed) {
      if (receipt?.state === "pending") {
        throw RotationRequest.unconfirmed();
      }
      this.retryAfterConflict = receipt?.state === "conflict";
      return false;
    }
    this.confirm();
    return true;
  }

  reserve() {
    if (this.retryAfterConflict) {
      this.save("pending");
      this.retryAfterConflict = false;
      return;
    }
    writeFileSync(this.path, JSON.stringify({ binding: this.binding, state: "pending" }), {
      flag: "wx",
      mode: 0o600,
      flush: true,
    });
  }

  stamp(view: CipherView) {
    const marker = new FieldView();
    marker.name = MARKER;
    marker.value = this.binding;
    marker.type = FieldType.Hidden;
    view.fields = [...(view.fields ?? []).filter((f) => f.name !== MARKER), marker];
  }

  confirm() {
    this.save("applied");
  }

  markConflict() {
    this.save("conflict");
  }

  private save(state: ReceiptState) {
    const tmp = this.path + "." + randomUUID() + ".tmp";
    try {
      writeFileSync(tmp, JSON.stringify({ binding: this.binding, state }), {
        flag: "wx",
        mode: 0o600,
        flush: true,
      });
      renameSync(tmp, this.path);
    } catch {
      throw RotationRequest.unconfirmed();
    } finally {
      rmSync(tmp, { force: true });
    }
  }
}
