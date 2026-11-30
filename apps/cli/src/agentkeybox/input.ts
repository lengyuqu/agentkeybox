import { AkbError } from "./protocol";

/** Collect bounded bytes before decoding: a UTF-8 character may span input chunks. */
export async function readSecretInput(
  input: AsyncIterable<Buffer | string>,
  maxBytes: number,
  limitMessage: string,
): Promise<string> {
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of input) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
    bytes += buffer.length;
    if (bytes > maxBytes) {
      throw new AkbError("INPUT_TOO_LARGE", limitMessage, 2);
    }
    chunks.push(buffer);
  }
  return Buffer.concat(chunks, bytes)
    .toString("utf8")
    .replace(/\r?\n$/, "");
}
