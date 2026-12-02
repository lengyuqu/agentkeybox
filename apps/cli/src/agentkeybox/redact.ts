/**
 * Best-effort redaction of injected secrets from a child process's output.
 *
 * The real guarantee of `akb run` is that values never reach the caller's context unless the
 * command itself prints them. This filter catches the accidental case: a tool that echoes its
 * environment, a verbose HTTP client, an error message. It cannot recognise a value that the
 * command has transformed in some other way.
 *
 * Text is handled as raw bytes (latin1), so the child's output encoding does not matter and
 * non-UTF-8 output passes through unchanged.
 */

const MIN_REDACTED_LENGTH = 4;

function bytes(value: string): string {
  return Buffer.from(value, "utf8").toString("latin1");
}

/** The plain value plus the encodings that commonly appear in logs and error messages. */
function variants(secret: string): string[] {
  const raw = Buffer.from(secret, "utf8");
  const base64 = raw.toString("base64");
  const found = [
    bytes(secret),
    bytes(JSON.stringify(secret).slice(1, -1)),
    encodeURIComponent(secret),
    base64,
    base64.replace(/=+$/, ""),
    raw.toString("base64url"),
    raw.toString("hex"),
  ];
  return found.filter((text) => text.length >= MIN_REDACTED_LENGTH);
}

function advancePrefix(text: string, fallback: Uint32Array, matched: number, byte: string): number {
  while (matched > 0 && text[matched] !== byte) {
    matched = fallback[matched - 1];
  }
  return text[matched] === byte ? matched + 1 : matched;
}

/** Match proper prefixes in linear time, even for credentials with repeated bytes. */
function prefixFallback(text: string): Uint32Array {
  const fallback = new Uint32Array(text.length - 1);
  for (let i = 1; i < fallback.length; i++) {
    fallback[i] = advancePrefix(text, fallback, fallback[i - 1], text[i]);
  }
  return fallback;
}

export class Redactor {
  private readonly pattern: RegExp | undefined;
  private readonly labels = new Map<string, string>();
  private readonly prefixes: { text: string; fallback: Uint32Array }[];
  private pending = "";

  /** @param secrets environment variable name to secret value */
  constructor(secrets: Record<string, string>) {
    for (const [name, value] of Object.entries(secrets)) {
      for (const text of variants(value)) {
        if (!this.labels.has(text)) {
          this.labels.set(text, `[REDACTED:${name}]`);
        }
      }
    }
    // Longest first, so a value that contains a shorter one is replaced as a whole.
    const texts = [...this.labels.keys()].sort((a, b) => b.length - a.length);
    this.prefixes = texts.map((text) => ({ text, fallback: prefixFallback(text) }));
    this.pattern = texts.length
      ? new RegExp(texts.map((text) => text.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")).join("|"), "g")
      : undefined;
  }

  /** Feed one chunk of child output and get back what is safe to forward now. */
  write(chunk: Buffer): Buffer {
    return this.scan(this.pending + chunk.toString("latin1"), false);
  }

  /** Call once the stream has ended to release the held-back tail. */
  end(): Buffer {
    return this.scan(this.pending, true);
  }

  /** Hold only a suffix that can become a credential when the next chunk arrives. */
  private pendingLength(buffer: string): number {
    let longest = 0;
    for (const { text, fallback } of this.prefixes) {
      const maxPrefix = Math.min(buffer.length, fallback.length);
      if (maxPrefix <= longest || text.lastIndexOf(buffer[buffer.length - 1], maxPrefix - 1) < 0) {
        continue;
      }
      let matched = 0;
      for (let i = buffer.length - maxPrefix; i < buffer.length; i++) {
        matched = advancePrefix(text, fallback, matched, buffer[i]);
      }
      longest = Math.max(longest, matched);
    }
    return longest;
  }

  private scan(buffer: string, final: boolean): Buffer {
    if (!this.pattern) {
      return Buffer.from(buffer, "latin1");
    }
    // A complete match in the pending suffix can still be the prefix of a longer match.
    const limit = final ? buffer.length : buffer.length - this.pendingLength(buffer);
    let output = "";
    let cursor = 0;
    this.pattern.lastIndex = 0;
    for (let match = this.pattern.exec(buffer); match; match = this.pattern.exec(buffer)) {
      if (match.index >= limit) {
        break;
      }
      output += buffer.slice(cursor, match.index) + this.labels.get(match[0]);
      cursor = match.index + match[0].length;
    }
    if (cursor < limit) {
      output += buffer.slice(cursor, limit);
      cursor = limit;
    }
    // The tail is kept as original, unredacted text, so a label is never rescanned.
    this.pending = buffer.slice(cursor);
    return Buffer.from(output, "latin1");
  }
}
