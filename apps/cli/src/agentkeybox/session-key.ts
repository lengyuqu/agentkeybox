/** A Bitwarden session key is a base64-encoded 64-byte value. */
export function isSessionKey(key: string): boolean {
  return /^[A-Za-z0-9+/]{86}==$/.test(key);
}
