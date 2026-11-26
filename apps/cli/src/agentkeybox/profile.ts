import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { AkbError } from "./protocol";

/**
 * Resolve (and create) the private directory that holds one profile. Every command runs in
 * its own process and opens this directory directly: there is no resident service and no
 * socket between the CLI and the vault.
 */
export function profileDirectory(profile: string) {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(profile)) {
    throw new AkbError("INVALID_PROFILE", "Profile must contain only letters, digits, - or _.", 2);
  }
  const windows = process.platform === "win32";
  if (windows && /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i.test(profile)) {
    throw new AkbError("INVALID_PROFILE", "This profile name is reserved on Windows.", 2);
  }
  const root = path.resolve(process.env.AKB_HOME || path.join(os.homedir(), ".agentkeybox"));
  const dir = path.join(root, "profiles", profile);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(dir);
  if (!stat.isDirectory() || stat.isSymbolicLink() || (!windows && stat.uid !== process.getuid())) {
    throw new AkbError(
      "UNSAFE_DIRECTORY",
      "Profile directory must be owned by the current user.",
      7,
    );
  }
  if (windows) {
    // The command runner checks Windows ownership and permissions using the native helper.
    return dir;
  }
  fs.chmodSync(dir, 0o700);
  return fs.realpathSync(dir);
}
