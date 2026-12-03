import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { AkbError } from "./protocol";

export function validateProfile(profile: string) {
  if (profile !== profile.trim() || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(profile)) {
    throw new AkbError("INVALID_PROFILE", "Profile must contain only letters, digits, - or _.", 2);
  }
  if (process.platform === "win32" && /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i.test(profile)) {
    throw new AkbError("INVALID_PROFILE", "This profile name is reserved on Windows.", 2);
  }
}

/** Resolve (and create) the private directory used by foreground commands. */
export function profileDirectory(profile: string) {
  validateProfile(profile);
  const windows = process.platform === "win32";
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
