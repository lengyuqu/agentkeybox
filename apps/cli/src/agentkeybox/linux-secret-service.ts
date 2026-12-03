import { execFile } from "node:child_process";
import { accessSync, constants } from "node:fs";

import { AkbError } from "./protocol";

/**
 * Linux keeps the session key in the Secret Service (gnome-keyring, KWallet, KeePassXC and
 * others speak it), the counterpart of the macOS Keychain and the Windows Credential Manager.
 * The `secret-tool` command from libsecret is the stable way to reach it without linking a
 * native library into the CLI. On headless hosts without Secret Service, session-store
 * explicitly falls back to a private file and reports the weaker storage in status.
 */

const SERVICE = "dev.agentkeybox.session.v1";
export const LOCKED_USE_SERVICE = "dev.agentkeybox.locked-use.v1";

/** A D-Bus session and `secret-tool` are both needed to reach a keyring. */
export function secretServiceAvailable(): boolean {
  if (process.platform !== "linux") {
    return false;
  }
  // The keyring is reached over the session bus. Without an address there is no bus to use,
  // which is the normal situation on a headless host.
  if (!process.env.DBUS_SESSION_BUS_ADDRESS) {
    return false;
  }
  return commandExists("secret-tool");
}

function commandExists(name: string): boolean {
  const dirs = (process.env.PATH ?? "").split(":");
  for (const dir of dirs) {
    if (!dir) {
      continue;
    }
    try {
      accessSync(`${dir}/${name}`, constants.X_OK);
      return true;
    } catch {
      // Keep looking.
    }
  }
  return false;
}

function run(
  args: string[],
  input?: string,
): Promise<{ status: number; stdout: string; hasStderr: boolean }> {
  return new Promise((resolve) => {
    // secret-tool needs the D-Bus session address to reach the keyring, and nothing else:
    // in particular no BW_SESSION or other AKB state.
    const env: NodeJS.ProcessEnv = {};
    for (const name of ["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "HOME", "PATH"]) {
      if (process.env[name] !== undefined) {
        env[name] = process.env[name];
      }
    }
    const child = execFile(
      "secret-tool",
      args,
      { env, maxBuffer: 4096, timeout: 5000 },
      (error, stdout, stderr) => {
        const status = error
          ? !error.killed && !error.signal && typeof error.code === "number"
            ? error.code
            : -1
          : 0;
        // Never retain or forward tool diagnostics, which may contain sensitive details.
        resolve({ status, stdout: status === 0 ? stdout : "", hasStderr: stderr.length > 0 });
      },
    );
    child.stdin?.on("error", () => {});
    child.stdin?.end(input);
  });
}

/**
 * Read, save or remove one secret. The value travels over the tool's stdin and stdout,
 * never on a command line. A missing item is `undefined`, not an error.
 */
export async function secretServiceItem(
  service: string,
  account: string,
  operation: "read" | "save" | "remove",
  secret?: string,
  label?: string,
  failure: () => AkbError = unavailable,
): Promise<string | undefined> {
  const base = ["service", service, "account", account];
  if (operation === "save") {
    const { status } = await run(
      ["store", "--label", label ?? `AgentKeybox ${service} ${account}`, ...base],
      secret,
    );
    if (status !== 0) {
      throw failure();
    }
    return undefined;
  }
  if (operation === "remove") {
    const { status, hasStderr } = await run(["clear", ...base]);
    // libsecret's secret_tool_action_clear returns 1 both for no match and GError,
    // but every GError is printed to stderr. Do not parse localized diagnostics:
    // only a normal exit 1 with no diagnostic is the documented no-match path.
    // Killed/signaled/spawn-failed processes are status -1 and never count as absent.
    if (status !== 0 && !(status === 1 && !hasStderr)) {
      throw failure();
    }
    return undefined;
  }
  const { status, stdout, hasStderr } = await run(["lookup", ...base]);
  if (status === 1 && !hasStderr) {
    // secret-tool reports "no such item" with exit status 1.
    return undefined;
  }
  if (status !== 0) {
    throw failure();
  }
  return stdout;
}

/** Read, save or remove the session key for a profile. */
export async function secretServiceSession(
  account: string,
  operation: "read" | "save" | "remove",
  key?: string,
): Promise<string | undefined> {
  return secretServiceItem(SERVICE, account, operation, key, `AgentKeybox session ${account}`);
}

function unavailable(): AkbError {
  return new AkbError(
    "CREDENTIAL_STORE_UNAVAILABLE",
    "AKB could not access its session in the Secret Service.",
    4,
  );
}
