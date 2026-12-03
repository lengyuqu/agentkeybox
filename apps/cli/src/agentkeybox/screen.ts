import { linuxScreenState } from "./linux-logind";
import { runNativeHelper } from "./native-helper";
import { AkbError } from "./protocol";

export type ScreenState = "unlocked" | "locked" | "unavailable" | "not_applicable";

export async function screenState(): Promise<ScreenState> {
  if (process.platform === "linux") {
    return linuxScreenState();
  }
  if (process.platform !== "darwin" && process.platform !== "win32") {
    return "not_applicable";
  }
  const { status } = await runNativeHelper(["screen"]);
  return status === 0 ? "unlocked" : status === 4 ? "locked" : "unavailable";
}

export function requireActiveScreen(state: ScreenState): void {
  if (state === "locked") {
    throw new AkbError("SCREEN_LOCKED", "Unlock the desktop session to use AgentKeybox.", 4);
  }
  if (state === "unavailable") {
    throw new AkbError(
      "SCREEN_STATE_UNAVAILABLE",
      "AgentKeybox could not verify an active desktop session.",
      4,
    );
  }
}
