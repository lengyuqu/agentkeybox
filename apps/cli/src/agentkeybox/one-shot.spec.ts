import { runForegroundCommand } from "./one-shot";
import { profileDirectory } from "./profile";
import { screenState } from "./screen";
import { storedSession } from "./session-store";

jest.mock("./session-store");
jest.mock("./screen", () => ({
  ...jest.requireActual("./screen"),
  screenState: jest.fn(),
}));
jest.mock("./profile", () => ({ profileDirectory: jest.fn() }));

it.each([
  ["locked", "SCREEN_LOCKED"],
  ["unavailable", "SCREEN_STATE_UNAVAILABLE"],
] as const)(
  "blocks a vault read before opening the profile when the screen is %s",
  async (state, code) => {
    jest.mocked(screenState).mockResolvedValue(state);

    await expect(runForegroundCommand("test", { operation: "get" })).rejects.toMatchObject({
      code,
    });
    await expect(runForegroundCommand("test", { operation: "status" })).resolves.toMatchObject({
      profile: "test",
      status: "locked",
    });
    expect(profileDirectory).not.toHaveBeenCalled();
    expect(storedSession).not.toHaveBeenCalled();
  },
);
