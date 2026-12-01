import { runNativeHelper } from "./native-helper";
import { requireActiveScreen, screenState } from "./screen";

jest.mock("./native-helper");

const originalPlatform = Object.getOwnPropertyDescriptor(process, "platform");

afterEach(() => {
  Object.defineProperty(process, "platform", originalPlatform);
  jest.resetAllMocks();
});

describe.each(["darwin", "win32"])("%s credential access", (platform) => {
  beforeEach(() => {
    Object.defineProperty(process, "platform", { value: platform });
  });

  it("uses the native screen probe and allows an active console", async () => {
    jest.mocked(runNativeHelper).mockResolvedValue({ status: 0, stdout: "" });

    await expect(screenState()).resolves.toBe("unlocked");
    expect(runNativeHelper).toHaveBeenCalledWith(["screen"]);
  });

  it.each([
    [4, "SCREEN_LOCKED"],
    [5, "SCREEN_STATE_UNAVAILABLE"],
    [64, "SCREEN_STATE_UNAVAILABLE"],
    [-1, "SCREEN_STATE_UNAVAILABLE"],
  ])("blocks a vault read when the screen helper exits with %s", async (status, code) => {
    jest.mocked(runNativeHelper).mockResolvedValue({ status, stdout: "" });

    await expect(screenState().then(requireActiveScreen)).rejects.toMatchObject({ code });
  });
});

it("does not invoke a desktop helper on Linux", async () => {
  Object.defineProperty(process, "platform", { value: "linux" });
  await expect(screenState()).resolves.toBe("not_applicable");
  expect(runNativeHelper).not.toHaveBeenCalled();
});
