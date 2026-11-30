import { readFileSync } from "node:fs";
import { resolve } from "node:path";

// Guard the source identity chain without making a release or accessing the network.
const workflow = readFileSync(
  resolve(__dirname, "../../../../.github/workflows/agentkeybox-release.yml"),
  "utf8",
);
const jobs = workflow.split(/^ {2}(?=[a-z][a-z-]*:\s*$)/m).slice(1);
function job(name: string): string {
  const block = jobs.find((entry) => entry.startsWith(`${name}:`));
  if (!block) {
    throw new Error(`Missing release job: ${name}`);
  }
  return block;
}

describe("release source identity", () => {
  it("resolves the requested tag rather than the workflow dispatch branch", () => {
    expect(job("prepare")).toContain(
      "uses: actions/checkout@v4\n        with:\n          ref: refs/tags/${{ env.RELEASE_TAG }}",
    );
    expect(job("prepare")).toContain("commit: ${{ steps.source.outputs.commit }}");
    expect(job("prepare")).toContain("commit=$(git rev-parse HEAD)");
  });

  it.each(["build-windows", "build-macos", "finalize"])(
    "%s uses the same immutable source commit",
    (name) => {
      expect(job(name)).toContain(
        "uses: actions/checkout@v4\n        with:\n          ref: ${{ needs.prepare.outputs.commit }}",
      );
    },
  );
});
