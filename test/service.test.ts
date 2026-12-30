import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { builtCliPath, renderSystemdUnit, writeServiceFile, type ServiceSpec } from "../src/server/service.js";
import { tempDir } from "./support/harness.js";

function touch(path: string): void {
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, "");
}

const moduleAt = (path: string) => pathToFileURL(path).href;

describe("service files: the CLI they run", () => {
  it("is the sibling dist/cli script when installed or built", () => {
    const pkg = tempDir("voidwire-test-pkg-");
    touch(join(pkg, "dist", "cli", "voidwire.js"));
    expect(builtCliPath("voidwire.js", moduleAt(join(pkg, "dist", "server", "service.js")))).toBe(
      join(pkg, "dist", "cli", "voidwire.js"),
    );
  });

  // `pnpm voidwire service ...` runs from src/ through tsx.
  it("is the built dist/cli script when run from source", () => {
    const repo = tempDir("voidwire-test-repo-");
    touch(join(repo, "src", "cli", "voidwire.ts"));
    touch(join(repo, "dist", "cli", "voidwire.js"));
    expect(builtCliPath("voidwire.js", moduleAt(join(repo, "src", "server", "service.ts")))).toBe(
      join(repo, "dist", "cli", "voidwire.js"),
    );
  });

  it("asks for a build instead of pointing at a script that does not exist", () => {
    const repo = tempDir("voidwire-test-repo-");
    touch(join(repo, "src", "cli", "voidwire.ts"));
    expect(() => builtCliPath("voidwire.js", moduleAt(join(repo, "src", "server", "service.ts")))).toThrow(
      /pnpm build/,
    );
  });
});

describe("service files: content", () => {
  const spec = (home: string): ServiceSpec => ({
    name: "server",
    nodePath: "/usr/bin/node",
    cliPath: "/opt/voidwire/dist/cli/voidwire.js",
    home,
    args: ["serve", "--home", home],
  });

  it("quotes a state directory with spaces in ReadWritePaths", () => {
    const unit = renderSystemdUnit(spec("/home/ta ha/.voidwire"));
    expect(unit).toContain('ReadWritePaths="/home/ta ha/.voidwire"');
  });

  it("creates the launchd log directory the plist writes to", () => {
    const home = tempDir("voidwire-test-svc-");
    const userHome = tempDir("voidwire-test-user-");
    const previous = process.env.HOME;
    process.env.HOME = userHome;
    try {
      const result = writeServiceFile({ ...spec(home), kind: "launchd" });
      expect(result.path.startsWith(userHome)).toBe(true);
      expect(existsSync(join(home, "logs"))).toBe(true);
    } finally {
      process.env.HOME = previous;
    }
  });
});
