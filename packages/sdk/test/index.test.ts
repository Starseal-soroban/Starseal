import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CONTEXT, VERSION } from "../src/index.js";

describe("@starseal/sdk", () => {
  it("uses the nido-mldsa-v1 context string", () => {
    expect(CONTEXT).toBeInstanceOf(Uint8Array);
    expect(Buffer.from(CONTEXT).toString("hex")).toBe("6e69646f2d6d6c6473612d7631");
    expect(new TextDecoder().decode(CONTEXT)).toBe("nido-mldsa-v1");
  });

  it("matches the context the verifier contract checks", () => {
    const contract = readFileSync(
      new URL("../../../contracts/mldsa-verifier/src/lib.rs", import.meta.url),
      "utf8",
    );
    const match = contract.match(/pub const CONTEXT: &\[u8\] = b"([^"]+)";/);
    expect(match?.[1]).toBe(new TextDecoder().decode(CONTEXT));
  });

  it("reports the package version", () => {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
    expect(VERSION).toBe(pkg.version);
  });
});
