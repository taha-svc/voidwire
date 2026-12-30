import { describe, expect, it } from "vitest";
import { validateTarget } from "../src/server/config.js";

describe("target policy: cloud metadata services", () => {
  // Inside the private ranges the policy otherwise allows.
  it.each([
    ["100.100.100.200", "Alibaba Cloud metadata (in 100.64.0.0/10)"],
    ["fd00:ec2::254", "AWS IMDS over IPv6 (in fd00::/8)"],
    ["fd00:ec2:0:0:0:0:0:254", "the same, uncompressed"],
    ["FD00:EC2::254", "the same, upper case"],
    ["fd00:0ec2::0254", "the same, with leading zeros"],
  ])("rejects %s (%s)", (host) => {
    expect(validateTarget(host, 80)).toMatch(/metadata/);
  });

  it.each(["100.64.0.1", "100.100.100.201", "fd00::1", "fd00:ec2::253", "10.0.0.5", "127.0.0.1", "::1"])(
    "still allows %s",
    (host) => {
      expect(validateTarget(host, 80)).toBeNull();
    },
  );
});
