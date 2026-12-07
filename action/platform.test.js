// Platforms: which agent build each machine runs, what block mode does off
// Linux, and the arm64 apt mirror. Graviton (ECS on EC2) and GitHub's
// ubuntu-24.04-arm runners are linux/arm64; macOS runners are darwin.

"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");

const agents = require("./agents.js");
const { platformVerdict, expandPresets } = require("./index.js");

const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");

test("each Linux architecture gets its own agent build, others get none", () => {
  assert.equal(agents.assetName("legionr-bpf", "linux", "x64"), "legionr-bpf", "x86_64 keeps the original name");
  assert.equal(agents.assetName("legionr-bpf", "linux", "arm64"), "legionr-bpf-arm64");
  assert.equal(agents.assetName("legionr-fim", "linux", "arm64"), "legionr-fim-arm64");
  for (const [platform, arch] of [
    ["darwin", "arm64"],
    ["darwin", "x64"],
    ["win32", "x64"],
    ["linux", "ia32"],
    ["linux", "riscv64"],
    ["linux", "constructor"],
  ]) {
    assert.equal(agents.assetName("legionr-bpf", platform, arch), null, `${platform}/${arch}`);
  }
});

const pin = (assets) => ({ release: "v9.9.9", assets });
const serve = (body) => {
  const calls = [];
  const fetchFn = async (url) => {
    calls.push(url);
    return { ok: true, arrayBuffer: async () => body };
  };
  return { calls, fetchFn };
};

test("an arm64 machine downloads the arm64 build and checks it against the arm64 pin", async () => {
  const arm = Buffer.from("arm64 build");
  const { calls, fetchFn } = serve(arm);
  const got = await agents.fetchPinned("legionr-bpf", fetchFn, pin({ "legionr-bpf": "0".repeat(64), "legionr-bpf-arm64": sha(arm) }), "linux", "arm64");
  assert.ok(got && got.equals(arm));
  assert.deepEqual(calls, [`https://github.com/Wraith-security/legion_runner/releases/download/v9.9.9/legionr-bpf-arm64`]);
});

test("an arm64 machine never runs bytes that only match the x86_64 pin", async () => {
  const bytes = Buffer.from("x86_64 build");
  const { calls, fetchFn } = serve(bytes);
  assert.equal(await agents.fetchPinned("legionr-bpf", fetchFn, pin({ "legionr-bpf": sha(bytes) }), "linux", "arm64"), null);
  assert.equal(calls.length, 0, "nothing pinned for arm64, so nothing is fetched");
  const both = pin({ "legionr-bpf": sha(bytes), "legionr-bpf-arm64": "1".repeat(64) });
  assert.equal(await agents.fetchPinned("legionr-bpf", serve(bytes).fetchFn, both, "linux", "arm64"), null);
});

test("x86_64 still downloads the original asset name", async () => {
  const bytes = Buffer.from("x86_64 build");
  const { calls, fetchFn } = serve(bytes);
  const got = await agents.fetchPinned("legionr-fim", fetchFn, pin({ "legionr-fim": sha(bytes) }), "linux", "x64");
  assert.ok(got && got.equals(bytes));
  assert.ok(calls[0].endsWith("/v9.9.9/legionr-fim"));
});

test("no download is attempted on a platform with no build", async () => {
  const { calls, fetchFn } = serve(Buffer.from("x"));
  assert.equal(await agents.fetchPinned("legionr-bpf", fetchFn, pin({ "legionr-bpf": "0".repeat(64) }), "darwin", "arm64"), null);
  assert.equal(calls.length, 0);
});

test("block mode fails off Linux instead of passing with no firewall", () => {
  assert.equal(platformVerdict("linux", true), null);
  assert.equal(platformVerdict("linux", false), null);
  for (const p of ["darwin", "win32", "freebsd"]) {
    const v = platformVerdict(p, true);
    assert.equal(v.fail, true, p);
    assert.match(v.message, /cannot enforce block mode/);
    assert.match(v.message, /egress-policy: audit/, "says how to opt out");
  }
});

test("audit mode off Linux warns and carries on", () => {
  const v = platformVerdict("darwin", false);
  assert.equal(v.fail, false);
  assert.match(v.message, /only on Linux/);
});

test("the apt preset covers the arm64 mirror", () => {
  const { hosts } = expandPresets("apt");
  // Exact entries in the host list (an equality check, not a substring test).
  const exactly = (h) => hosts.filter((x) => x === h).length === 1;
  assert.ok(exactly("ports.ubuntu.com"), "arm64 Ubuntu (Graviton, ubuntu-24.04-arm) installs from ports.ubuntu.com");
  assert.ok(exactly("archive.ubuntu.com"));
});
