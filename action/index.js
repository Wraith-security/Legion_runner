// Legion Harden Runner: GitHub Action (main + post), dependency-free.
//
// main():  starts an egress monitor, optionally enforces a default-deny egress
//          allowlist (block mode), and emits a "job started" event.
// post():  stops the monitor and prints every outbound connection observed
//          during the run as a markdown table in the job summary (and streams
//          a "job finished" event to the Legion link).
//
// Uses only Node built-ins + the Actions workflow-command protocol, so there is
// nothing to vendor and the whole thing is auditable at a glance.

"use strict";

const { spawn, execFileSync } = require("node:child_process");
const dns = require("node:dns").promises;
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const cache = require("./cache.js");
const ebpf = require("./ebpf.js");
const firewall = require("./firewall.js");
const warden = require("./warden.js");
const crypto = require("node:crypto");

// Tags this run's daemons (see warden.daemonPattern) so teardown never kills
// another Legion job's forwarder or agent on a shared host.
let RUN_TOKEN = "";
const runTag = () => `legion-run=${RUN_TOKEN}`;
const fim = require("./fim.js");
const repos = require("./repos.js");

// GitHub + Actions endpoints a job almost always needs. Kept in sync with
// legionr-core's harden::GITHUB_EGRESS.
// GitHub's documented runner communication hosts (docs: "Communication between
// self-hosted runners and GitHub", data/reusables/actions/
// runner-essential-communications.md). `actions.githubusercontent.com` matches
// every subdomain (the forwarder allows by suffix), which covers GitHub's
// `*.actions.githubusercontent.com` (broker, pipelines, OIDC tokens, run
// services). `*.blob.core.windows.net` is NOT included: it would allow any Azure
// Storage account, an attacker's too. Jobs that upload artifacts or caches in
// block mode add it themselves, knowing that.
const GITHUB_EGRESS = [
  "github.com",
  "api.github.com",
  "codeload.github.com",
  "actions.githubusercontent.com",
  "results-receiver.actions.githubusercontent.com",
  "actions-results-receiver-production.githubapp.com",
  "objects.githubusercontent.com",
  "objects-origin.githubusercontent.com",
  "github-releases.githubusercontent.com",
  "github-registry-files.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "pkg-containers.githubusercontent.com",
  "ghcr.io",
];

// Curated per-ecosystem egress allowlists so block mode "just works" for common
// toolchains without hand-listing endpoints. Opt in via `allowed-presets`.
const ECOSYSTEM_PRESETS = {
  npm: ["registry.npmjs.org"],
  yarn: ["registry.yarnpkg.com", "registry.npmjs.org"],
  pnpm: ["registry.npmjs.org"],
  pip: ["pypi.org", "files.pythonhosted.org"],
  pypi: ["pypi.org", "files.pythonhosted.org"],
  cargo: ["crates.io", "static.crates.io", "index.crates.io", "static.rust-lang.org"],
  rust: ["crates.io", "static.crates.io", "index.crates.io", "static.rust-lang.org", "sh.rustup.rs"],
  go: ["proxy.golang.org", "sum.golang.org", "storage.googleapis.com"],
  maven: ["repo.maven.apache.org", "repo1.maven.org"],
  gradle: ["services.gradle.org", "plugins.gradle.org", "repo.maven.apache.org", "repo1.maven.org"],
  nuget: ["api.nuget.org", "www.nuget.org"],
  // ports.ubuntu.com serves every non-x86 architecture (arm64 runners, Graviton).
  apt: ["azure.archive.ubuntu.com", "archive.ubuntu.com", "security.ubuntu.com", "ports.ubuntu.com", "esm.ubuntu.com", "ppa.launchpadcontent.net"],
  debian: ["deb.debian.org", "security.debian.org"],
  docker: ["registry-1.docker.io", "auth.docker.io", "index.docker.io", "production.cloudflare.docker.com"],
};

/// Expand a comma/space-separated list of ecosystem preset names into hosts.
/// Unknown names are returned separately so the caller can warn. Pure (tested).
function expandPresets(raw, presets = ECOSYSTEM_PRESETS) {
  const names = (raw || "")
    .split(/[\s,]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const hosts = new Set();
  const unknown = [];
  for (const n of names) {
    if (presets[n]) presets[n].forEach((h) => hosts.add(h));
    else if (!unknown.includes(n)) unknown.push(n);
  }
  return { hosts: [...hosts], unknown };
}

// ── Evidence: root-only when the action has privilege ───────────────────────
// Logs, the state file, DNS backups, the FIM baseline and the agent binaries
// live in a root-owned 0700 directory, written by root processes. A job step
// cannot erase its own connections, pre-hash its own tampering, swap a binary
// before it runs as root, or point the teardown at a file of its choosing.
// Without privilege (no root, no sudo) the action falls back to the temp dir
// and says so in the summary.
const EVIDENCE_DIR = "/run/legion";
const TMP_STATE_FILE = path.join(os.tmpdir(), "legion-harden-state.json");
let EVIDENCE = { dir: os.tmpdir(), protected: false };

function evidencePath(name) {
  return EVIDENCE.protected ? path.join(EVIDENCE.dir, name) : path.join(os.tmpdir(), `legion-${name}`);
}
function stateFile() {
  return EVIDENCE.protected ? path.join(EVIDENCE.dir, "state.json") : TMP_STATE_FILE;
}

/// Create the root-only evidence directory. Returns true when protected.
function setupEvidence() {
  try {
    sudo(["rm", "-rf", EVIDENCE_DIR]);
    sudo(["install", "-d", "-m", "0700", "-o", "root", "-g", "root", EVIDENCE_DIR]);
    sudo(["install", "-d", "-m", "0755", "-o", "root", "-g", "root", path.join(EVIDENCE_DIR, "bin")]);
    EVIDENCE = { dir: EVIDENCE_DIR, protected: true };
  } catch {
    EVIDENCE = { dir: os.tmpdir(), protected: false };
  }
  return EVIDENCE.protected;
}

/// A path in this run's private 0700 temp directory. Fixed names in the shared
/// /tmp collide with files another user (or an earlier step) left there, and a
/// predictable name is a place to plant content that root later copies.
let _privTmp = null;
function privateTmp(name) {
  if (!_privTmp) _privTmp = fs.mkdtempSync(path.join(os.tmpdir(), "legion-run-"));
  return path.join(_privTmp, name);
}

/// Install `data` as `dest` owned by root with `mode`. The bytes go through a
/// private temp file: sudo cannot be fed stdin here, because Ubuntu's sudoers
/// sets `use_pty`, which puts a pty in front of it (/dev/stdin then fails).
function installAsRoot(data, dest, mode) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "legion-"));
  const tmp = path.join(dir, "f");
  try {
    fs.writeFileSync(tmp, data, { mode: 0o600 });
    sudo(["install", "-m", mode, "-o", "root", "-g", "root", tmp, dest]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/// Write an evidence file (root-owned 0600 when protected).
function writeEvidence(file, data) {
  if (!EVIDENCE.protected) {
    fs.writeFileSync(file, data);
    return;
  }
  installAsRoot(data, file, "0600");
}

/// Read an evidence file as text ("" when unreadable).
function readEvidence(file) {
  try {
    if (!EVIDENCE.protected || IS_ROOT) return fs.readFileSync(file, "utf8");
    return execFileSync("sudo", ["-n", CAT, file], { stdio: ["ignore", "pipe", "ignore"] }).toString();
  } catch {
    return "";
  }
}

/// Install a verified agent binary root-owned into the evidence dir.
function installAgent(buf, name) {
  const dest = path.join(EVIDENCE.dir, "bin", name);
  installAsRoot(buf, dest, "0755");
  return dest;
}

const CAT = fs.existsSync("/usr/bin/cat") ? "/usr/bin/cat" : "/bin/cat";
const DMESG = fs.existsSync("/usr/bin/dmesg") ? "/usr/bin/dmesg" : "/bin/dmesg";

// ── Actions helpers (workflow-command protocol, no toolkit) ─────────────────
function input(name, def = "") {
  const v = process.env[`INPUT_${name.toUpperCase()}`];
  return (v === undefined ? def : v).trim();
}
function boolInput(name, def = false) {
  const v = input(name, def ? "true" : "false").toLowerCase();
  return v === "true" || v === "1" || v === "yes";
}
function info(msg) {
  process.stdout.write(`${msg}\n`);
}
function warn(msg) {
  process.stdout.write(`::warning::${msg}\n`);
}
function setFailed(msg) {
  process.stdout.write(`::error::${msg}\n`);
  process.exitCode = 1;
}
/// Pure: what to do on `platform`. null = run. Otherwise { fail, message }:
/// the action enforces only on Linux (iptables, /proc, eBPF). Block mode on any
/// other platform fails the step, because a job that asked for default-deny
/// egress and silently ran without it would read as protected. Audit mode,
/// which only observes, warns and carries on.
function platformVerdict(platform, block) {
  if (platform === "linux") return null;
  return block
    ? {
        fail: true,
        message: `Legion Runner cannot enforce block mode on ${platform}: it needs Linux (iptables, /proc). Run this job on a Linux runner, or set egress-policy: audit to only observe.`,
      }
    : { fail: false, message: `Legion Runner observes only on Linux; skipping on ${platform}` };
}

function saveState(name, value) {
  const f = process.env.GITHUB_STATE;
  if (f) fs.appendFileSync(f, `${name}=${value}\n`);
}
function summary(md) {
  const f = process.env.GITHUB_STEP_SUMMARY;
  if (f) fs.appendFileSync(f, md + "\n");
  else info(md);
}
const IS_ROOT = typeof process.getuid === "function" && process.getuid() === 0;
let _hasSudo = null;
function hasSudo() {
  if (_hasSudo === null) {
    try {
      execFileSync("sh", ["-c", "command -v sudo"], { stdio: "ignore" });
      _hasSudo = true;
    } catch {
      _hasSudo = false;
    }
  }
  return _hasSudo;
}
// Run a privileged command: directly when root (e.g. inside a container),
// via `sudo -n` when non-root, otherwise throw so callers can degrade.
function sudo(args) {
  if (IS_ROOT) {
    return execFileSync(args[0], args.slice(1), { stdio: ["ignore", "ignore", "pipe"] });
  }
  if (hasSudo()) {
    return execFileSync("sudo", ["-n", ...args], { stdio: ["ignore", "ignore", "pipe"] });
  }
  throw new Error("no privilege (need root or sudo)");
}
// Privileged command capturing stdout (best-effort; "" on failure).
function sudoOut(args) {
  try {
    const argv = IS_ROOT ? args : hasSudo() ? ["-n", ...args] : null;
    if (!argv) return "";
    const bin = IS_ROOT ? args[0] : "sudo";
    const real = IS_ROOT ? args.slice(1) : argv;
    return execFileSync(bin, real, { stdio: ["ignore", "pipe", "ignore"] }).toString();
  } catch {
    return "";
  }
}
// Privileged detached spawn, with an error handler so a missing binary can
// never crash the action.
function spawnPrivileged(cmd, argv, opts) {
  let child;
  if (IS_ROOT) child = spawn(cmd, argv, opts);
  else if (hasSudo()) child = spawn("sudo", ["-n", cmd, ...argv], opts);
  else throw new Error("no privilege (need root or sudo)");
  child.on("error", () => {});
  return child;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Normalize IPv4-mapped IPv6 (::ffff:1.2.3.4) to plain IPv4 so the two forms
// dedupe into one destination.
// Canonicalize an IPv6 string to its RFC 5952 form (lowercase, no leading
// zeros, longest zero-run compressed to "::"). This is the form the eBPF agent
// (Rust `Ipv6Addr`) prints, so canonicalizing here lets the DNS-capture map
// (which the forwarder logs in EXPANDED form) match the captured connect IP.
// Returns null if the input isn't a parseable IPv6 address.
function canonicalizeV6(s) {
  let head, tail;
  const dbl = s.indexOf("::");
  if (dbl !== -1) {
    head = s.slice(0, dbl).split(":").filter(Boolean);
    tail = s.slice(dbl + 2).split(":").filter(Boolean);
  } else {
    head = s.split(":");
    tail = [];
  }
  const missing = 8 - head.length - tail.length;
  if (dbl === -1 ? head.length !== 8 : missing < 1) return null;
  const groups = dbl !== -1 ? [...head, ...Array(missing).fill("0"), ...tail] : head;
  const nums = groups.map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN));
  if (nums.length !== 8 || nums.some((n) => Number.isNaN(n))) return null;
  const hex = nums.map((n) => n.toString(16));
  // Longest run of >=2 zero groups (leftmost on a tie) becomes "::".
  let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (nums[i] === 0) {
      if (curStart === -1) curStart = i;
      if (++curLen > bestLen) { bestLen = curLen; bestStart = curStart; }
    } else { curStart = -1; curLen = 0; }
  }
  if (bestLen < 2) return hex.join(":");
  return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLen).join(":")}`;
}

function normalizeIp(ip) {
  if (!ip) return ip;
  const low = ip.toLowerCase().replace(/^\[|\]$/g, "");
  // Compressed IPv4-mapped IPv6: ::ffff:1.2.3.4 -> 1.2.3.4
  if (low.startsWith("::ffff:") && low.includes(".")) return ip.replace(/^\[|\]$/g, "").slice(7);
  // Expanded IPv4-mapped IPv6 (0:0:0:0:0:ffff:HHHH:HHHH), as /proc or the eBPF
  // agent can emit it. Collapse the trailing two hextets to dotted IPv4.
  const m = low.match(/^(?:0{1,4}:){5}ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (m) {
    const hi = parseInt(m[1], 16);
    const lo = parseInt(m[2], 16);
    return [hi >> 8, hi & 0xff, lo >> 8, lo & 0xff].join(".");
  }
  // Any other IPv6: fold to the canonical compressed form so the DNS-capture
  // map (expanded) and the eBPF/proc capture (compressed) key the same way.
  if (low.includes(":")) return canonicalizeV6(low) || ip;
  return ip;
}

// ── Endpoint parsing / resolution ───────────────────────────────────────────
function parseEndpoints(raw) {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((e) => {
      const m = e.match(/^\[?([^\]]+?)\]?(?::(\d+))?$/);
      return m ? { host: m[1], port: m[2] || null } : { host: e, port: null };
    });
}

async function resolveAll(hosts) {
  const ipToHost = {};
  const hostsByIp = {};
  const v4 = new Set();
  const v6 = new Set();
  const unresolved = [];
  for (const h of hosts) {
    try {
      const recs = await dns.lookup(h, { all: true });
      for (const r of recs) {
        ipToHost[r.address] = h;
        (hostsByIp[r.address] = hostsByIp[r.address] || []).push(h);
        (r.family === 6 ? v6 : v4).add(r.address);
      }
    } catch {
      // Benign and expected for wildcard parents (e.g. blob.core.windows.net,
      // actions.githubusercontent.com) that have no A record of their own, only
      // their subdomains resolve. Connections are still observed via PTR /
      // dns-capture, and block mode opens IPs just-in-time as names resolve. Note
      // it as plain info, not a ::warning:: annotation (which is just CI noise).
      unresolved.push(h);
    }
  }
  if (unresolved.length) {
    info(`Allowlist entries with no A/AAAA record at startup (skipped, observed via PTR/dns-capture): ${unresolved.join(", ")}`);
  }
  return { ipToHost, hostsByIp, v4: [...v4], v6: [...v6] };
}

// ── Policy baseline (learn → enforce) ───────────────────────────────────────

/// Read a committed allowlist file into { host, port } entries (a `host:port`
/// line keeps its port). Missing file: empty list.
function readPolicyEntries(p) {
  try {
    return parseEndpoints(
      fs
        .readFileSync(p, "utf8")
        .split("\n")
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith("#"))
        .map((l) => l.split(/\s+/)[0])
        .join("\n"),
    );
  } catch {
    return [];
  }
}

/// Read a committed allowlist file into a list of hosts (comments/blank/port
/// stripped). Missing file → empty list.
function readPolicyFile(p) {
  try {
    return fs
      .readFileSync(p, "utf8")
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"))
      .map((l) => l.split(/\s+/)[0].replace(/:\d+$/, ""))
      .filter(Boolean);
  } catch {
    return [];
  }
}

/// Write the learned allowlist back to the policy file (sorted, deduped).
function writePolicyFile(p, hosts) {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  const body =
    "# Legion Runner: learned egress allowlist.\n" +
    "# Commit this file, then set egress-policy: block to deny everything else.\n" +
    "# Regenerate by running an audit job with learn: true.\n" +
    hosts.join("\n") +
    "\n";
  fs.writeFileSync(p, body);
}

/// The set of destinations observed this run (domain when known, else IP).
function baselineFrom(rows) {
  return [...new Set(rows.map(([dest, g]) => g.host || dest).filter(Boolean))].sort();
}

// ── Cross-run baseline persistence (Actions cache) ──────────────────────────
// Lets a consumer learn in audit and enforce in block with zero extra files or
// workflows: the baseline rides in the Actions cache, inside the action.
function cacheKeys() {
  const ref = (process.env.GITHUB_REF_NAME || "default").replace(/[^A-Za-z0-9._-]/g, "-");
  const base = `legion-egress-${ref}`;
  const runId = process.env.GITHUB_RUN_ID || "0";
  const attempt = process.env.GITHUB_RUN_ATTEMPT || "1";
  return {
    saveKey: `${base}-${runId}-${attempt}`,
    primary: `${base}-current`,
    restoreKeys: [`${base}-`, "legion-egress-"],
  };
}

async function cacheRestoreDomains() {
  try {
    const { primary, restoreKeys } = cacheKeys();
    const txt = await cache.restore(primary, restoreKeys);
    if (!txt) return [];
    return txt
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"));
  } catch {
    return [];
  }
}

async function cacheSaveDomains(domains) {
  try {
    if (!domains.length) return;
    const { saveKey } = cacheKeys();
    await cache.save(saveKey, domains.join("\n") + "\n");
  } catch {
    /* best-effort */
  }
}

// ── eBPF capture (preferred) ────────────────────────────────────────────────
// Socket-layer connection capture that can't be bypassed by nss-resolve. Writes
// "LEGIONC ip port pid comm" lines to its log. Falls back silently when eBPF is
// unavailable (the /proc sampler still runs).
async function startEbpf(connectLog, bin) {
  const out = { active: false, log: connectLog };
  if (!bin) return out;
  const errLog = evidencePath("ebpf.err");
  try {
    writeEvidence(connectLog, "");
    writeEvidence(errLog, "");
    // Root opens both logs (inside the root-only evidence dir when protected),
    // so the job cannot rewrite the connection record. stderr is kept: loading
    // eBPF can fail for real reasons (no BTF, no CAP_BPF, old kernel) and the
    // agent prints why.
    const child = spawnPrivileged(process.execPath, [path.join(__dirname, "launch.js"), bin, connectLog, errLog, runTag()], {
      detached: true,
      stdio: "ignore",
    });
    out.pid = child.pid;
    child.unref();
    // The agent loads + attaches the tracepoint and opens the ring buffer at
    // startup and fails fast, so verify it is still alive before claiming
    // capture is active. Previously `active` was set unconditionally, so a
    // crash-on-load still reported "eBPF capture active" and produced nothing.
    await sleep(500);
    let alive = true;
    try {
      process.kill(child.pid, 0);
    } catch {
      alive = false;
    }
    if (!alive) {
      const reason =
        (readEvidence(errLog).trim().split("\n").pop() || "agent exited on startup").slice(0, 300);
      const btf = ebpf.hasBtf() ? "" : "; this kernel has no BTF (/sys/kernel/btf/vmlinux)";
      warn(`eBPF agent failed to start (${reason}${btf}); using the /proc sampler`);
      return out; // active stays false, the sampler covers capture
    }
    out.active = true;
    info("   eBPF capture active (legionr-bpf: tracepoints on connect, sendto and sendmsg)");
  } catch (e) {
    warn(`eBPF capture unavailable (${e.message}); using the /proc sampler`);
  }
  return out;
}

// ── Egress monitor ──────────────────────────────────────────────────────────
function startMonitor(logFile, intervalSec) {
  // Detached Node sampler (action/monitor.js): prefers `ss`, falls back to
  // /proc/net so it needs no iproute2. Outlives main() to watch the whole job.
  const monitor = path.join(__dirname, "monitor.js");
  const argv = [monitor, logFile, String(intervalSec), runTag()];
  const opts = { detached: true, stdio: "ignore" };
  // Root writes the sample log inside the root-only evidence dir.
  const child = EVIDENCE.protected ? spawnPrivileged(process.execPath, argv, opts) : spawn(process.execPath, argv, opts);
  child.on("error", () => {});
  child.unref();
  return child.pid;
}

// ── Block-mode firewall (see firewall.js) ──────────────────────────────────
const { egressBlockRules, egressUnblockRules } = firewall;
const privExec = (argv) => sudo(argv);
const privList = (bin, chain) => sudoOut([bin, "-S", chain]);

/// Every non-loopback nameserver the host is configured with, per family.
function upstreamResolvers() {
  const v4 = new Set();
  const v6 = new Set();
  for (const f of ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"]) {
    try {
      for (const line of fs.readFileSync(f, "utf8").split("\n")) {
        const m = line.trim().match(/^nameserver\s+(\S+)/);
        if (!m) continue;
        const ip = m[1].replace(/%.*$/, "");
        if (ip.startsWith("127.") || ip === "::1") continue;
        (ip.includes(":") ? v6 : v4).add(ip);
      }
    } catch {
      /* file absent */
    }
  }
  return { v4: [...v4], v6: [...v6] };
}

/// Pure: the default-route interface from /proc/net/route text ("" if none).
function defaultIfaceFromRoute(text) {
  for (const line of (text || "").split("\n").slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length > 7 && f[1] === "00000000" && f[7] === "00000000") return f[0];
  }
  return "";
}

/// The interface the default route leaves through ("" when unknown).
function defaultIface() {
  try {
    const iface = defaultIfaceFromRoute(fs.readFileSync("/proc/net/route", "utf8"));
    if (iface) return iface;
  } catch {
    /* fall back to ip(8) */
  }
  try {
    const out = execFileSync("ip", ["-o", "route", "show", "default"], {
      stdio: ["ignore", "pipe", "ignore"],
    }).toString();
    const m = out.match(/\bdev\s+(\S+)/);
    return m ? m[1] : "";
  } catch {
    return "";
  }
}

/// The IPv4 address of the Docker bridge ("" when there is no docker0).
/// os.networkInterfaces() (libuv) lists only interfaces that are up AND
/// running, and docker0 has no carrier until a container starts, so it is
/// usually missing there; `ip` reports the address whatever the link state.
function dockerBridgeIp(ifaces = os.networkInterfaces(), ipAddrText = null) {
  const a = (ifaces.docker0 || []).find((x) => (x.family === "IPv4" || x.family === 4) && !x.internal);
  if (a) return a.address;
  let text = ipAddrText;
  if (text === null) {
    try {
      text = execFileSync("ip", ["-4", "-o", "addr", "show", "dev", "docker0"], {
        stdio: ["ignore", "pipe", "ignore"],
      }).toString();
    } catch {
      text = "";
    }
  }
  const m = (text || "").match(/\binet (\d+\.\d+\.\d+\.\d+)\//);
  return m ? m[1] : "";
}

/// uid of a system user, or null.
function uidOf(user) {
  try {
    const v = execFileSync("id", ["-u", user], { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
    return /^\d+$/.test(v) ? v : null;
  } catch {
    return null;
  }
}

function applyEgressBlock(ipv4, ipv6, portsByIp = null) {
  const r = upstreamResolvers();
  const resolvedUid = uidOf("systemd-resolve");
  const plan = {
    v4: ipv4,
    v6: ipv6,
    // systemd-resolved talks to the upstream itself; with DNS capture its
    // queries are redirected to the forwarder anyway (nat happens first).
    dnsUids: resolvedUid ? [resolvedUid] : [],
    resolvers4: r.v4,
    resolvers6: r.v6,
    extIface: defaultIface(),
    portsByIp,
  };
  firewall.applyAll(privExec, plan);
  return plan;
}

/// Remove every Legion chain, jump and redirect. Best-effort, idempotent.
function removeEgressBlock() {
  firewall.removeAll((argv) => {
    try {
      sudo(argv);
    } catch {
      /* already gone */
    }
  }, privList);
}

/// Parse denied destinations from kernel-log lines our LOG rule emitted.
/// Pure (testable): returns unique "ip:port" strings.
function parseDeniedLog(text) {
  const out = new Set();
  for (const line of (text || "").split("\n")) {
    if (!line.includes("LEGION-DENY")) continue;
    const dst = line.match(/\bDST=([0-9a-fA-F:.]+)/);
    const dpt = line.match(/\bDPT=(\d+)/);
    if (dst) out.add(`${normalizeIp(dst[1])}:${dpt ? dpt[1] : "?"}`);
  }
  return [...out];
}

/// Read the kernel log (best-effort, needs privilege) and return denied peers.
function readDeniedDestinations() {
  for (const cmd of [[DMESG], ["journalctl", "-k", "--no-pager", "-n", "2000"]]) {
    try {
      const out = sudoOut(cmd);
      if (out) {
        const denied = parseDeniedLog(out);
        if (denied.length) return denied;
      }
    } catch {
      /* try next source */
    }
  }
  return [];
}

/// Pure: the sudoers rule that revokes sudo for `user` while keeping the
/// read-only commands the post step needs (exact paths and arguments, so they
/// cannot be bent into anything else). Written to a file that sorts after the
/// runner image's own grant, because in sudoers the LAST matching rule wins.
function sudoersRule(user, readFiles, extraCommands = []) {
  if (!/^[a-z_][a-z0-9_-]*\$?$/.test(user)) throw new Error(`unexpected user name ${JSON.stringify(user)}`);
  const allowed = [...readFiles.map((f) => `${CAT} ${f}`), ...extraCommands];
  // Absolute command, plain arguments, optionally `""` (= no arguments). No
  // wildcards, commas, colons or `..`, so a rule can never widen.
  // Only these binaries: cat, dmesg, and agents in the root-only evidence dir.
  // A shell or an option (`-c`, `--`) would turn a read into anything at all.
  const safe = /^\/[A-Za-z0-9_./-]+( [A-Za-z0-9_./][A-Za-z0-9_./-]*)*( "")?$/;
  const binaries = [CAT, DMESG];
  for (const c of allowed) {
    const bin = c.split(" ")[0];
    const okBin = binaries.includes(bin) || bin.startsWith(`${EVIDENCE_DIR}/bin/`);
    if (!safe.test(c) || c.includes("..") || !okBin) {
      throw new Error(`refusing to grant an unsafe sudo command: ${c}`);
    }
  }
  let rule = `${user} ALL=(ALL) !ALL\n`;
  if (allowed.length) rule += `${user} ALL=(root) NOPASSWD: ${allowed.join(", ")}\n`;
  return rule;
}

/// Find the Runner.Worker process that owns this job (null if not found).
function findWorkerPid(start = process.ppid) {
  let pid = start;
  for (let i = 0; i < 8 && pid > 1; i++) {
    try {
      const comm = fs.readFileSync(`/proc/${pid}/comm`, "utf8").trim();
      if (comm === "Runner.Worker") return pid;
      const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
      pid = parseInt(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[1], 10);
    } catch {
      return null;
    }
  }
  return null;
}

/// Start the root warden (teardown on Runner.Worker exit). True if started.
function startWarden() {
  if (!EVIDENCE.protected) return false;
  const worker = findWorkerPid();
  if (!worker) return false;
  try {
    const child = spawnPrivileged(process.execPath, [path.join(__dirname, "warden.js"), EVIDENCE.dir, String(worker)], {
      detached: true,
      stdio: "ignore",
    });
    child.unref();
    return true;
  } catch {
    return false;
  }
}

/// Can this process still run anything as root? (false after disable-sudo)
function canSudo() {
  if (IS_ROOT) return true;
  try {
    execFileSync("sudo", ["-n", "true"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

/// Revoke sudo for the job user. Returns "verified" when `sudo -n true` fails
/// afterwards, else a reason. Never revokes without a warden to tear down.
function disableSudo(readFiles, extraCommands) {
  // Use the REAL invoking user (from the uid), never $USER: the env var is job
  // controlled and was interpolated straight into a sudoers rule, so a value
  // like "x ALL=(ALL) NOPASSWD: ALL #" would grant root instead of dropping it.
  let user;
  try {
    user = os.userInfo().username;
  } catch {
    return "cannot determine the job user";
  }
  if (IS_ROOT) return "the job runs as root; there is no sudo to revoke";
  const rule = sudoersRule(user, readFiles, extraCommands);
  const tmp = privateTmp("legion-no-sudo");
  fs.writeFileSync(tmp, rule);
  sudo(["visudo", "-cf", tmp]); // a broken sudoers file would lock out everyone
  sudo(["install", "-m", "0440", "-o", "root", "-g", "root", tmp, warden.SUDOERS_FILE]);
  fs.rmSync(tmp, { force: true });
  return canSudo() ? "sudo still works after writing the rule (another grant overrides it)" : "verified";
}

// ── Legion link (co-pair with Legion desktop) ───────────────────────────────
async function emit(link, event) {
  if (!link) return;
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 5000);
    await fetch(`${link.replace(/\/+$/, "")}/api/runner/events`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(event),
      signal: ctrl.signal,
    });
    clearTimeout(t);
  } catch {
    warn("legion link unreachable (continuing)");
  }
}

// ── DNS capture ─────────────────────────────────────────────────────────────

/// First upstream nameserver from /etc/resolv.conf (skipping our own loopback).
function currentUpstream() {
  try {
    const ns = fs
      .readFileSync("/etc/resolv.conf", "utf8")
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l.startsWith("nameserver"))
      .map((l) => l.split(/\s+/)[1])
      .filter((ip) => ip && ip !== "127.0.0.1");
    return ns[0] || "127.0.0.53";
  } catch {
    return "127.0.0.53";
  }
}

/// The *real* (non-loopback) upstream resolver, read from systemd-resolved's
/// generated file first (which lists the actual servers, not the 127.0.0.53
/// stub), then /etc/resolv.conf. Returns null when only loopback/stub servers
/// are configured, in which case redirecting systemd-resolved at our forwarder
/// would loop, so the caller must not do it. Used to point the forwarder at the
/// true upstream so capture works regardless of the stub.
function realUpstream() {
  for (const f of ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"]) {
    try {
      const ns = fs
        .readFileSync(f, "utf8")
        .split("\n")
        .map((l) => l.trim())
        .filter((l) => l.startsWith("nameserver"))
        .map((l) => l.split(/\s+/)[1])
        .filter((ip) => ip && !ip.startsWith("127.") && ip !== "::1");
      if (ns.length) return ns[0];
    } catch {
      /* try next file */
    }
  }
  return null;
}

/// On runners where glibc getaddrinfo resolves via systemd-resolved's stub
/// (127.0.0.53), rewriting /etc/resolv.conf isn't enough, resolved owns those
/// lookups and ignores it, so package-repo names never reach the capture
/// forwarder (the job's connections then show as bare IPs). Point resolved
/// itself at the forwarder via a drop-in, restart it, and VERIFY getaddrinfo
/// still resolves; revert on any failure so we never break the job's DNS.
/// Requires a real upstream (else a redirect would loop), guarded by caller.
function redirectSystemdResolved(out, upstream) {
  try {
    if (!fs.existsSync("/run/systemd/resolve")) return; // resolved not in use
    if (!upstream || upstream.startsWith("127.") || upstream === "::1") return; // would loop
    const dir = "/etc/systemd/resolved.conf.d";
    const dropin = path.join(dir, "legion.conf");
    const tmp = privateTmp("legion-resolved.conf");
    fs.writeFileSync(tmp, "[Resolve]\nDNS=127.0.0.1\nDomains=~.\n");
    sudo(["mkdir", "-p", dir]);
    sudo(["cp", tmp, dropin]);
    sudo(["systemctl", "restart", "systemd-resolved"]);
    out.resolvedDropin = dropin; // record before verifying so teardown cleans up
    if (!fsResolvedVerify()) {
      sudo(["rm", "-f", dropin]);
      sudo(["systemctl", "restart", "systemd-resolved"]);
      out.resolvedDropin = null;
      warn("systemd-resolved redirect reverted (getaddrinfo check failed); some hosts may stay unnamed");
      return;
    }
    info("   routed systemd-resolved through the capture forwarder (resolved.conf.d)");
  } catch (e) {
    warn(`could not redirect systemd-resolved (${e.message}); some getaddrinfo lookups may bypass capture`);
  }
}

/// Synchronous best-effort getaddrinfo probe (the async resolvesViaGetaddrinfo
/// can't be awaited from the sync redirect path). Resolves a known name via the
/// OS path; true on success.
function fsResolvedVerify() {
  try {
    execFileSync("getent", ["hosts", "github.com"], { timeout: 3000, stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

/// Can we resolve a known name through `server`?
async function resolvesVia(server) {
  try {
    const { Resolver } = require("node:dns").promises;
    const r = new Resolver({ timeout: 1500, tries: 1 });
    r.setServers([server]);
    await Promise.race([
      r.resolve4("github.com"),
      new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), 2000)),
    ]);
    return true;
  } catch {
    return false;
  }
}

/// Can glibc getaddrinfo() resolve a name? (Validates an nsswitch reroute,
/// since that path, unlike `resolvesVia`, goes through nss.)
async function resolvesViaGetaddrinfo() {
  try {
    await Promise.race([
      dns.lookup("github.com"),
      new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), 2500)),
    ]);
    return true;
  } catch {
    return false;
  }
}

/// Route glibc getaddrinfo through the capture forwarder by replacing the
/// nsswitch `hosts:` line (which often uses nss-resolve/systemd-resolved that
/// ignores resolv.conf). Best-effort, verified, and recorded for restore.
async function rerouteNsswitch(out) {
  try {
    const nss = fs.readFileSync("/etc/nsswitch.conf", "utf8");
    // Only act if a bypassing module is present (resolve/mymachines/mdns).
    if (!/^hosts:.*\b(resolve|mymachines|mdns)/m.test(nss)) return;
    out.nsswitchTried = true; // a getaddrinfo bypass exists; record we tried
    const backup = evidencePath("nsswitch.conf.bak");
    sudo(["cp", "/etc/nsswitch.conf", backup]);
    const tmp = privateTmp("nsswitch.legion");
    fs.writeFileSync(tmp, nss.replace(/^hosts:.*$/m, "hosts: files myhostname dns"));
    sudo(["cp", tmp, "/etc/nsswitch.conf"]);
    if (await resolvesViaGetaddrinfo()) {
      out.nsswitchBackup = backup;
      info("   routed getaddrinfo through the capture forwarder (nsswitch)");
    } else {
      sudo(["cp", backup, "/etc/nsswitch.conf"]); // revert, don't break resolution
      warn("nsswitch reroute reverted (getaddrinfo check failed); some hosts may stay unnamed");
    }
  } catch (e) {
    warn(`could not reroute nsswitch (${e.message}); some getaddrinfo lookups may bypass capture`);
  }
}

/// Start the local DNS forwarder and route the system resolver through it.
/// Best-effort: on any failure we restore and fall back to reverse DNS.
async function startDnsCapture(opts = {}) {
  const out = {
    active: false,
    pid: null,
    enforce: !!opts.enforce,
    log: evidencePath("dns.log"),
    refusedLog: evidencePath("dns-refused.log"),
    backup: evidencePath("resolv.conf.bak"),
    redirect: false,
  };
  try {
    writeEvidence(out.log, "");
    writeEvidence(out.refusedLog, "");
    // Prefer the real upstream (systemd-resolved's actual servers) over the
    // 127.0.0.53 stub, so the forwarder reaches DNS directly and a possible
    // resolved redirect can't loop.
    const upstream = realUpstream() || currentUpstream();
    const cap = path.join(__dirname, "dnscap.js");
    // argv: <log> <upstream> <port> <enforce 0|1> <allow-domains csv>
    const argv = [
      cap,
      out.log,
      upstream,
      "53",
      opts.enforce ? "1" : "0",
      (opts.domains || []).join(","),
      out.refusedLog,
      // Also listen on the Docker bridge so container DNS can go through the
      // forwarder (allowlist and dynamic allows), not straight upstream.
      opts.enforce ? dockerBridgeIp() : "",
      runTag(),
    ];
    // Bind :53 requires privilege → root directly, else sudo. Detached.
    const child = spawnPrivileged(process.execPath, argv, {
      detached: true,
      stdio: "ignore",
    });
    out.pid = child.pid;
    child.unref();

    await sleep(700);
    if (!(await resolvesVia("127.0.0.1"))) {
      throw new Error("local resolver not answering");
    }
    sudo(["cp", "/etc/resolv.conf", out.backup]);
    const tmp = privateTmp("resolv.legion");
    fs.writeFileSync(tmp, "nameserver 127.0.0.1\noptions timeout:2 attempts:2\n");
    sudo(["cp", tmp, "/etc/resolv.conf"]);
    out.active = true;
    info(
      `   DNS capture active (resolver → local logger → ${upstream})` +
        (out.enforce ? ", enforcing allow-by-domain" : ""),
    );
    // Block mode: send EVERY non-root DNS query on the host through the
    // forwarder, whatever resolver it names. This covers systemd-resolved's own
    // upstream queries, so dynamic allow keeps working even when resolved
    // rewrites /etc/resolv.conf (it does when Docker adds interfaces), and it
    // stops `dig @8.8.8.8` style tunnels: names off the allowlist are REFUSED.
    if (out.enforce) {
      try {
        firewall.applyDnsRedirect(privExec);
        out.redirect = true;
        info("   all non-root DNS on the host now passes the forwarder (names off the allowlist are refused)");
        const bridge = dockerBridgeIp();
        if (bridge) {
          // Containers too: their DNS is sent to the forwarder on the bridge,
          // so a rotating allowlisted host (github.com) works in a container.
          firewall.setContainerDns(privExec, bridge);
          out.containerDns = bridge;
          info(`   container DNS goes through the forwarder too (${bridge})`);
        } else {
          info("   no Docker bridge found: container DNS goes to the upstream resolver (names not filtered)");
        }
      } catch (e) {
        warn(`could not redirect DNS to the forwarder (${e.message}); DNS names are not filtered`);
      }
    }
    // Also route getaddrinfo (curl/apt/cargo/git) through the forwarder so their
    // lookups are captured and named, not just resolv.conf/c-ares callers.
    await rerouteNsswitch(out);
    // If a getaddrinfo bypass was detected but the nsswitch reroute didn't
    // stick, fall back to redirecting systemd-resolved itself at the forwarder
    // (verify-or-revert). This is the case where repo names show as bare IPs.
    if (out.nsswitchTried && !out.nsswitchBackup) {
      redirectSystemdResolved(out, upstream);
    }
  } catch (e) {
    warn(`DNS capture unavailable (${e.message}); falling back to reverse DNS`);
    killDnsForwarder(out.pid, RUN_TOKEN);
    out.active = false;
  }
  return out;
}

/// Kill the DNS forwarder by pid (preferred), then by name as a fallback.
function killDnsForwarder(pid, token) {
  // pid is the (sudo) launcher; signalling it may not reach the root forwarder,
  // so ALWAYS also pkill by name (no early return). A leaked root forwarder
  // keeps the hosted runner from finalizing the job ("Complete job" hangs).
  if (pid) {
    try {
      sudo(["kill", String(pid)]);
    } catch {
      /* fall through to pkill */
    }
  }
  try {
    // Bracket the first char ([d]nscap.js) so the pkill/sudo command line itself
    // doesn't match the pattern: otherwise pkill races to kill its own sudo
    // parent and can leave the root forwarder alive, hanging the runner. -9 to
    // be sure (resolv.conf/nsswitch are restored separately).
    sudo(["pkill", "-9", "-f", warden.daemonPattern("dnscap.js", token)]);
  } catch {
    /* nothing to kill / pkill absent */
  }
}

/// Parse the DNS-capture log into a normalized ip → domain map.
function readDnsMap(logFile, reader = (f) => fs.readFileSync(f, "utf8")) {
  const map = {};
  try {
    for (const line of reader(logFile).split("\n")) {
      const tab = line.indexOf("\t");
      if (tab === -1) continue;
      const ip = normalizeIp(line.slice(0, tab).trim());
      const name = line.slice(tab + 1).trim();
      if (ip && name) map[ip] = name;
    }
  } catch {
    /* no log */
  }
  return map;
}

/// Stop the DNS forwarder and restore the original resolver config.
function stopDnsCapture(dns, token) {
  if (!dns || !dns.active) return;
  killDnsForwarder(dns.pid, token);
  try {
    if (dns.backup) sudo(["cp", dns.backup, "/etc/resolv.conf"]);
  } catch {
    /* best-effort restore */
  }
  try {
    if (dns.nsswitchBackup) sudo(["cp", dns.nsswitchBackup, "/etc/nsswitch.conf"]);
  } catch {
    /* best-effort restore */
  }
  try {
    if (dns.resolvedDropin) {
      sudo(["rm", "-f", dns.resolvedDropin]);
      sudo(["systemctl", "restart", "systemd-resolved"]);
    }
  } catch {
    /* best-effort restore */
  }
}

/// Stop the eBPF capture agent; best-effort. The agent runs as root (via sudo),
/// so signalling the launcher pid may not reach the real process, ALWAYS also
/// pkill it by name (the binary is `legionr-bpf`, not bpftrace). A leaked root
/// agent keeps the hosted runner from finalizing the job ("Complete job" hangs).
// Kill the eBPF agent by NAME (needs no state). Bracket the first char so pkill
// doesn't match its own command line and race-kill its sudo parent, leaving the
// root agent alive.
function killEbpfByName(token) {
  try {
    sudo(["pkill", "-9", "-f", warden.daemonPattern("legionr-bpf", token)]);
  } catch {
    /* nothing to kill / pkill absent */
  }
}

function stopEbpf(cap, token) {
  if (!cap || !cap.active) return;
  if (cap.pid) {
    try {
      sudo(["kill", String(cap.pid)]);
    } catch {
      /* fall through to pkill */
    }
  }
  killEbpfByName(token);
}

// ── main ────────────────────────────────────────────────────────────────────
async function main() {
  const policy = input("egress-policy", "audit").toLowerCase();
  const allowGithub = boolInput("allow-github", true);
  const disableTelemetry = boolInput("disable-telemetry", false);
  const link = disableTelemetry ? "" : input("legion-link", "");
  const interval = parseInt(input("sample-interval", "3"), 10) || 3;
  const block = policy === "block";

  const policyFileRel = input("policy-file", ".legion/egress-allowed.txt");
  const learn = boolInput("learn", false);
  // Whether block mode also allows the destinations previously learned into the
  // Actions cache (the zero-config learn→enforce baseline). Off = enforce ONLY
  // the explicit allowlist (inline + file + GitHub), with no cache read/write,
  // used by the enforce self-test so its deny case is deterministic.
  const useLearned = boolInput("learned-baseline", true);
  // Whether post() writes the connections table to the job summary. Off keeps
  // monitoring/enforcement fully active but suppresses the markdown, useful when
  // many jobs in a workflow each harden and you only want the table once.
  const jobSummary = boolInput("job-summary", true);
  const workspace = process.env.GITHUB_WORKSPACE || process.cwd();
  const policyFile = policyFileRel ? path.resolve(workspace, policyFileRel) : "";

  info("🛡  Legion Runner");
  info(`   egress-policy: ${policy}`);

  const verdict = platformVerdict(os.platform(), block);
  if (verdict) {
    if (verdict.fail) setFailed(verdict.message);
    else warn(verdict.message);
    saveState("isPost", "true");
    return;
  }

  RUN_TOKEN = crypto.randomBytes(8).toString("hex");
  if (setupEvidence()) {
    info("   evidence: root-only (/run/legion); job steps cannot edit the record");
  } else {
    warn("no root or sudo: evidence stays in the temp dir, where job steps can edit it");
  }

  // Allowlist = GitHub endpoints + inline input + committed file + the baseline
  // the action learned on previous runs (restored from the Actions cache). The
  // cache is what makes audit→block self-contained: no file or workflow needed.
  const userEntries = parseEndpoints(input("allowed-endpoints", ""));
  const userHosts = userEntries.map((e) => e.host);
  const fileEntries = policyFile ? readPolicyEntries(policyFile) : [];
  const fileHosts = fileEntries.map((e) => e.host);
  const cachedHosts = useLearned ? await cacheRestoreDomains() : [];
  const { hosts: presetHosts, unknown: unknownPresets } = expandPresets(input("allowed-presets", ""));
  if (unknownPresets.length) {
    warn(
      `unknown egress preset(s): ${unknownPresets.join(", ")} ` +
        `(known: ${Object.keys(ECOSYSTEM_PRESETS).join(", ")})`,
    );
  }
  const hosts = [
    ...new Set([
      ...(allowGithub ? GITHUB_EGRESS : []),
      ...presetHosts,
      ...userHosts,
      ...fileHosts,
      ...cachedHosts,
    ]),
  ];
  if (block) {
    info(
      `   allowlist: ${hosts.length} host(s) ` +
        `(${userHosts.length} inline, ${presetHosts.length} preset, ${fileHosts.length} file, ${cachedHosts.length} learned)`,
    );
  }
  // Ports per host: an entry with a port opens only that port; GitHub, presets
  // and learned hosts, and entries without a port, open every port.
  const portPol = firewall.portPolicy([
    ...hosts.filter((h) => !userHosts.includes(h) && !fileHosts.includes(h)).map((host) => ({ host, port: null })),
    ...userEntries,
    ...fileEntries,
  ]);
  const { ipToHost, hostsByIp, v4, v6 } = await resolveAll(hosts);
  const ipPorts = firewall.portsByIp(hostsByIp, portPol);

  const logFile = evidencePath("egress.log");
  writeEvidence(logFile, "");
  const pid = startMonitor(logFile, interval);

  // Preferred capture: eBPF tracepoints on connect/sendto/sendmsg, with process names.
  // The /proc sampler above stays as a fallback when eBPF is unavailable.
  let ebpfCap = { active: false, log: "" };
  if (input("ebpf", "auto").toLowerCase() !== "off") {
    const bin = await ebpf.ensureBinary({ install: EVIDENCE.protected ? installAgent : undefined });
    if (!bin) {
      // Say WHY the agent isn't available, so a silent sampler fallback is
      // diagnosable instead of looking like "eBPF just doesn't work".
      const agents = require("./agents.js");
      const asset = agents.assetName("legionr-bpf");
      if (!asset)
        warn(
          `eBPF unavailable: no agent build for ${process.platform}/${process.arch} (legionr-bpf is built for x86_64 and arm64 Linux); using the /proc sampler`,
        );
      else if (!agents.expectedSha(asset))
        warn(
          `eBPF unavailable: action/agents.json pins no ${asset} build (release ${agents.PIN.release}); using the /proc sampler`,
        );
      else
        warn(
          `eBPF unavailable: could not fetch ${asset} ${agents.PIN.release} matching the SHA-256 pinned in action/agents.json; using the /proc sampler`,
        );
    }
    ebpfCap = await startEbpf(evidencePath("connect.log"), bin);
  }

  // File-integrity baseline: the Rust legionr-fim agent snapshots the high-value
  // tamper targets (credential/config files, .git hooks/config, and any already
  // checked-out source) so post() can flag anything overwritten, deleted, or
  // chmod'd during the job. Skips silently if the agent binary isn't available.
  let fimState = null;
  if (input("file-integrity", "auto").toLowerCase() !== "off") {
    const bin = await fim.ensureBinary({ install: EVIDENCE.protected ? installAgent : undefined });
    if (!bin) {
      info("   file-integrity: legionr-fim agent unavailable; skipping");
    } else {
      try {
        const extraPaths = parseEndpoints(input("fim-extra-paths", ""))
          .map((e) => e.host)
          .filter(Boolean);
        const t0 = Date.now();
        const snap = evidencePath("fim-before.json");
        const prefix = EVIDENCE.protected && !IS_ROOT ? ["sudo", "-n"] : [];
        const c = fim.runSnapshot(bin, snap, workspace, extraPaths, prefix);
        fimState = { bin, snap, root: EVIDENCE.protected };
        info(
          `   file-integrity baseline: ${c.sensitive || 0} sensitive + ` +
            `${c.source || 0} source file(s) (${Date.now() - t0}ms) [legionr-fim]`,
        );
      } catch (e) {
        warn(`file-integrity baseline failed (${e.message}); continuing`);
      }
    }
  }

  let enforced = false;
  let fwPlan = null;
  if (block) {
    try {
      fwPlan = applyEgressBlock(v4, v6, ipPorts);
      enforced = true;
      info(`   enforced default-deny egress (seeded ${v4.length + v6.length} allowlisted IPs)`);
      info(
        fwPlan.extIface
          ? `   containers filtered too (forwarded traffic leaving ${fwPlan.extIface})`
          : "   no default route found: forwarded (container) traffic is not filtered",
      );
    } catch (e) {
      // Roll back any partially-applied rules so a half-built default-deny chain
      // isn't left jumped from OUTPUT (which would drop the runner's own egress
      // and hang finalization with no teardown scheduled).
      removeEgressBlock();
      setFailed(`block mode requested but firewall setup failed: ${e.message}`);
      return;
    }
  }

  // DNS capture: routes the resolver through a local logger so connections map
  // to exact domains. In block mode it ALSO enforces by domain, opening the
  // firewall for an allowlisted domain's IPs as they resolve (survives CDN/IP
  // rotation), so the static seed above is just the head start.
  let dnsCap = { active: false, log: "", backup: "" };
  if (boolInput("dns-capture", true)) {
    // The forwarder opens IPs as names resolve; it gets each host's ports too.
    const domains = hosts.map((h) => {
      const ports = portPol[h.toLowerCase()];
      return ports ? `${h}:${ports.join("+")}` : h;
    });
    dnsCap = await startDnsCapture({ enforce: block && enforced, domains });
  }

  // The warden tears everything down when this job's Runner.Worker exits, even
  // if the post step is skipped or can no longer use sudo.
  const wardenOn = (block || boolInput("disable-sudo", false)) && startWarden();

  // Persist everything post() needs (root-only when protected).
  writeEvidence(
    stateFile(),
    JSON.stringify({
      policy,
      enforced,
      pid,
      logFile,
      link,
      ipToHost,
      allowIps: [...v4, ...v6],
      dns: dnsCap,
      ebpf: ebpfCap,
      fim: fimState,
      policyFile,
      policyFileRel,
      learn,
      useLearned,
      jobSummary,
      evidenceProtected: EVIDENCE.protected,
      runToken: RUN_TOKEN,
      warden: !!wardenOn,
      firewall: fwPlan ? { extIface: fwPlan.extIface } : null,
      sudo: "kept",
      startedAt: new Date().toISOString(),
    }),
  );
  saveState("isPost", "true");

  let sudoState = "kept";
  if (boolInput("disable-sudo", false)) {
    if (!wardenOn) {
      sudoState = "not revoked: no warden could be started to tear down at job end";
      warn(`disable-sudo ${sudoState}`);
    } else {
      try {
        const reads = ["state.json", "egress.log", "connect.log", "dns.log", "dns-refused.log"].map((f) =>
          path.join(EVIDENCE.dir, f),
        );
        const extra = [`${DMESG} ""`];
        // Only a FIM binary in the root-only dir may be granted; any other
        // (from PATH or a job-set variable) would be a path to root.
        if (fimState && fimState.bin.startsWith(`${EVIDENCE_DIR}/bin/`)) {
          extra.push(`${fimState.bin} diff ${fimState.snap}`);
        }
        sudoState = disableSudo(reads, extra);
        if (sudoState === "verified") info("   sudo revoked for the job user (verified: sudo -n true now fails)");
        else warn(`disable-sudo: ${sudoState}`);
      } catch (e) {
        sudoState = `failed: ${e.message}`;
        warn(`could not disable sudo: ${e.message}`);
      }
    }
  } else if (block) {
    info("   note: job steps keep sudo, so a step could undo block mode; the post step reports it if one does");
  }
  saveState("sudo", sudoState);

  await emit(link, {
    runner: process.env.RUNNER_NAME || "github-hosted",
    scope: process.env.GITHUB_REPOSITORY || "",
    phase: "job_started",
    at: new Date().toISOString(),
    detail: `policy=${policy} enforced=${enforced}`,
  });

  info("   monitoring outbound connections…");
}

// ── post ────────────────────────────────────────────────────────────────────
async function post() {
  let st;
  try {
    // Root-only state first; the temp-dir copy only exists without privilege.
    EVIDENCE = { dir: EVIDENCE_DIR, protected: true };
    let raw = readEvidence(path.join(EVIDENCE_DIR, "state.json"));
    if (!raw) {
      EVIDENCE = { dir: os.tmpdir(), protected: false };
      raw = fs.readFileSync(TMP_STATE_FILE, "utf8");
    }
    st = JSON.parse(raw);
  } catch {
    // No parseable state: main() may have died mid-setup, or an untrusted job
    // deleted/corrupted the (job-writable, /tmp) state file. We can't do a
    // targeted restore, but the block-mode firewall MUST come down and the root
    // daemons MUST die or the runner hangs at finalization and later jobs on a
    // persistent runner stay blocked. All three are keyed by chain/process NAME,
    // so they run without any state. Best-effort; each is idempotent.
    removeEgressBlock();
    killDnsForwarder();
    killEbpfByName();
    return;
  }

  // Before touching anything: were Legion's own controls changed mid-job?
  const sudoOk = canSudo();
  const tamper = sudoOk ? observeTamper(st) : daemonTamperOnly(st);
  for (const t of tamper) warn(`Legion controls changed during the job: ${t}`);

  // Stop the daemons and remove the firewall NOW, before the runner finalizes,
  // or the default-deny drops the runner's own completion call. Without sudo
  // (disable-sudo) the warden does all of this when Runner.Worker exits.
  if (sudoOk) {
    try {
      if (st.evidenceProtected) sudo(["pkill", "-f", warden.daemonPattern("monitor.js", st.runToken)]);
      else process.kill(st.pid, "SIGTERM");
    } catch {
      /* already gone */
    }
    stopDnsCapture(st.dns, st.runToken);
    stopEbpf(st.ebpf, st.runToken);
    if (st.enforced) removeEgressBlock();
  } else if (st.warden) {
    info("Legion Runner: sudo is revoked; the warden removes the firewall when the job ends.");
  }

  // Tally observed peers as ip|port. Prefer the eBPF connect log (reliable +
  // process names); fall back to the /proc sampler. procMap: ip -> Set(comm).
  const counts = new Map();
  const procMap = new Map();
  let usedEbpf = false;
  let lostEvents = 0;
  if (st.ebpf && st.ebpf.active) {
    try {
      const connectLog = readEvidence(st.ebpf.log);
      lostEvents = ebpf.parseDrops(connectLog);
      for (const line of connectLog.split("\n")) {
        const c = ebpf.parseConnect(line);
        if (!c) continue;
        const ip = normalizeIp(c.ip);
        if (!ip || isLocal(ip)) continue;
        counts.set(`${ip}|${c.port}`, (counts.get(`${ip}|${c.port}`) || 0) + 1);
        if (!procMap.has(ip)) procMap.set(ip, new Set());
        if (c.comm) procMap.get(ip).add(c.comm);
        usedEbpf = true;
      }
    } catch {
      /* fall back to sampler */
    }
  }
  if (!usedEbpf) {
    try {
      for (const line of readEvidence(st.logFile).split("\n")) {
        const peer = line.trim();
        if (!peer.includes(":")) continue;
        const parsed = splitPeer(peer);
        const ip = normalizeIp(parsed.ip);
        if (!ip || isLocal(ip)) continue;
        counts.set(`${ip}|${parsed.port}`, (counts.get(`${ip}|${parsed.port}`) || 0) + 1);
      }
    } catch {
      /* no log */
    }
  }

  // Resolve hostnames, best source first:
  //   1. DNS capture: the exact domains the job resolved (most accurate)
  //   2. forward allowlist map (GitHub/operator endpoints)
  //   3. reverse DNS (PTR) for anything still unnamed
  const dnsMap = st.dns && st.dns.log ? readDnsMap(st.dns.log, readEvidence) : {};
  const uniqueIps = [...new Set([...counts.keys()].map((k) => k.split("|")[0]))];
  const hostMap = { ...(st.ipToHost || {}), ...dnsMap };
  await Promise.all(
    uniqueIps
      .filter((ip) => !hostMap[ip])
      .map(async (ip) => {
        const name = await reverseLookup(ip);
        if (name) hostMap[ip] = name;
      }),
  );

  // Group by destination host (or IP when no name is known).
  const allow = new Set(st.allowIps || []);
  const groups = new Map();
  for (const [key, n] of counts) {
    const [ip, port] = key.split("|");
    const host = hostMap[ip];
    const dest = host || ip;
    const g =
      groups.get(dest) ||
      {
        host: host || null,
        // Classify outbound destinations into a package ecosystem/registry. A
        // forward name (DNS capture) classifies precisely; a bare IP only gets
        // a coarse CDN/provider hint (a shared CDN can't name a registry).
        repo: repos.classifyRepo(host),
        provider: host ? null : (repos.classifyByIp(ip) || {}).provider || null,
        ips: new Set(),
        ports: new Set(),
        procs: new Set(),
        conns: 0,
        decision: decisionFor(st, allow, ip),
      };
    g.ips.add(ip);
    if (port) g.ports.add(port);
    for (const c of procMap.get(ip) || []) g.procs.add(c);
    g.conns += n;
    groups.set(dest, g);
  }
  const rows = [...groups.entries()].sort((a, b) => b[1].conns - a[1].conns);
  const unresolved = rows.filter(([, g]) => !g.host).length;

  const captureLayer = usedEbpf ? "eBPF (connect, sendto, sendmsg)" : "/proc sampler";
  const captureMode = st.dns && st.dns.active ? "DNS capture" : "reverse DNS";
  const LOGO =
    "https://raw.githubusercontent.com/Wraith-security/legion_runner/main/assets/logo.jpg";
  let md = `<div align="center"><img src="${LOGO}" alt="Legion" width="120"/></div>\n\n`;
  md += "## 🛡 Legion Runner: outbound connections\n\n";
  md += `**Egress policy:** \`${st.policy}\`${st.enforced ? " (enforced)" : ""}  ·  `;
  md += `**Capture:** ${captureLayer}  ·  `;
  md += `**Resolution:** ${captureMode}  ·  `;
  md += `**Started:** ${st.startedAt}\n\n`;

  // Diagnostics line: shows which resolution path actually fired so a run can
  // be triaged when names come back as bare IPs. SECURE BY CONSTRUCTION: emits
  // only booleans, counts, and a fixed enum, never the upstream resolver IP,
  // file paths, captured hostnames, or any env value. (The upstream IP isn't
  // even persisted to state, so it can't leak here.)
  const dnsActive = !!(st.dns && st.dns.active);
  const gaiRoute = !dnsActive
    ? "n/a (reverse DNS)"
    : st.dns.nsswitchBackup
      ? "nsswitch"
      : st.dns.resolvedDropin
        ? "systemd-resolved"
        : st.dns.nsswitchTried
          ? "unredirected (bypass detected)"
          : "default";
  const named = rows.length - unresolved;
  md += `<sub>**Diagnostics:** forwarder ${dnsActive ? "on" : "off"} · `;
  md += `captured DNS records ${Object.keys(dnsMap).length} · `;
  md += `getaddrinfo route ${gaiRoute} · `;
  md += `named ${named}/${rows.length} destinations</sub>\n\n`;

  const procCol = usedEbpf; // process attribution only available via eBPF
  if (rows.length === 0) {
    md += "_No outbound connections were observed during this run._\n";
  } else {
    md += procCol
      ? "| Destination | Address | Port(s) | Process | Conns | Decision |\n|---|---|---|---|---:|---|\n"
      : "| Destination | Address | Port(s) | Conns | Decision |\n|---|---|---|---:|---|\n";
    for (const [dest, g] of rows) {
      const ips = [...g.ips];
      const addr = ips.slice(0, 2).join(", ") + (ips.length > 2 ? `, +${ips.length - 2}` : "");
      const ports = [...g.ports].sort((a, b) => Number(a) - Number(b)).join(", ") || "-";
      // Name cell: forward name when known; otherwise the bare IP, annotated
      // with a CDN/provider hint when we can place its range.
      const name = g.host
        ? g.host
        : `\`${dest}\`${g.provider ? ` _(${g.provider})_` : ""}`;
      if (procCol) {
        const procs = [...g.procs].slice(0, 3).join(", ") || "-";
        md += `| ${name} | \`${addr}\` | ${ports} | ${procs} | ${g.conns} | ${g.decision} |\n`;
      } else {
        md += `| ${name} | \`${addr}\` | ${ports} | ${g.conns} | ${g.decision} |\n`;
      }
    }
    md += `\n_${rows.length} unique destination(s) observed._`;
    if (unresolved) {
      const tip = st.dns && st.dns.active
        ? "no name resolved: a raw-IP connection, or a name resolved via systemd-resolved (which bypasses the capture forwarder); no PTR record either"
        : "had no PTR record. Enable `dns-capture` for exact domains";
      md += ` _(${unresolved} ${tip}.)_`;
    }
    md += "\n";

    // 📦 Package repositories roll-up: collapse the named destinations into the
    // package registries the job actually reached (outbound), with the process
    // that reached each and the total connections. This is the "which package
    // repos did this run talk to" view, distinct from the per-host table above.
    const byRegistry = new Map();
    for (const [, g] of rows) {
      if (!g.repo) continue;
      const key = g.repo.registry;
      const r = byRegistry.get(key) || {
        ecosystem: g.repo.ecosystem,
        conns: 0,
        procs: new Set(),
        decisions: new Set(),
      };
      r.conns += g.conns;
      for (const p of g.procs) r.procs.add(p);
      r.decisions.add(g.decision);
      byRegistry.set(key, r);
    }
    if (byRegistry.size) {
      const reg = [...byRegistry.entries()].sort((a, b) => b[1].conns - a[1].conns);
      md += "\n### 📦 Package repositories reached\n";
      md += procCol
        ? "| Registry | Ecosystem | Conns | Via | Decision |\n|---|---|---:|---|---|\n"
        : "| Registry | Ecosystem | Conns | Decision |\n|---|---|---:|---|\n";
      for (const [registry, r] of reg) {
        const decision = [...r.decisions].join(", ");
        if (procCol) {
          const via = [...r.procs].slice(0, 3).join(", ") || "-";
          md += `| ${registry} | ${r.ecosystem} | ${r.conns} | ${via} | ${decision} |\n`;
        } else {
          md += `| ${registry} | ${r.ecosystem} | ${r.conns} | ${decision} |\n`;
        }
      }
      md += `\n_${reg.length} package registr${reg.length === 1 ? "y" : "ies"} reached._\n`;
    }
  }

  // Blocked attempts: in block mode, surface what the firewall denied (parsed
  // from the kernel log our LOG rule wrote) instead of dropping silently.
  if (st.policy === "block") {
    const denied = readDeniedDestinations();
    if (denied.length) {
      md += "\n### ⛔ Blocked attempts\n";
      md += "| Destination | Address |\n|---|---|\n";
      for (const peer of denied.slice(0, 50)) {
        const ip = peer.replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
        const host = hostMap[ip] || (await reverseLookup(ip)) || "-";
        md += `| ${host} | \`${peer}\` |\n`;
      }
      md += `\n_${denied.length} denied destination(s)._\n`;
    } else {
      md += "\n_No egress was denied (everything the job reached was allowlisted), ";
      md += "or kernel-log access was unavailable to enumerate drops._\n";
    }
  }

  if (lostEvents > 0) {
    warn(`Legion Runner: the eBPF agent lost ${lostEvents} event(s) to a full buffer; the table may be incomplete`);
    md += `\n> ⚠ The eBPF agent lost **${lostEvents}** event(s) to a full ring buffer, so the table above may be incomplete.\n`;
  }

  // DNS lookups the forwarder refused (names outside the allowlist).
  if (st.dns && st.dns.refusedLog) {
    const refused = [...new Set(readEvidence(st.dns.refusedLog).split("\n").map((s) => s.trim()).filter(Boolean))];
    if (refused.length) {
      info(`Legion Runner: ${refused.length} DNS lookup(s) refused: ${refused.slice(0, 20).join(", ")}`);
      md += "\n### 🚫 Refused DNS lookups\n";
      md += "| Name |\n|---|\n";
      for (const n of refused.slice(0, 50)) md += `| \`${n}\` |\n`;
      md += `\n_${refused.length} name(s) outside the allowlist were refused before any lookup left the runner._\n`;
    }
  }

  // Integrity of Legion itself, and whether job steps could undo it.
  md += renderIntegrity(st, tamper, getStateValue("sudo") || st.sudo);

  // File integrity: diff the tamper targets against the job-start baseline (via
  // the Rust legionr-fim agent) and surface anything that changed mid-run.
  if (st.fim && st.fim.bin && st.fim.snap) {
    try {
      const prefix = st.fim.root && !IS_ROOT ? ["sudo", "-n"] : [];
      const changes = fim.runDiff(st.fim.bin, st.fim.snap, prefix);
      md += fim.renderChanges(changes);
      if (changes.length) {
        info(`Legion Runner: ${changes.length} file-integrity change(s) detected.`);
      }
    } catch (e) {
      md += `\n_File-integrity diff failed: ${e.message}_\n`;
    }
  }

  // Persist the learned baseline to the Actions cache so a later block run can
  // enforce it with no committed file or extra workflow. Best-effort.
  //
  // The baseline is every domain the job *resolved* (the DNS-capture log) plus
  // any raw-IP destinations: NOT just sampled sockets. Short-lived connections
  // can slip between samples, but their DNS lookup is always recorded, so this
  // is the reliable signal of what the job legitimately needs.
  const observed = [
    ...new Set([...baselineFrom(rows), ...Object.values(dnsMap)]),
  ]
    .filter(Boolean)
    .sort();
  // Skip when learned-baseline is off (e.g. the enforce self-test) so the run
  // neither reads nor writes the shared cache, keeping it fully hermetic.
  if (observed.length && st.useLearned !== false) {
    const prev = await cacheRestoreDomains();
    const merged = [...new Set([...prev, ...observed])].sort();
    await cacheSaveDomains(merged);
    if (cache.available()) {
      md += `\n_Learned baseline saved to the Actions cache (${merged.length} domains). `;
      md += "Set `egress-policy: block` to enforce it. No file or extra workflow needed._\n";
    }
  }

  // When explicitly learning, also write the committed policy file (for teams
  // who prefer a reviewable, in-repo allowlist).
  if (st.policy !== "block" && st.policyFile && st.learn && observed.length) {
    const merged = [...new Set([...readPolicyFile(st.policyFile), ...observed])].sort();
    try {
      writePolicyFile(st.policyFile, merged);
      md += `\n### Learned egress baseline (${merged.length})\n`;
      md += `Also written to \`${st.policyFileRel}\` (commit it for a reviewable allowlist):\n\n`;
      md += "```\n" + merged.join("\n") + "\n```\n";
    } catch (e) {
      md += `\n_Could not write \`${st.policyFileRel}\`: ${e.message}_\n`;
    }
  }

  // job-summary: false keeps monitoring/enforcement active but suppresses the
  // markdown table (so a multi-job workflow isn't spammed with one table per job).
  if (st.jobSummary === false) {
    info(`Legion Runner: job summary suppressed (job-summary: false); ${rows.length} outbound destination(s) observed.`);
  } else {
    summary(md);
    info(`Legion Runner: reported ${rows.length} outbound destination(s).`);
  }

  await emit(st.link, {
    runner: process.env.RUNNER_NAME || "github-hosted",
    scope: process.env.GITHUB_REPOSITORY || "",
    phase: "job_finished",
    at: new Date().toISOString(),
    detail: `destinations=${rows.length} policy=${st.policy}`,
  });
}

function isLocal(ip) {
  return (
    !ip ||
    ip === "*" ||
    ip.startsWith("127.") ||
    ip === "::1" ||
    ip.startsWith("0.0.0.0") ||
    ip.startsWith("169.254.") ||
    ip.startsWith("fe80")
  );
}

function decisionFor(st, allow, ip) {
  if (st.policy !== "block") return "👁 Audited";
  // Under block, an observed (established) connection got through the firewall:
  // either via the static seed or via dynamic allow-by-domain. Denied attempts
  // are dropped and never establish, so they don't appear here.
  return allow.has(ip) ? "✅ Allowed" : "✅ Allowed (dynamic)";
}

// Split "host:port" / "[v6]:port" / bare ip into { ip, port }.
function splitPeer(peer) {
  if (peer.startsWith("[")) {
    const m = peer.match(/^\[([^\]]+)\](?::(\d+))?$/);
    return m ? { ip: m[1], port: m[2] || "" } : { ip: peer, port: "" };
  }
  const idx = peer.lastIndexOf(":");
  if (idx === -1) return { ip: peer, port: "" };
  return { ip: peer.slice(0, idx), port: peer.slice(idx + 1) };
}

// Reverse-DNS (PTR) a single IP, with a hard timeout so a slow resolver can't
// stall the post step. Returns the first name (trailing dot stripped) or null.
async function reverseLookup(ip) {
  try {
    // Ask the REAL upstream resolver, not the ambient one: during capture
    // /etc/resolv.conf points at our forwarder (and in post() it may be mid
    // teardown), so a default PTR query stalls and returns nothing. Pointing a
    // fresh Resolver at the true upstream is what makes reverse DNS actually
    // resolve. Falls back to the default resolver when no upstream is found.
    const { Resolver } = require("node:dns").promises;
    const r = new Resolver({ timeout: 2000, tries: 1 });
    const up = realUpstream();
    if (up) r.setServers([up]);
    const names = await Promise.race([
      r.reverse(ip),
      new Promise((_, reject) => setTimeout(() => reject(new Error("timeout")), 2500)),
    ]);
    return names && names.length ? names[0].replace(/\.$/, "") : null;
  } catch {
    return null;
  }
}

// ── Integrity of Legion's own controls ─────────────────────────────────────
function pgrepAlive(pattern) {
  try {
    execFileSync("pgrep", ["-f", pattern], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

/// What the end of the job shows about Legion's controls (needs sudo).
function observeTamper(st) {
  let outputJump = false;
  try {
    sudo(["iptables", "-C", "OUTPUT", "-j", firewall.EGRESS_CHAIN]);
    outputJump = true;
  } catch {
    /* missing */
  }
  return firewall.assessTamper({
    enforced: !!st.enforced,
    outputJump,
    egressRules: sudoOut(["iptables", "-S", firewall.EGRESS_CHAIN]),
    expectFwd: !!(st.firewall && st.firewall.extIface),
    fwdRules: sudoOut(["iptables", "-S", firewall.FWD_CHAIN]),
    expectDnsRedirect: !!(st.dns && st.dns.redirect),
    dnsRedirect: sudoOut(["iptables", "-t", "nat", "-S", firewall.DNS_CHAIN]).includes("REDIRECT"),
    expectForwarder: !!(st.dns && st.dns.active),
    forwarderAlive: pgrepAlive(warden.daemonPattern("dnscap.js", st.runToken)),
    expectAgent: !!(st.ebpf && st.ebpf.active),
    agentAlive: pgrepAlive(warden.daemonPattern("legionr-bpf", st.runToken)),
  });
}

/// Without sudo only the daemons can be checked (the firewall is root-only).
function daemonTamperOnly(st) {
  return firewall.assessTamper({
    enforced: false,
    expectForwarder: !!(st.dns && st.dns.active),
    forwarderAlive: pgrepAlive(warden.daemonPattern("dnscap.js", st.runToken)),
    expectAgent: !!(st.ebpf && st.ebpf.active),
    agentAlive: pgrepAlive(warden.daemonPattern("legionr-bpf", st.runToken)),
  });
}

function getStateValue(name) {
  return process.env[`STATE_${name}`] || "";
}

/// Pure: the summary section on Legion's own integrity.
function renderIntegrity(st, tamper, sudoState) {
  let md = "\n### 🧷 Legion integrity\n";
  if (tamper.length) {
    md += "**⚠ Legion's controls were changed during the job:**\n";
    for (const t of tamper) md += `- ${t}\n`;
    md += "\n_Treat this run's egress record as unreliable._\n";
  } else {
    md += "_Firewall, forwarder and agent were intact at the end of the job._\n";
  }
  md += `\n- Evidence: ${st.evidenceProtected ? "root-only (/run/legion)" : "temp dir, editable by job steps (no privilege)"}\n`;
  if (st.policy === "block") {
    if (sudoState === "verified") md += "- sudo: revoked for job steps, so no step could undo block mode\n";
    else if (!sudoState || sudoState === "kept")
      md += "- sudo: available to job steps, so a step could undo block mode (set `disable-sudo: true` to prevent it)\n";
    else md += `- sudo: ${sudoState}\n`;
  }
  return md;
}

// ── entrypoint: detect main vs post via saved state ─────────────────────────
// Only runs when executed as a script; `require()` (tests) is side-effect free.
if (require.main === module) {
  (async () => {
    try {
      // Off Linux main() set nothing up, so there is nothing to tear down.
      if (process.env.STATE_isPost === "true") {
        if (os.platform() === "linux") await post();
      } else await main();
    } catch (e) {
      // In block mode a setup error must stop the job: carrying on would run
      // every later step with no enforcement while the job looks protected.
      if (process.env.STATE_isPost !== "true" && input("egress-policy", "audit").toLowerCase() === "block") {
        try {
          removeEgressBlock();
        } catch {
          /* nothing to undo */
        }
        setFailed(`Legion Runner: block mode could not be set up, stopping the job: ${e.stack || e}`);
      } else {
        warn(`Legion Runner error: ${e.stack || e}`);
      }
    }
  })();
}

// Pure helpers exported for the test suite (action/index.test.js).
module.exports = {
  platformVerdict,
  normalizeIp,
  canonicalizeV6,
  isLocal,
  splitPeer,
  decisionFor,
  baselineFrom,
  parseEndpoints,
  parseDeniedLog,
  expandPresets,
  ECOSYSTEM_PRESETS,
  egressBlockRules,
  egressUnblockRules,
  readDnsMap,
  realUpstream,
  sudoersRule,
  renderIntegrity,
  GITHUB_EGRESS,
  defaultIfaceFromRoute,
  readPolicyEntries,
  dockerBridgeIp,
};
