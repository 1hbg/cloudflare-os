#!/usr/bin/env node
// Standalone workerd runner for Enterprise OS (single-tenant deployment).
//
// This is the PRODUCTION runtime shape (as opposed to `wrangler dev`): a plain
// workerd binary with an explicit, generated configuration:
//
//   - the backend worker bundle (built by `wrangler deploy --dry-run --outdir`,
//     i.e. the same bundling the platform would use)
//   - Durable Objects on local disk (durableObjectStorage.localDisk ->
//     DiskDirectory service under the state dir) — every DO/SQLite file is
//     physically under <state>/do
//   - workerLoader binding (--experimental) for dynamic gadget workers
//   - kvNamespace + r2Bucket bindings (native workerd bindings) backed by the
//     self-hosted protocol servers in selfhost-kv-r2.mjs (files under the state
//     dir), so KV/R2 state is inside the same state boundary
//   - one socket: the Cap'n Web RPC endpoint
//
// All state lives under one directory (<state>): workerd DO SQLite, KV values,
// R2 objects. That directory is the unit the encrypted snapshot covers.
//
// Usage:
//   runner.mjs prepare  --state-dir <dir> [--bundle-dir <dir>]   build the bundle
//   runner.mjs start    --state-dir <dir> [--port 9000] [--bundle-dir <dir>]
//                       [--workerd <path>] [--foreground]
//   runner.mjs stop     --state-dir <dir>
//   runner.mjs restart  --state-dir <dir> [same flags as start]
//   runner.mjs status   --state-dir <dir>
//
// Graceful shutdown: on SIGTERM/SIGINT the runner signals workerd, waits for it
// to exit (alarm/WS cleanup), closes the KV/R2 servers, then exits. `stop` and
// `restart` preserve all state.
//
// NOT ATTESTATION: a local container/workerd process is a workload-boundary
// simulation. Production semantics (fail-closed key source, production-only
// entrypoint) are enforced by the image entrypoint, not by this process.

import { spawn, execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync, readFileSync, rmSync, existsSync, createWriteStream, readdirSync } from "node:fs";
import { join, resolve, dirname, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { createKvServer, createR2Server } from "./selfhost-kv-r2.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "../..");
const BACKEND_DIR = join(REPO_ROOT, "packages", "workshop-backend");
const DEFAULT_BUNDLE_DIR = join(REPO_ROOT, "enterprise", ".runner-bundle");
const COMPAT_DATE = "2026-02-02";
const COMPAT_FLAGS = [
  "nodejs_compat",
  "allow_irrevocable_stub_storage",
  "enhanced_error_serialization",
  // In standalone workerd, outbound fetch() blocks private-network addresses by
  // default (the flag's production behavior); the flag is accepted as-is.
  "global_fetch_strictly_public",
];

const DO_CLASSES = ["UserDurableObject", "OverseerDurableObject", "AdminSettings", "PendingLogin"];

function parseArgs(argv) {
  const args = { stateDir: null, port: 9000, bundleDir: DEFAULT_BUNDLE_DIR, workerd: null, foreground: false };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--state-dir") args.stateDir = resolve(argv[++i]);
    else if (argv[i] === "--port") args.port = Number(argv[++i]);
    else if (argv[i] === "--bundle-dir") args.bundleDir = resolve(argv[++i]);
    else if (argv[i] === "--workerd") args.workerd = argv[++i];
    else if (argv[i] === "--foreground") args.foreground = true;
  }
  if (!args.stateDir) throw new Error("--state-dir is required");
  return args;
}

function findWorkerd() {
  const candidates = [
    join(REPO_ROOT, "node_modules", "@cloudflare", "workerd-linux-64", "bin", "workerd"),
    join(REPO_ROOT, "node_modules", ".pnpm", "node_modules", "@cloudflare", "workerd-linux-64", "bin", "workerd"),
    join(REPO_ROOT, "node_modules", ".pnpm", "node_modules", ".bin", "workerd"),
    join(REPO_ROOT, "node_modules", ".bin", "workerd"),
  ];
  // The pnpm `.bin/workerd` shim execs the ELF via `node` and must be avoided;
  // prefer the real binary from @cloudflare/workerd-linux-64.
  const pnpmDir = join(REPO_ROOT, "node_modules", ".pnpm");
  if (existsSync(pnpmDir)) {
    for (const entry of readdirSync(pnpmDir)) {
      if (entry.startsWith("@cloudflare+workerd-linux-64@")) {
        candidates.unshift(join(pnpmDir, entry, "node_modules", "@cloudflare", "workerd-linux-64", "bin", "workerd"));
      }
    }
  }
  for (const c of candidates) if (existsSync(c)) return c;
  throw new Error("workerd binary not found (run pnpm install at repo root)");
}

// ---------------------------------------------------------------------------
// prepare: build the production bundle with wrangler's own bundler
// ---------------------------------------------------------------------------

export function prepare({ stateDir, bundleDir }) {
  mkdirSync(bundleDir, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  console.log("[runner] building worker bundle with wrangler --dry-run --outdir");
  execFileSync("pnpm", ["exec", "wrangler", "deploy", "--dry-run", "--outdir", bundleDir], {
    cwd: BACKEND_DIR,
    stdio: "inherit",
  });
  const candidates = ["server.js", "index.js", "worker.js"].map(f => join(bundleDir, f));
  const bundle = candidates.find(f => existsSync(f));
  if (!bundle) throw new Error(`bundle not found in ${bundleDir} (looked for server.js/index.js/worker.js)`);
  console.log(`[runner] bundle: ${bundle}`);
  return bundle;
}

// ---------------------------------------------------------------------------
// config generation
// ---------------------------------------------------------------------------

function writeConfig({ stateDir, bundlePath, port, socketsDir }) {
  mkdirSync(socketsDir, { recursive: true });
  mkdirSync(join(stateDir, "do"), { recursive: true });
  mkdirSync(join(stateDir, "kv"), { recursive: true });
  mkdirSync(join(stateDir, "r2"), { recursive: true });
  // workerd resolves `embed` paths relative to the config file's directory.
  const configDir = stateDir;
  const embedPath = relative(configDir, bundlePath);
  // The wrangler bundle may import auxiliary text files (agent-spawner-binding,
  // ai-model-binding) as text modules — emit them alongside the main module.
  const bundleDir = dirname(bundlePath);
  const textModules = readdirSync(bundleDir)
      .filter(f => f.endsWith(".txt"))
      .map(f => `( name = "${f}", text = embed "${relative(configDir, join(bundleDir, f))}" )`);
  const modules = [
    `( name = "server", esModule = embed "${embedPath}" )`,
    ...textModules,
  ].join(",\n        ");
  const services = [
    `( name = "state-disk", disk = ( path = "${stateDir}/do", writable = true ) )`,
    `( name = "kv-blueprints", external = ( address = "unix:${socketsDir}/kv-blueprints.sock" ) )`,
    `( name = "kv-avatars", external = ( address = "unix:${socketsDir}/kv-avatars.sock" ) )`,
    `( name = "r2-blueprint-content", external = ( address = "unix:${socketsDir}/r2-blueprint-content.sock" ) )`,
    `(
      name = "backend",
      worker = (
        modules = [
          ${modules}
        ],
        compatibilityDate = "${COMPAT_DATE}",
        compatibilityFlags = [ ${COMPAT_FLAGS.map(f => `"${f}"`).join(", ")} ],
        durableObjectStorage = ( localDisk = "state-disk" ),
        durableObjectNamespaces = [
          ${DO_CLASSES.map(c => `( className = "${c}", uniqueKey = "${c}", enableSql = true )`).join(",\n          ")}
        ],
        bindings = [
          ( name = "BLUEPRINTS", kvNamespace = "kv-blueprints" ),
          ( name = "AVATARS", kvNamespace = "kv-avatars" ),
          ( name = "BLUEPRINT_CONTENT", r2Bucket = "r2-blueprint-content" ),
          ( name = "LOADER", workerLoader = () ),
        ],
      ),
    )`,
  ];
  const config = `using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    ${services.join(",\n    ")}
  ],
  sockets = [
    ( name = "http", address = "0.0.0.0:${port}", http = (), service = "backend" ),
  ],
);
`;
  const path = join(stateDir, "workerd.capnp");
  writeFileSync(path, config);
  return path;
}

// ---------------------------------------------------------------------------
// lifecycle
// ---------------------------------------------------------------------------

function pidFile(stateDir) { return join(stateDir, "runner.pid"); }
function logFile(stateDir) { return join(stateDir, "runner.log"); }

function start({ stateDir, port, bundleDir, workerd, foreground }) {
  mkdirSync(stateDir, { recursive: true });
  const socketsDir = join(stateDir, "sockets");
  // In daemon mode the child logs to the state log file itself.
  if (process.env.RUNNER_LOG) {
    const stream = createWriteStream(process.env.RUNNER_LOG, { flags: "a" });
    const write = (line) => stream.write(`[${new Date().toISOString()}] ${line}\n`);
    console.log = (...a) => write(a.join(" "));
    console.error = (...a) => write(a.join(" "));
  }
  const bundlePath = [join(bundleDir, "server.js"), join(bundleDir, "index.js"), join(bundleDir, "worker.js")]
      .find(existsSync);
  if (!bundlePath) {
    throw new Error(`bundle missing in ${bundleDir} — run "runner.mjs prepare" first`);
  }

  if (existsSync(pidFile(stateDir))) {
    const pid = Number(readFileSync(pidFile(stateDir), "utf8"));
    try {
      process.kill(pid, 0);
      console.error(`[runner] already running (pid ${pid}); use "restart" or "stop"`);
      process.exit(1);
    } catch { /* stale pid */ }
  }

  const configPath = writeConfig({ stateDir, bundlePath, port, socketsDir });
  const workerdBin = workerd ?? findWorkerd();

  // KV/R2 binding servers (one unix socket per binding).
  const kvBlueprints = createKvServer({ dir: join(stateDir, "kv", "blueprints"), name: "BLUEPRINTS" });
  const kvAvatars = createKvServer({ dir: join(stateDir, "kv", "avatars"), name: "AVATARS" });
  const r2 = createR2Server({ dir: join(stateDir, "r2", "blueprint-content"), name: "BLUEPRINT_CONTENT" });
  for (const [srv, sock] of [[kvBlueprints, "kv-blueprints.sock"], [kvAvatars, "kv-avatars.sock"], [r2, "r2-blueprint-content.sock"]]) {
    const path = join(socketsDir, sock);
    rmSync(path, { force: true });
    srv.listen(path);
  }

  const child = spawn(workerdBin, ["serve", "--experimental", configPath], {
    stdio: foreground
        ? ["ignore", "inherit", "inherit"]
        : ["ignore", "pipe", "pipe"],
  });
  if (!foreground && process.env.RUNNER_LOG) {
    const stream = createWriteStream(process.env.RUNNER_LOG, { flags: "a" });
    child.stdout.pipe(stream);
    child.stderr.pipe(stream);
  }
  writeFileSync(pidFile(stateDir), String(process.pid));

  let stopping = false;
  const stop = (signal) => {
    if (stopping) return;
    stopping = true;
    try { child.kill("SIGTERM"); } catch { /* already gone */ }
    const timer = setTimeout(() => { try { child.kill("SIGKILL"); } catch { /* gone */ } }, 15_000);
    child.on("exit", () => {
      clearTimeout(timer);
      for (const srv of [kvBlueprints, kvAvatars, r2]) srv.close();
      rmSync(pidFile(stateDir), { force: true });
      if (signal === "shutdown") process.exit(0);
    });
  };

  child.on("error", (err) => {
    console.error(`[runner] workerd spawn failed: ${err.message}`);
    for (const srv of [kvBlueprints, kvAvatars, r2]) srv.close();
    process.exit(1);
  });
  child.on("exit", (code) => {
    if (!stopping) {
      console.error(`[runner] workerd exited unexpectedly (code ${code})`);
      for (const srv of [kvBlueprints, kvAvatars, r2]) srv.close();
      rmSync(pidFile(stateDir), { force: true });
      process.exitCode = 1;
    }
  });

  if (foreground) {
    process.on("SIGTERM", () => stop("shutdown"));
    process.on("SIGINT", () => stop("shutdown"));
    console.log(`[runner] workerd serving on 0.0.0.0:${port} (pid ${child.pid}); state: ${stateDir}`);
  } else {
    console.log(`[runner] started workerd pid ${child.pid} on 0.0.0.0:${port}; state: ${stateDir}`);
    console.log(`[runner] logs: ${logFile(stateDir)}`);
  }
  return child;
}

function daemonize(args) {
  const self = process.argv[1];
  const child = spawn(process.execPath, [self, "start", "--state-dir", args.stateDir,
    "--bundle-dir", args.bundleDir, "--port", String(args.port), "--foreground"], {
    stdio: "ignore",
    detached: true,
    env: { ...process.env, RUNNER_LOG: logFile(args.stateDir) },
  });
  child.unref();
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline && !existsSync(pidFile(args.stateDir))) {
    execFileSync("sleep", ["0.2"]);
  }
  if (!existsSync(pidFile(args.stateDir))) {
    console.error("[runner] daemon failed to start (no pid file); check " + logFile(args.stateDir));
    process.exit(1);
  }
  console.log(`[runner] daemon running (pid ${readFileSync(pidFile(args.stateDir), "utf8")}); state: ${args.stateDir}`);
}

function stop({ stateDir }) {
  const pid = Number(readFileSync(pidFile(stateDir), "utf8"));
  try {
    process.kill(pid, "SIGTERM");
  } catch (err) {
    console.error(`[runner] stop failed: ${err.message}`);
    process.exit(1);
  }
  // Wait for the pid file to disappear (the runner removes it on graceful exit).
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline && existsSync(pidFile(stateDir))) {
    execFileSync("sleep", ["0.2"]);
  }
  if (existsSync(pidFile(stateDir))) {
    console.error("[runner] workerd did not exit in time; killing");
    try { process.kill(pid, "SIGKILL"); } catch { /* gone */ }
    rmSync(pidFile(stateDir), { force: true });
  }
  console.log(`[runner] stopped pid ${pid}`);
}

function status({ stateDir }) {
  if (!existsSync(pidFile(stateDir))) {
    console.log("stopped");
    process.exit(1);
  }
  const pid = Number(readFileSync(pidFile(stateDir), "utf8"));
  try {
    process.kill(pid, 0);
    console.log(`running (pid ${pid})`);
  } catch {
    console.log("stopped (stale pid)");
    process.exit(1);
  }
}

// ---------------------------------------------------------------------------

const command = process.argv[2];
try {
  const args = parseArgs(process.argv.slice(3));
  switch (command) {
    case "prepare": prepare({ stateDir: args.stateDir, bundleDir: args.bundleDir }); break;
    case "start":
      if (args.foreground) {
        start({ ...args, foreground: true });
        // stay alive; signals handled inside start
        setInterval(() => {}, 1 << 30);
      } else {
        // Daemonize: spawn ourself fully detached (stdio ignored; the child
        // writes the state log itself via RUNNER_LOG). The parent exits
        // immediately so shells/tools do not block on inherited pipes.
        daemonize(args);
      }
      break;
    case "stop": stop(args); break;
    case "restart": stop(args); daemonize(args); break;
    case "status": status(args); break;
    default:
      console.error("usage: runner.mjs <prepare|start|stop|restart|status> --state-dir <dir> [--port N] [--bundle-dir B] [--foreground]");
      process.exit(2);
  }
} catch (err) {
  console.error(`[runner] ${err.message}`);
  process.exit(1);
}
