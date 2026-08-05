#!/usr/bin/env node
// E2E vertical slice for the self-hosted (Contrast/enterprise) deployment.
//
// Proves, against a REAL backend running in self-hosted workerd (wrangler dev / miniflare)
// with NO Cloudflare account and NO network access to Cloudflare:
//
//   1. browser-grade client (Cap'n Web over WebSocket, same transport the SPA uses)
//      creates an account and a workspace,
//   2. writes Gadget server code (Yjs update, same encoding the editor uses),
//   3. executes the Gadget's server-side Durable Object facet in the dynamic worker
//      (the Worker Loader path: env.LOADER -> facets),
//   4. persists state written by the Gadget into its own facet SQLite storage,
//   5. after a server restart, the same state is read back unchanged (restart survival),
//   6. a fresh state write after restart is also durable.
//
// Usage (phase 1 — create):
//   E2E_BASE_URL=http://127.0.0.1:9000 E2E_USER=alice E2E_STATE=/tmp/e2e-state.json \
//     node scripts/e2e-selfhost.mjs create
// Then restart the backend process and run (phase 2 — verify):
//   E2E_USER=alice E2E_STATE=/tmp/e2e-state.json node scripts/e2e-selfhost.mjs verify
//
// Exit code 0 = PASS. Every assertion failure exits non-zero with a message.
// This test is REAL: gadget code executes in workerd, state lands in the facet's SQLite
// database on disk. Nothing is mocked except the password hash (the browser computes an
// argon2id hash client-side; any bytes are acceptable over this transport).

import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { newWebSocketRpcSession } from "capnweb";
import * as Y from "yjs";

const BASE_URL = process.env.E2E_BASE_URL ?? "http://127.0.0.1:9000";
const USER = process.env.E2E_USER ?? "e2euser";
const STATE_FILE = process.env.E2E_STATE ?? "/tmp/e2e-state.json";
const PHASE = process.argv[2];
const PASSWORD_HASH = new Uint8Array([0x42, 0x13, 0x37]);

// The Gadget's server code: a real Durable Object with its own (facet) SQLite-backed
// storage. `ping` proves code execution; `setValue`/`getValue` prove durable state.
const GADGET_CODE = `
import { DurableObject } from "cloudflare:workers";

export class Gadget extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx = ctx;
  }

  async ping() {
    return "pong";
  }

  async setValue(key, value) {
    await this.ctx.storage.put("e2e:" + key, value);
    return true;
  }

  async getValue(key) {
    const v = await this.ctx.storage.get("e2e:" + key);
    return v === undefined ? null : v;
  }
}
`;

function fail(message) {
  console.error(`E2E FAIL: ${message}`);
  process.exit(1);
}

function check(condition, message) {
  if (!condition) fail(message);
  console.log(`  ok: ${message}`);
}

function connect() {
  const wsUrl = new URL("/api", BASE_URL);
  wsUrl.protocol = wsUrl.protocol === "https:" ? "wss:" : "ws:";
  return newWebSocketRpcSession(wsUrl.toString());
}

function buildCodeUpdate(code, rootName) {
  const doc = new Y.Doc();
  doc.getMap(rootName).set("server.js", new Y.Text(code));
  return Y.encodeStateAsUpdateV2(doc);
}

async function main() {
  if (PHASE !== "create" && PHASE !== "verify") {
    fail(`usage: e2e-selfhost.mjs <create|verify> (got "${PHASE}")`);
  }

  console.log(`[e2e-selfhost] phase=${PHASE} base=${BASE_URL} user=${USER}`);

  // The transport must not depend on any Cloudflare credential or remote binding.
  const cfEnv = Object.keys(process.env).filter(
      k => k.startsWith("CLOUDFLARE_") || k === "CF_API_TOKEN" || k === "CF_ACCOUNT_ID");
  check(cfEnv.length === 0,
      `no Cloudflare credentials required (env has: ${cfEnv.join(", ") || "none"})`);

  const session = connect();
  let token;
  try {
    token = await session.createAccount(USER, "E2E User", PASSWORD_HASH);
    if (token === null) {
      // Account already exists from a previous run — sign back in.
      token = await session.login(USER, PASSWORD_HASH);
      check(token !== null, `login for existing account ${USER}`);
      console.log("  note: reused existing account");
    } else {
      check(true, `created account ${USER}`);
    }
    check(token !== null, "session token minted");

    const auth = await session.authenticate(token);
    check(auth !== null, "authenticated session established");

    if (PHASE === "create") {
      const overseer = await auth.newGadget();
      check(overseer !== null, "workspace created (Overseer DO)");

      const meta = await overseer.getMetadata();
      check(typeof meta.id === "string" && meta.id.length > 0,
          `workspace metadata readable (id=${meta.id})`);
      const gadgetId = meta.id;

      const reopened = await auth.openGadget(gadgetId);
      check(reopened !== null, "workspace reopened (activates listing)");

      const gadget = await overseer.createGadget("My Gadget");
      check(gadget !== null, "gadget workpiece created");
      const workpieceId = await gadget.getId();
      check(typeof workpieceId === "number" && Number.isInteger(workpieceId),
          `gadget workpiece id (${workpieceId})`);

      await overseer.updateCode(buildCodeUpdate(GADGET_CODE, String(workpieceId)));
      check(true, "gadget server.js written via Yjs update");

      // updateCode asynchronously bumps the workspace's last-active time on the user DO,
      // which is what makes it visible in listGadgets (isFullyCreated). Poll briefly.
      let listed = [];
      for (let i = 0; i < 200 && listed.length === 0; i++) {
        listed = await auth.listGadgets();
        if (listed.length === 0) await new Promise(r => setTimeout(r, 50));
      }
      check(listed.length > 0, `workspace appears in listGadgets (${listed.length} total)`);
      const entry = listed[listed.length - 1];
      check(typeof entry.id === "string" && entry.id.length > 0,
          `workspace id readable (id=${entry.id})`);
      check(entry.id === gadgetId, "listGadgets id matches overseer metadata id");

      const facet = await gadget.connectToGadget();
      check(facet !== null, "gadget facet RPC opened (dynamic worker loaded)");

      const ping = await facet.ping();
      check(ping === "pong", `gadget server code executed in workerd (ping -> "${ping}")`);

      const written = await facet.setValue("marker", "hello-selfhost");
      check(written === true, "gadget wrote state to its own facet SQLite storage");

      const readBack = await facet.getValue("marker");
      check(readBack === "hello-selfhost",
          `state read back within same process ("${readBack}")`);

      writeFileSync(STATE_FILE, JSON.stringify({ gadgetId, workpieceId }));
      console.log(`[e2e-selfhost] phase=create PASS; state file: ${STATE_FILE}`);
      console.log("  NEXT: restart the backend process, then run the same command with 'verify'.");
    } else {
      // ---- verify: after a server restart ----
      check(existsSync(STATE_FILE), `state file ${STATE_FILE} exists (run 'create' first)`);
      const saved = JSON.parse(readFileSync(STATE_FILE, "utf8"));
      const { gadgetId, workpieceId } = saved;
      check(typeof workpieceId === "number" || typeof workpieceId === "string",
          "state file carries the gadget workpiece id");

      const list = await auth.listGadgets();
      check(list.some(g => g.id === gadgetId),
          `workspace survived restart (found ${list.length} workspace(s) in listGadgets)`);

      const overseer = await auth.openGadget(gadgetId);
      check(overseer !== null, "workspace reopened after restart");

      const gadget = await overseer.getGadget(workpieceId);
      const facet = await gadget.connectToGadget();
      check(facet !== null, "gadget facet reopened after restart");

      const ping = await facet.ping();
      check(ping === "pong", `gadget code still executes after restart (ping -> "${ping}")`);

      const marker = await facet.getValue("marker");
      check(marker === "hello-selfhost",
          `pre-restart state survived restart (marker="${marker}")`);

      const written = await facet.setValue("after-restart", "still-alive");
      check(written === true, "post-restart write accepted");

      const readBack = await facet.getValue("after-restart");
      check(readBack === "still-alive", "post-restart write read back");

      console.log(`[e2e-selfhost] phase=verify PASS — state survived restart and gadget code runs.`);
    }
  } finally {
    session[Symbol.dispose]?.();
  }
}

main().catch(error => {
  console.error("E2E FAIL:", error);
  process.exit(1);
});
