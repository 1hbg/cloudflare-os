// Self-hosted KV + R2 binding services for the standalone workerd runner.
//
// workerd supports `kvNamespace` and `r2Bucket` bindings natively (see
// workerd.capnp: kvNamespace @11 / r2Bucket @12 ServiceDesignator) — the binding
// is an HTTP protocol spoken to the designated service. Miniflare implements the
// server side with internal workers (miniflare/dist/src/workers/kv|r2). This
// module implements the same protocol surface the Cloudflare OS backend needs,
// backed by plain files under the state directory, so the WHOLE state boundary
// (workerd DO SQLite + KV + R2) lives in one directory that the encrypted
// snapshot covers.
//
// Protocol notes (from miniflare's binding workers):
//   KV    GET|PUT|DELETE /<key>[?urlencoded=true&expiration=...&expiration_ttl=...]
//         with CF-KV-Metadata (JSON) header on put; bulk get = POST body
//         {"keys":[...], "type"?, "withMetadata"?} -> {"key": value|null};
//         list = GET /?prefix=&key_count_limit=&cursor= (backend does not use it).
//   R2    PUT|GET / with cf-r2-request JSON header {method, object, ...};
//         errors = status + cf-r2-error header {message, version: 1, v4code}.
//
// Implemented operations: KV get/put/delete/bulk-get/list(minimal); R2
// putObject/getObject/deleteObject/headObject (the backend's full R2 surface).

import { createServer } from "node:http";
import { mkdirSync, readFileSync, writeFileSync, renameSync, rmSync, existsSync, readdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { createHash } from "node:crypto";

const debug = process.env.ENTERPRISE_DEBUG === "1" ? (...a) => console.error("[kv-r2]", ...a) : () => {};

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return null;
  }
}

function atomicWrite(path, data) {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, data);
  renameSync(tmp, path);
}

// ---------------------------------------------------------------------------
// KV namespace server
// ---------------------------------------------------------------------------

export function createKvServer({ dir, name }) {
  mkdirSync(dir, { recursive: true });
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://kv.local");
    try {
      if (req.method === "POST" && req.headers["content-type"]?.includes("json")) {
        // Bulk get: {"keys": [...], "type"?, "withMetadata"?}
        let body = "";
        for await (const chunk of req) body += chunk;
        const parsed = JSON.parse(body);
        if (Array.isArray(parsed.keys)) {
          const out = {};
          for (const key of parsed.keys) {
            const path = join(dir, encodeURIComponent(key));
            const raw = existsSync(path) ? readFileSync(path) : null;
            if (raw === null) { out[key] = null; continue; }
            const meta = readJson(`${path}.meta.json`);
            if (meta?.expiration && meta.expiration <= Math.floor(Date.now() / 1000)) {
              rmSync(path, { force: true }); rmSync(`${path}.meta.json`, { force: true });
              out[key] = null; continue;
            }
            const decoded = raw.toString("utf8");
            out[key] = parsed.withMetadata ? { value: decoded, metadata: meta?.metadata ?? null } : decoded;
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(out));
          return;
        }
        res.writeHead(400); res.end();
        return;
      }

      // Path-based ops: /<key>
      const key = decodeURIComponent(url.pathname.slice(1));
      if (!key) { res.writeHead(400); res.end(); return; }
      const path = join(dir, encodeURIComponent(key));

      if (req.method === "GET") {
        if (!existsSync(path)) { res.writeHead(404); res.end(); return; }
        const meta = readJson(`${path}.meta.json`);
        if (meta?.expiration && meta.expiration <= Math.floor(Date.now() / 1000)) {
          rmSync(path, { force: true }); rmSync(`${path}.meta.json`, { force: true });
          res.writeHead(404); res.end(); return;
        }
        const headers = {};
        if (meta?.metadata) headers["cf-kv-metadata"] = JSON.stringify(meta.metadata);
        if (meta?.expiration) headers["cf-expiration"] = String(meta.expiration);
        res.writeHead(200, headers);
        res.end(readFileSync(path));
        return;
      }

      if (req.method === "PUT") {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const value = Buffer.concat(chunks);
        const meta = { metadata: null, expiration: null };
        try { meta.metadata = JSON.parse(req.headers["cf-kv-metadata"] ?? "null"); } catch { /* ignore */ }
        const ttl = Number(url.searchParams.get("expiration_ttl"));
        const exp = Number(url.searchParams.get("expiration"));
        if (ttl > 0) meta.expiration = Math.floor(Date.now() / 1000) + ttl;
        else if (exp > 0) meta.expiration = exp;
        atomicWrite(path, value);
        atomicWrite(`${path}.meta.json`, JSON.stringify(meta));
        res.writeHead(200); res.end();
        return;
      }

      if (req.method === "DELETE") {
        rmSync(path, { force: true });
        rmSync(`${path}.meta.json`, { force: true });
        res.writeHead(200); res.end();
        return;
      }

      res.writeHead(405); res.end();
    } catch (err) {
      debug("kv error:", err.message);
      res.writeHead(500); res.end();
    }
  });
  return server;
}

// ---------------------------------------------------------------------------
// R2 bucket server
// ---------------------------------------------------------------------------

const R2_ERROR_HEADER = "cf-r2-error";
const R2_META_SIZE_HEADER = "cf-r2-metadata-size";

function objectMetadata({ key, size, etag, uploaded, md5, sha256, httpMetadata, customMetadata }) {
  return {
    name: key,
    version: "1",
    size,
    etag,
    uploaded: (uploaded ?? new Date()).getTime(),
    httpFields: httpMetadata ?? null,
    customFields: Object.entries(customMetadata ?? {}).map(([k, v]) => ({ k, v })),
    checksums: {
      0: md5 ?? "",
      1: "",
      2: sha256 ?? "",
      3: "",
      4: "",
    },
  };
}

async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return Buffer.concat(chunks);
}

export function createR2Server({ dir, name }) {
  mkdirSync(dir, { recursive: true });
  const error = (res, status, v4code, message) => {
    res.writeHead(status, {
      [R2_ERROR_HEADER]: JSON.stringify({ message, version: 1, v4code }),
    });
    res.end();
  };
  // Respond with the prefixed metadata framing the workerd client expects:
  // [metadata JSON][value], with cf-r2-metadata-size = JSON byte length.
  const prefixed = (res, metadata, value) => {
    const json = Buffer.from(JSON.stringify(metadata), "utf8");
    const body = value ? Buffer.concat([json, value]) : json;
    res.writeHead(200, {
      [R2_META_SIZE_HEADER]: String(json.length),
      "content-type": "application/json",
      "content-length": String(body.length),
    });
    res.end(body);
  };

  const server = createServer(async (req, res) => {
    try {
      // Metadata arrives either in the cf-r2-request header (GET-style ops) or
      // as a body prefix whose byte length is cf-r2-metadata-size (PUT ops).
      let requestMeta = null;
      const headerMeta = req.headers["cf-r2-request"];
      const metaSize = Number(req.headers[R2_META_SIZE_HEADER] ?? "NaN");
      let body = null;
      if (headerMeta) {
        requestMeta = JSON.parse(headerMeta);
      } else if (!Number.isNaN(metaSize)) {
        body = await readBody(req);
        requestMeta = JSON.parse(body.subarray(0, metaSize).toString("utf8"));
        body = body.subarray(metaSize);
      } else {
        body = await readBody(req);
      }
      debug("r2 request:", req.method, JSON.stringify(requestMeta ?? null)?.slice(0, 200), "bodyLen:", body?.length);
      if (!requestMeta || typeof requestMeta.object !== "string") {
        error(res, 400, 10029, "Invalid request");
        return;
      }
      const method = requestMeta.method ?? (req.method === "GET" ? "get" : "put");
      const key = requestMeta.object;
      const path = join(dir, encodeURIComponent(key));

      if (method === "put") {
        atomicWrite(path, body);
        const md5 = createHash("md5").update(body).digest("hex");
        const sha256 = createHash("sha256").update(body).digest("hex");
        const meta = {
          httpMetadata: requestMeta.httpMetadata ?? null,
          customMetadata: requestMeta.customMetadata ?? null,
          size: body.length,
          md5,
          sha256,
          uploaded: new Date().toISOString(),
          etag: md5,
        };
        atomicWrite(`${path}.meta.json`, JSON.stringify(meta));
        prefixed(res, objectMetadata({
          key,
          size: meta.size,
          etag: meta.etag,
          uploaded: new Date(meta.uploaded),
          md5: meta.md5,
          sha256: meta.sha256,
          httpMetadata: meta.httpMetadata,
          customMetadata: meta.customMetadata,
        }), null);
        return;
      }

      if (method === "get") {
        if (!existsSync(path)) { error(res, 404, 10007, "NoSuchObject"); return; }
        const meta = readJson(`${path}.meta.json`) ?? {};
        const value = readFileSync(path);
        prefixed(res, objectMetadata({
          key,
          size: meta.size ?? value.length,
          etag: meta.etag ?? createHash("md5").update(value).digest("hex"),
          uploaded: meta.uploaded ? new Date(meta.uploaded) : new Date(),
          md5: meta.md5,
          sha256: meta.sha256,
          httpMetadata: meta.httpMetadata,
          customMetadata: meta.customMetadata,
        }), value);
        return;
      }

      if (method === "head") {
        if (!existsSync(path)) { error(res, 404, 10007, "NoSuchObject"); return; }
        const meta = readJson(`${path}.meta.json`) ?? {};
        const value = readFileSync(path);
        prefixed(res, objectMetadata({
          key, size: meta.size ?? value.length,
          etag: meta.etag ?? "", uploaded: meta.uploaded ? new Date(meta.uploaded) : new Date(),
          md5: meta.md5, sha256: meta.sha256,
          httpMetadata: meta.httpMetadata, customMetadata: meta.customMetadata,
        }), null);
        return;
      }

      if (method === "delete") {
        for (const obj of requestMeta.objects ?? [requestMeta.object]) {
          rmSync(join(dir, encodeURIComponent(obj)), { force: true });
          rmSync(`${join(dir, encodeURIComponent(obj))}.meta.json`, { force: true });
        }
        res.writeHead(200, { [R2_META_SIZE_HEADER]: "0" });
        res.end();
        return;
      }

      if (method === "list") {
        const keys = readdirSync(dir)
            .filter(f => !f.endsWith(".meta.json"))
            .filter(f => !requestMeta.prefix || decodeURIComponent(f).startsWith(requestMeta.prefix));
        const objects = keys.map(k => {
          const meta = readJson(`${join(dir, k)}.meta.json`) ?? {};
          return objectMetadata({
            key: decodeURIComponent(k), size: meta.size ?? 0, etag: meta.etag ?? "",
            uploaded: meta.uploaded ? new Date(meta.uploaded) : new Date(),
            md5: meta.md5, sha256: meta.sha256,
          });
        });
        prefixed(res, { objects, truncated: false, cursor: null }, null);
        return;
      }

      debug("r2 unsupported method:", method);
      error(res, 501, 10029, `Unsupported R2 method: ${method}`);
    } catch (err) {
      debug("r2 error:", err.message);
      error(res, 500, 10001, "InternalError");
    }
  });
  return server;
}
