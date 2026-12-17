#!/usr/bin/env node
/**
 * Production & Demo BFF Server for the Real Estate Valuation & Trade-Area Catchment GIS.
 *
 * Serves the 3-Tier Web UI (`/`, `/control-plane/`, `/valuation-workbench/`, `/catchment-workbench/`)
 * and proxies all REST API calls (`/cp/v1/*`, `/v1/*`, `/healthz`, `/readyz`) to the
 * single canonical Python API runtime (`api/server.py`, `GIS-04`).
 */

import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createManagedPythonUpstream } from "./engine.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(WEB_ROOT, "..");
const DOCS_ROOT = path.resolve(REPO_ROOT, "docs");
const MAX_BODY_BYTES = 1024 * 1024;
class BodyTooLargeError extends Error {}

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
};

function sendJson(res, statusCode, data) {
  const payload = typeof data === "string" ? data : JSON.stringify(data);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers":
      "Content-Type, Authorization, X-Tenant-Id, Idempotency-Key, X-Actor-Role, X-Actor-Id",
  });
  res.end(payload);
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let bytes = 0;
    req.on("data", (chunk) => {
      if (bytes > MAX_BODY_BYTES) return;
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        chunks.length = 0;
        reject(new BodyTooLargeError());
      } else {
        chunks.push(chunk);
      }
    });
    req.on("end", () => {
      if (bytes <= MAX_BODY_BYTES) resolve(Buffer.concat(chunks, bytes));
    });
    req.on("error", reject);
  });
}

function isApiPath(pathname) {
  return (
    pathname === "/healthz" ||
    pathname === "/readyz" ||
    pathname.startsWith("/cp/v1/") ||
    pathname.startsWith("/control-plane/v1/") ||
    pathname.startsWith("/v1/")
  );
}

export function createBffServer(options = {}) {
  let upstreamPromise = null;
  let resolvedUpstream = null;

  async function getUpstream() {
    if (!upstreamPromise) {
      upstreamPromise = createManagedPythonUpstream(options.upstreamUrl).then((up) => {
        resolvedUpstream = up;
        return up;
      });
    }
    return upstreamPromise;
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    const pathname = url.pathname;

    if (req.method === "OPTIONS") {
      sendJson(res, 200, { ok: true });
      return;
    }

    if (isApiPath(pathname)) {
      try {
        const upstream = await getUpstream();
        const targetUrl = `${upstream.baseUrl}${pathname}${url.search || ""}`;
        const forwardHeaders = {
          Accept: "application/json",
        };
        for (const headerName of [
          "content-type",
          "authorization",
          "x-tenant-id",
          "idempotency-key",
          "x-actor-role",
          "x-actor-id",
        ]) {
          if (req.headers[headerName] !== undefined) {
            forwardHeaders[headerName] = String(req.headers[headerName]);
          }
        }

        const fetchInit = {
          method: req.method,
          headers: forwardHeaders,
        };
        if (req.method !== "GET" && req.method !== "HEAD") {
          fetchInit.body = await readRawBody(req);
        }

        const upstreamRes = await fetch(targetUrl, fetchInit);
        const contentType = upstreamRes.headers.get("content-type");
        if (contentType === "application/vnd.mapbox-vector-tile") {
          const bytes = Buffer.from(await upstreamRes.arrayBuffer());
          res.writeHead(upstreamRes.status, {
            "Content-Type": contentType,
            "Content-Length": bytes.length,
            "Cache-Control": "private, no-store",
          });
          res.end(bytes);
          return;
        }
        const bodyText = await upstreamRes.text();
        sendJson(res, upstreamRes.status, bodyText);
        return;
      } catch (err) {
        if (err instanceof BodyTooLargeError) {
          sendJson(res, 413, { error: "PAYLOAD_TOO_LARGE" });
          return;
        }
        sendJson(res, 502, {
          error: "UPSTREAM_UNAVAILABLE",
          message: err instanceof Error ? err.message : String(err),
        });
        return;
      }
    }

    // Static files routing with path-traversal protection
    let filePath = null;
    if (pathname === "/" || pathname === "/index.html") {
      filePath = path.join(WEB_ROOT, "index.html");
    } else if (pathname.startsWith("/docs/")) {
      const candidate = path.resolve(REPO_ROOT, pathname.slice(1));
      if (candidate.startsWith(DOCS_ROOT + path.sep)) {
        filePath = candidate;
      }
    } else {
      const candidate = path.resolve(WEB_ROOT, pathname.slice(1));
      if (candidate.startsWith(WEB_ROOT + path.sep)) {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isDirectory()) {
          filePath = path.join(candidate, "index.html");
        } else if (fs.existsSync(candidate)) {
          filePath = candidate;
        }
      }
    }

    if (filePath && fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
      const ext = path.extname(filePath);
      res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
      fs.createReadStream(filePath).pipe(res);
      return;
    }

    sendJson(res, 404, { error: "NOT_FOUND", path: pathname });
  });

  server.on("close", () => {
    if (resolvedUpstream) {
      resolvedUpstream.close();
    } else if (upstreamPromise) {
      upstreamPromise.then((up) => up.close()).catch(() => {});
    }
  });

  return server;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || process.argv[2] || 3000);
  const server = createBffServer();
  server.listen(port, "0.0.0.0", () => {
    console.log(`Real Estate GIS Web UI & BFF listening on http://localhost:${port}`);
  });
}

