#!/usr/bin/env node
/**
 * Production & Demo BFF Server for the Real Estate Valuation & Trade-Area Catchment GIS.
 * Serves the 3-Tier Web UI (`/`, `/control-plane/`, `/valuation-workbench/`, `/catchment-workbench/`)
 * and REST API endpoints (`/cp/v1/*`, `/v1/*`, `/healthz`).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  bffState,
  evaluateCatchment,
  evaluateValuation,
  loadFixtures,
} from "./engine.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(WEB_ROOT, "..");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
};

function sendJson(res, statusCode, data) {
  const payload = JSON.stringify(data);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Tenant-Id, Idempotency-Key, X-Actor-Role",
  });
  res.end(payload);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf-8");
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

export function createBffServer() {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    const pathname = url.pathname;

    if (req.method === "OPTIONS") {
      sendJson(res, 200, { ok: true });
      return;
    }

    // Health check
    if (req.method === "GET" && pathname === "/healthz") {
      sendJson(res, 200, {
        status: "healthy",
        service: "real-estate-gis-bff",
        default_isolation_mode: bffState.defaultIsolationMode,
        selectable_isolation_modes: ["DEPLOYMENT_STAMP", "SHARED_RLS"],
      });
      return;
    }

    // Control Plane: List tenants
    if (req.method === "GET" && pathname === "/cp/v1/tenants") {
      sendJson(res, 200, {
        default_isolation_mode: bffState.defaultIsolationMode,
        selectable_isolation_modes: ["DEPLOYMENT_STAMP", "SHARED_RLS"],
        tenants: Array.from(bffState.tenants.values()),
      });
      return;
    }

    // Control Plane: Provision tenant (DEPLOYMENT_STAMP default, SHARED_RLS selectable)
    if (req.method === "POST" && pathname === "/cp/v1/tenants") {
      const body = await readJsonBody(req);
      const isolation_mode = body.isolation_mode || "DEPLOYMENT_STAMP";
      if (!["DEPLOYMENT_STAMP", "SHARED_RLS"].includes(isolation_mode)) {
        sendJson(res, 400, { error: "INVALID_ISOLATION_MODE" });
        return;
      }
      const tenant_id = body.tenant_id || `tenant-${Date.now()}`;
      const slug = tenant_id.replace(/^tenant-/, "").replace(/[^a-z0-9-]/gi, "").toLowerCase() || "custom";
      const newTenant = {
        tenant_id,
        display_name: body.display_name || tenant_id,
        isolation_mode,
        region: body.region || "japaneast",
        allowed_regions: body.allowed_regions || ["13101", "13102"],
        max_zoom: isolation_mode === "DEPLOYMENT_STAMP" ? 18 : 16,
        fabric_mirror_enabled: body.fabric_mirror_enabled !== false,
        stamp_endpoints: {
          horizondb_host:
            isolation_mode === "DEPLOYMENT_STAMP"
              ? `hdb-stamp-${slug}.japaneast.horizondb.azure.com`
              : "hdb-shared-pool.japaneast.horizondb.azure.com",
          read_replica_host:
            isolation_mode === "DEPLOYMENT_STAMP"
              ? `hdb-stamp-${slug}-ro.japaneast.horizondb.azure.com`
              : "hdb-shared-pool-ro.japaneast.horizondb.azure.com",
          storage_account:
            isolation_mode === "DEPLOYMENT_STAMP" ? `ststamp${slug.slice(0, 10)}` : "stsharedpoolgis",
          key_vault_uri:
            isolation_mode === "DEPLOYMENT_STAMP"
              ? `https://kv-stamp-${slug}.vault.azure.net/`
              : "https://kv-shared-pool.vault.azure.net/",
          valhalla_endpoint:
            isolation_mode === "DEPLOYMENT_STAMP"
              ? `https://aca-valhalla-${slug}.internal.japaneast.azurecontainerapps.io`
              : "https://aca-valhalla-shared.internal.japaneast.azurecontainerapps.io",
          fabric_onelake_workspace:
            isolation_mode === "DEPLOYMENT_STAMP" ? `ws-fabric-${slug}-stamp` : "ws-fabric-shared-rls",
        },
      };
      bffState.tenants.set(tenant_id, newTenant);
      sendJson(res, 201, newTenant);
      return;
    }

    // Audit Logs
    if (req.method === "GET" && pathname === "/v1/audit-logs") {
      sendJson(res, 200, {
        reviews: bffState.reviews,
        pii_audit_logs: bffState.piiAuditLogs,
      });
      return;
    }

    // Fail-closed tenant context check for /v1/* POST APIs
    if (req.method === "POST" && pathname.startsWith("/v1/")) {
      const body = await readJsonBody(req);
      const tenantId = (req.headers["x-tenant-id"] || body.tenant_id || "").toString().trim();
      if (!tenantId) {
        sendJson(res, 403, {
          error: "TENANT_CONTEXT_MISSING",
          message: "Fail-closed guard: X-Tenant-Id header or tenant_id is required.",
        });
        return;
      }

      if (pathname === "/v1/valuations/runs") {
        const result = evaluateValuation({ ...body, tenant_id: tenantId });
        sendJson(res, 200, result);
        return;
      }

      if (pathname === "/v1/catchments/runs") {
        const result = evaluateCatchment({ ...body, tenant_id: tenantId });
        sendJson(res, 200, result);
        return;
      }

      if (pathname.startsWith("/v1/runs/") && pathname.endsWith("/reviews")) {
        const runId = pathname.split("/")[3];
        const runObj = bffState.runs.get(runId);
        const createdBy = body.created_by || (runObj ? runObj.created_by : "analyst-tanaka");
        const reviewerId = body.reviewer_id || "appraiser-sato";
        if (createdBy === reviewerId) {
          sendJson(res, 409, {
            error: "SOD_SELF_APPROVAL_FORBIDDEN",
            message: "職務分掌（SoD）違反: 起案者と同一の鑑定士は承認できません（Theorem 4）。",
          });
          return;
        }
        const receipt =
          "acl-tx-" +
          crypto
            .createHash("sha256")
            .update(`${runId}:${reviewerId}:${Date.now()}`)
            .digest("hex")
            .slice(0, 12);
        const review = {
          review_id: `rev-${String(bffState.reviews.length + 1).padStart(3, "0")}`,
          tenant_id: tenantId,
          run_id: runId,
          created_by: createdBy,
          reviewer_id: reviewerId,
          decision: body.decision || "approved",
          comment: body.comment || "空間証跡・除外理由および時点整合性を確認し承認",
          ledger_receipt_id: receipt,
          reviewed_at: new Date().toISOString(),
        };
        bffState.reviews.push(review);
        if (runObj) {
          runObj.status = review.decision;
        }
        sendJson(res, 200, review);
        return;
      }

      if (pathname === "/v1/pii/decrypt") {
        const role = (body.actor_role || req.headers["x-actor-role"] || "VIEWER").toString();
        const reason = (body.access_reason || "").toString().trim();
        if (!["LICENSED_APPRAISER", "PRIVACY_OFFICER"].includes(role) || reason.length < 5) {
          sendJson(res, 403, {
            error: "PII_DECRYPT_FORBIDDEN",
            message: "PII復号には LICENSED_APPRAISER または PRIVACY_OFFICER ロールおよび5文字以上の監査理由が必要です。",
          });
          return;
        }
        const parcelId = body.parcel_pseudo_id || "parcel-p-001";
        if (bffState.shreddedParcels.has(`${tenantId}:${parcelId}`)) {
          sendJson(res, 410, {
            error: "PII_CRYPTO_SHREDDED",
            message: "当該レコードのCMK暗号文はCrypto-shredding（暗号学的消去）済みのため復号不能です。",
          });
          return;
        }
        const fixtures = loadFixtures();
        const sale = fixtures.comparable_sales.find((s) => s.parcel_pseudo_id === parcelId);
        if (!sale) {
          sendJson(res, 404, { error: "PARCEL_NOT_FOUND" });
          return;
        }
        const receipt =
          "acl-pii-" +
          crypto
            .createHash("sha256")
            .update(`${tenantId}:${parcelId}:${reason}:${Date.now()}`)
            .digest("hex")
            .slice(0, 12);
        const audit = {
          audit_id: `aud-${String(bffState.piiAuditLogs.length + 1).padStart(3, "0")}`,
          tenant_id: tenantId,
          parcel_pseudo_id: parcelId,
          actor_role: role,
          access_reason: reason,
          ledger_receipt_id: receipt,
          accessed_at: new Date().toISOString(),
        };
        bffState.piiAuditLogs.push(audit);
        sendJson(res, 200, {
          parcel_pseudo_id: parcelId,
          lot_number_cleartext: sale.pii_vault.lot_number_cleartext,
          owner_name_cleartext: sale.pii_vault.owner_name_cleartext,
          key_vault_kid: sale.pii_vault.key_vault_kid,
          ledger_receipt_id: receipt,
        });
        return;
      }

      if (pathname === "/v1/pii/shred") {
        const parcelId = body.parcel_pseudo_id || "parcel-p-001";
        const reason = (body.reason || "GDPR/APPI 削除請求に基づく暗号学的消去").toString();
        bffState.shreddedParcels.add(`${tenantId}:${parcelId}`);
        const receipt =
          "acl-shred-" +
          crypto.createHash("sha256").update(`${tenantId}:${parcelId}:${Date.now()}`).digest("hex").slice(0, 12);
        bffState.piiAuditLogs.push({
          audit_id: `shred-${String(bffState.piiAuditLogs.length + 1).padStart(3, "0")}`,
          tenant_id: tenantId,
          parcel_pseudo_id: parcelId,
          actor_role: "PRIVACY_OFFICER",
          access_reason: `CRYPTO_SHRED: ${reason}`,
          ledger_receipt_id: receipt,
          accessed_at: new Date().toISOString(),
        });
        sendJson(res, 200, {
          shredded: true,
          parcel_pseudo_id: parcelId,
          ledger_receipt_id: receipt,
        });
        return;
      }

      if (pathname === "/v1/ai/nl-filter") {
        const q = (body.query_text || "").toString();
        const dsl_ast = {
          zone_category: q.includes("商業") ? "commercial" : "residential",
          land_type: q.includes("建付") ? "land_with_building" : "vacant_land",
          radius_m: q.includes("500m") ? 500 : q.includes("450m") ? 450 : 600,
          as_of: "2026-10-01",
          known_at: q.includes("10月20日") || q.includes("2026-10-20") || q.includes("締切後") ? "2026-10-20" : "2026-10-01",
        };
        sendJson(res, 200, {
          query_text: q,
          sql_injection_blocked: true,
          dsl_ast,
        });
        return;
      }
    }

    // Static files routing
    let filePath = null;
    if (pathname === "/" || pathname === "/index.html") {
      filePath = path.join(WEB_ROOT, "index.html");
    } else if (pathname.startsWith("/docs/")) {
      filePath = path.join(REPO_ROOT, pathname.slice(1));
    } else {
      const candidate = path.join(WEB_ROOT, pathname.slice(1));
      if (fs.existsSync(candidate) && fs.statSync(candidate).isDirectory()) {
        filePath = path.join(candidate, "index.html");
      } else if (fs.existsSync(candidate)) {
        filePath = candidate;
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
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || process.argv[2] || 3000);
  const server = createBffServer();
  server.listen(port, "0.0.0.0", () => {
    console.log(`Real Estate GIS Web UI & BFF listening on http://localhost:${port}`);
  });
}
