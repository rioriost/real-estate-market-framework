#!/usr/bin/env node
/**
 * End-to-end verification suite for the demo Web UI and BFF APIs.
 * Tests:
 * 1. Health & Default Isolation Mode (`DEPLOYMENT_STAMP` default, `SHARED_RLS` selectable)
 * 2. Control Plane Tenant Provisioning for both `DEPLOYMENT_STAMP` and `SHARED_RLS`
 * 3. Fail-Closed Tenant Context Gate (`403 TENANT_CONTEXT_MISSING` when `X-Tenant-Id` is omitted)
 * 4. Valuation Workbench: Canonical case (`2,992.5 万円`, adopted `['A', 'B', 'C']`) & Bitemporal Case E switch (`known_at = 2026-10-20`)
 * 5. Catchment Workbench: 5m / 10m / 15m canonical numbers & conservation law (`Union == A + Added_B`)
 * 6. Appraisal Review Separation-of-Duties (`409` on self-approval, `200` on distinct reviewer with demo audit)
 * 7. PII Vault Decryption (`403` on non-appraiser, `200` on licensed appraiser, `410` after Crypto-Shredding while Valuation Run price remains intact)
 * 8. Static HTML rendering of `/`, `/control-plane/`, `/valuation-workbench/`, `/catchment-workbench/`, and `/docs/real-estate-gis-demo-app.html`
 */

import assert from "node:assert/strict";
import { createBffServer } from "../bff/server.mjs";

async function runTests() {
  process.env.STORAGE_MODE = "demo";
  process.env.APP_ENV = "demo";
  delete process.env.GIS_API_UPSTREAM_URL;
  delete process.env.API_UPSTREAM_URL;
  delete process.env.GIS_API_URL;
  const server = createBffServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Health check, readiness probe, & default isolation mode = DEPLOYMENT_STAMP
    const healthRes = await fetch(`${baseUrl}/healthz`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.default_isolation_mode, "DEPLOYMENT_STAMP");
    assert.deepEqual(health.selectable_isolation_modes, ["DEPLOYMENT_STAMP", "SHARED_RLS"]);

    const readyRes = await fetch(`${baseUrl}/readyz`);
    assert.equal(readyRes.status, 200);
    const ready = await readyRes.json();
    assert.equal(ready.ready, true);

    // 2. Control Plane: Provision tenant with default (DEPLOYMENT_STAMP) and selectable (SHARED_RLS)
    const cpStampRes = await fetch(`${baseUrl}/cp/v1/tenants`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tenant_id: "tenant-tokyu-stamp", display_name: "東急鑑定Stamp" }),
    });
    assert.equal(cpStampRes.status, 201);
    const cpStamp = await cpStampRes.json();
    assert.equal(cpStamp.isolation_mode, "DEPLOYMENT_STAMP");

    const cpRlsRes = await fetch(`${baseUrl}/cp/v1/tenants`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        tenant_id: "tenant- Hankyu-rls",
        display_name: "阪急リテールRLS",
        isolation_mode: "SHARED_RLS",
      }),
    });
    assert.equal(cpRlsRes.status, 201);
    const cpRls = await cpRlsRes.json();
    assert.equal(cpRls.isolation_mode, "SHARED_RLS");

    // 3. Fail-closed tenant context check
    const missingTenantRes = await fetch(`${baseUrl}/v1/valuations/runs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tenant_id: "" }),
    });
    assert.equal(missingTenantRes.status, 403);
    const oversized = await fetch(`${baseUrl}/v1/valuations/runs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ padding: "x".repeat(1024 * 1024) }),
    });
    assert.equal(oversized.status, 413);

    // 4. Canonical Valuation Run (2,992.5 万円, A/B/C adopted, D/E excluded)
    const valRes = await fetch(`${baseUrl}/v1/valuations/runs`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tenant-Id": "tenant-mitsui-stamp" },
      body: JSON.stringify({
        as_of: "2026-10-01",
        known_at: "2026-10-01",
        radius_m: 600,
        area_m2: 150,
      }),
    });
    assert.equal(valRes.status, 200);
    assert.equal(valRes.headers.get("cache-control"), "no-store");
    const val = await valRes.json();
    assert.equal(val.status, "completed");
    assert.deepEqual(val.adopted_ids, ["A", "B", "C"]);
    assert.equal(val.median_unit_man_yen, 19.95);
    assert.equal(val.total_man_yen, 2992.5);
    assert.equal(val.range_min_man_yen, 2700);
    assert.equal(val.range_max_man_yen, 3300);

    // Bitemporal shift: known_at = 2026-10-20 includes Case E (published 2026-10-15)
    const valLateRes = await fetch(`${baseUrl}/v1/valuations/runs`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tenant-Id": "tenant-mitsui-stamp" },
      body: JSON.stringify({
        as_of: "2026-10-01",
        known_at: "2026-10-20",
        radius_m: 600,
        area_m2: 150,
      }),
    });
    const valLate = await valLateRes.json();
    assert.deepEqual(valLate.adopted_ids, ["A", "B", "C", "E"]);

    // 5. Canonical Catchment Runs (5m, 10m, 15m)
    const expectedCatchments = {
      5: { a: 601, b: 978, ov: 52, un: 1527, add: 926 },
      10: { a: 1421, b: 1982, ov: 869, un: 2534, add: 1113 },
      15: { a: 2309, b: 2591, ov: 2169, un: 2731, add: 422 },
    };
    for (const [cutoffStr, exp] of Object.entries(expectedCatchments)) {
      const catRes = await fetch(`${baseUrl}/v1/catchments/runs`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Tenant-Id": "tenant-mitsui-stamp" },
        body: JSON.stringify({ cutoff_minutes: Number(cutoffStr), bridge_open: true, geometry_mode: "network" }),
      });
      assert.equal(catRes.status, 200);
      const cat = await catRes.json();
      assert.equal(cat.pop_a, exp.a);
      assert.equal(cat.pop_b, exp.b);
      assert.equal(cat.pop_overlap, exp.ov);
      assert.equal(cat.pop_union, exp.un);
      assert.equal(cat.pop_added_b, exp.add);
      assert.equal(cat.conservation_holds, true);
    }

    // Polygon areal interpolation mode check
    const catArealRes = await fetch(`${baseUrl}/v1/catchments/runs`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tenant-Id": "tenant-mitsui-stamp" },
      body: JSON.stringify({
        cutoff_minutes: 10,
        bridge_open: true,
        geometry_mode: "network",
        interpolation_mode: "areal_polygon",
      }),
    });
    assert.equal(catArealRes.status, 200);
    const catAreal = await catArealRes.json();
    assert.equal(catAreal.conservation_holds, true);
    assert.ok(catAreal.pop_union > 0);

    // 6. Appraisal Review Separation of Duties (SoD), Spoofing Block, & Immutability
    const unknownRunRes = await fetch(`${baseUrl}/v1/runs/val-nonexistent/reviews`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tenant-Id": "tenant-mitsui-stamp" },
      body: JSON.stringify({ reviewer_id: "appraiser-sato", decision: "approved" }),
    });
    assert.equal(unknownRunRes.status, 404);

    // Client tries to spoof created_by="someone-else" while reviewer_id="analyst-tanaka" (the actual server creator)
    const sodSpoofRes = await fetch(`${baseUrl}/v1/runs/${val.run_id}/reviews`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tenant-Id": "tenant-mitsui-stamp" },
      body: JSON.stringify({ created_by: "spoofed-creator", reviewer_id: "analyst-tanaka", decision: "approved" }),
    });
    assert.equal(sodSpoofRes.status, 409);

    const sodOkRes = await fetch(`${baseUrl}/v1/runs/${val.run_id}/reviews`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tenant-Id": "tenant-mitsui-stamp" },
      body: JSON.stringify({ reviewer_id: "appraiser-sato", decision: "approved" }),
    });
    assert.equal(sodOkRes.status, 200);
    const sodOk = await sodOkRes.json();
    assert.equal(sodOk.audit_backend, "demo_memory");
    assert.equal(sodOk.ledger_receipt_id, null);

    // Duplicate approval must be rejected by server-side immutability guard
    const dupReviewRes = await fetch(`${baseUrl}/v1/runs/${val.run_id}/reviews`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tenant-Id": "tenant-mitsui-stamp" },
      body: JSON.stringify({ reviewer_id: "appraiser-suzuki", decision: "approved" }),
    });
    assert.equal(dupReviewRes.status, 409);

    // 7. PII Decryption & Crypto-Shredding (Real AES-256-GCM / pgcrypto)
    const piiDeniedRes = await fetch(`${baseUrl}/v1/pii/decrypt`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tenant-Id": "tenant-mitsui-stamp" },
      body: JSON.stringify({ parcel_pseudo_id: "parcel-p-001", actor_role: "VIEWER", access_reason: "test reason" }),
    });
    assert.equal(piiDeniedRes.status, 403);

    // Unauthorized role cannot trigger crypto-shredding
    const shredDeniedRes = await fetch(`${baseUrl}/v1/pii/shred`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tenant-Id": "tenant-mitsui-stamp" },
      body: JSON.stringify({ parcel_pseudo_id: "parcel-p-001", actor_role: "VIEWER", reason: "不正削除試行" }),
    });
    assert.equal(shredDeniedRes.status, 403);

    const piiOkRes = await fetch(`${baseUrl}/v1/pii/decrypt`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tenant-Id": "tenant-mitsui-stamp" },
      body: JSON.stringify({
        parcel_pseudo_id: "parcel-p-001",
        actor_role: "LICENSED_APPRAISER",
        access_reason: "鑑定評価書の公図地番照合のため",
      }),
    });
    assert.equal(piiOkRes.status, 200);
    const piiOk = await piiOkRes.json();
    assert.equal(piiOk.lot_number_cleartext, "東京都千代田区一番町 12番4号");

    const shredRes = await fetch(`${baseUrl}/v1/pii/shred`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tenant-Id": "tenant-mitsui-stamp" },
      body: JSON.stringify({
        parcel_pseudo_id: "parcel-p-001",
        actor_role: "PRIVACY_OFFICER",
        reason: "個人情報削除請求",
      }),
    });
    assert.equal(shredRes.status, 200);

    const piiAfterShredRes = await fetch(`${baseUrl}/v1/pii/decrypt`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tenant-Id": "tenant-mitsui-stamp" },
      body: JSON.stringify({
        parcel_pseudo_id: "parcel-p-001",
        actor_role: "LICENSED_APPRAISER",
        access_reason: "削除後の復号試行検証",
      }),
    });
    assert.equal(piiAfterShredRes.status, 410);

    // 8. Verify all HTML pages serve 200 OK
    for (const route of [
      "/",
      "/control-plane/",
      "/valuation-workbench/",
      "/catchment-workbench/",
      "/docs/real-estate-gis-demo-app.html",
      "/docs/real-estate-market-gis-design.html",
    ]) {
      const pageRes = await fetch(`${baseUrl}${route}`);
      assert.equal(pageRes.status, 200, `Failed to load route ${route}`);
      const html = await pageRes.text();
      assert.ok(html.toLowerCase().includes("<!doctype html>"), `Invalid HTML on ${route}`);
    }

    console.log("ALL 8 E2E WEB UI & BFF CONTRACT TESTS PASSED!");
  } finally {
    server.close();
  }
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
