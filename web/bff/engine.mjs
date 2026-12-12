/**
 * Deterministic BFF Engine for Real Estate Valuation & Trade-Area Catchment GIS.
 * Supports both production API upstream forwarding and built-in deterministic execution.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_PATH = path.resolve(__dirname, "../../fixtures/reference_geometries.json");

export function loadFixtures() {
  return JSON.parse(fs.readFileSync(FIXTURES_PATH, "utf-8"));
}

const initialFixtures = loadFixtures();

export const bffState = {
  defaultIsolationMode: "DEPLOYMENT_STAMP",
  tenants: new Map(initialFixtures.tenants.map((t) => [t.tenant_id, structuredClone(t)])),
  runs: new Map(),
  reviews: [],
  piiAuditLogs: [],
  shreddedParcels: new Set(),
};

export function shortestNetworkSteps(r1, c1, r2, c2, bridgeRow = 1, riverWestMaxCol = 3, bridgeOpen = true) {
  const side1 = c1 <= riverWestMaxCol ? 0 : 1;
  const side2 = c2 <= riverWestMaxCol ? 0 : 1;
  if (side1 === side2) {
    return Math.abs(r1 - r2) + Math.abs(c1 - c2);
  }
  if (!bridgeOpen) {
    return 999999;
  }
  if (side1 === 0) {
    const toWestBridge = Math.abs(r1 - bridgeRow) + Math.abs(c1 - riverWestMaxCol);
    const fromEastBridge = Math.abs(r2 - bridgeRow) + Math.abs(c2 - (riverWestMaxCol + 1));
    return toWestBridge + 1 + fromEastBridge;
  }
  const toEastBridge = Math.abs(r1 - bridgeRow) + Math.abs(c1 - (riverWestMaxCol + 1));
  const fromWestBridge = Math.abs(r2 - bridgeRow) + Math.abs(c2 - riverWestMaxCol);
  return toEastBridge + 1 + fromWestBridge;
}

export function evaluateValuation({
  tenant_id = "tenant-mitsui-stamp",
  as_of = "2026-10-01",
  known_at = "2026-10-01",
  radius_m = 600,
  area_m2 = 150,
  zone_category = "residential",
  land_type = "vacant_land",
  release_id = "rel-2026-q4",
  created_by = "analyst-tanaka",
} = {}) {
  const fixtures = loadFixtures();
  const canonicalPayload = JSON.stringify({
    area_m2: Number(area_m2),
    as_of,
    known_at,
    land_type,
    radius_m: Number(radius_m),
    release_id,
    tenant_id,
    zone_category,
  });
  const input_hash = crypto.createHash("sha256").update(canonicalPayload).digest("hex");
  const run_id = `val-${input_hash.slice(0, 12)}`;

  const evidences = [];
  const adoptedUnits = [];
  const adoptedIds = [];

  for (const s of fixtures.comparable_sales) {
    const dist = Number(s.distance_m);
    const adjUnit = Number((s.base_unit_man_yen * s.time_adj_factor).toFixed(4));
    let adopted = false;
    let reason_code = "";
    let reason = "";

    if (dist > radius_m) {
      reason_code = "EXCLUDED_OUTSIDE_RADIUS";
      reason = `検索半径外（${dist}m > ${radius_m}m）`;
    } else if (s.zone_category !== zone_category) {
      reason_code = "EXCLUDED_ZONE_MISMATCH";
      reason = `用途地域不一致（事例は${s.zone_category} / 対象地は${zone_category}）`;
    } else if (s.land_type !== land_type) {
      reason_code = "EXCLUDED_LAND_TYPE_MISMATCH";
      reason = `類型不一致（${s.land_type} != ${land_type}）`;
    } else if (s.tx_end_date > as_of) {
      reason_code = "EXCLUDED_TX_AFTER_AS_OF";
      reason = `評価基準日後の取引（取引日 ${s.tx_end_date} > as_of ${as_of}）`;
    } else if (s.published_at > known_at) {
      reason_code = "EXCLUDED_PUBLISHED_AFTER_KNOWN_AT";
      reason = `情報締切後公表（取引日 ${s.tx_end_date} / 公表日 ${s.published_at} > known_at ${known_at}）`;
    } else if (s.precision_level !== "verified_point") {
      reason_code = "EXCLUDED_LOW_PRECISION";
      reason = `位置精度不足（${s.precision_level}）`;
    } else {
      adopted = true;
      reason_code = "ADOPTED";
      reason = `採用（距離 ${dist}m・同一用途・時点修正 ${s.time_adj_factor.toFixed(2)}）`;
      adoptedUnits.push(adjUnit);
      adoptedIds.push(s.sale_id);
    }

    const isShredded = bffState.shreddedParcels.has(`${tenant_id}:${s.parcel_pseudo_id}`);
    evidences.push({
      sale_id: s.sale_id,
      parcel_pseudo_id: s.parcel_pseudo_id,
      distance_m: dist,
      zone_category: s.zone_category,
      land_type: s.land_type,
      tx_end_date: s.tx_end_date,
      published_at: s.published_at,
      base_unit_man_yen: s.base_unit_man_yen,
      time_adj_factor: s.time_adj_factor,
      adjusted_unit_man_yen: adjUnit,
      adopted,
      reason_code,
      reason,
      lot_number_masked: isShredded ? "[CRYPTO-SHREDDED]" : s.pii_vault.lot_number_masked,
      owner_name_masked: isShredded ? "[CRYPTO-SHREDDED]" : s.pii_vault.owner_name_masked,
      svg_x: s.svg_x,
      svg_y: s.svg_y,
    });
  }

  const sortedUnits = [...adoptedUnits].sort((a, b) => a - b);
  let status = "completed";
  let median_unit_man_yen = 0;
  let total_man_yen = 0;
  let range_min_man_yen = 0;
  let range_max_man_yen = 0;

  if (sortedUnits.length < 3) {
    status = "insufficient_evidence";
  } else {
    const n = sortedUnits.length;
    median_unit_man_yen =
      n % 2 === 1
        ? sortedUnits[Math.floor(n / 2)]
        : Number(((sortedUnits[n / 2 - 1] + sortedUnits[n / 2]) / 2).toFixed(4));
    total_man_yen = Number((median_unit_man_yen * area_m2).toFixed(2));
    range_min_man_yen = Number((sortedUnits[0] * area_m2).toFixed(2));
    range_max_man_yen = Number((sortedUnits[n - 1] * area_m2).toFixed(2));
  }

  const adoptedDesc = evidences
    .filter((e) => e.adopted)
    .map((e) => `事例${e.sale_id}（${e.distance_m}m・補正後 ${e.adjusted_unit_man_yen.toFixed(2)}万円/m²）`)
    .join("、");
  const excludedDesc = evidences
    .filter((e) => !e.adopted)
    .map((e) => `事例${e.sale_id}（${e.reason}）`)
    .join("、");

  const summary_ja =
    status !== "completed"
      ? `基準日 ${as_of}（情報締切 ${known_at}）・半径 ${radius_m}m 内の適格事例が ${adoptedIds.length} 件（最小3件未満）のため、自動算定を保留（insufficient_evidence）しました。`
      : `対象地（${area_m2}m²・${zone_category}）について、評価基準日 ${as_of}・情報締切日 ${known_at}（Dataset Release: ${release_id}）に基づき検証した結果、${adoptedDesc} の計 ${adoptedIds.length} 件を採用しました。一方、${excludedDesc} は規則により除外されています。採用中央値 ${median_unit_man_yen.toFixed(2)} 万円/m² より、試算価格 ${total_man_yen.toLocaleString("ja-JP", { minimumFractionDigits: 1, maximumFractionDigits: 1 })} 万円（レンジ ${range_min_man_yen.toLocaleString("ja-JP")}〜${range_max_man_yen.toLocaleString("ja-JP")} 万円）と算定されました。`;

  const result = {
    run_id,
    tenant_id,
    run_kind: "valuation",
    status,
    input_hash,
    as_of,
    known_at,
    release_id,
    rule_version: "val-rule-2026.1",
    created_by,
    subject: { area_m2: Number(area_m2), radius_m: Number(radius_m), zone_category, land_type },
    adopted_ids: adoptedIds,
    adopted_count: adoptedIds.length,
    median_unit_man_yen,
    unit_price_yen: Math.round(median_unit_man_yen * 10000),
    total_man_yen,
    total_price_yen: Math.round(total_man_yen * 10000),
    range_min_man_yen,
    range_max_man_yen,
    min_price_yen: Math.round(range_min_man_yen * 10000),
    max_price_yen: Math.round(range_max_man_yen * 10000),
    evidences,
    ai_narrative: {
      guardrail_mode: "GROUNDED_EVIDENCE_ONLY",
      llm_numeric_mutation_allowed: false,
      summary_ja,
      cited_sale_ids: evidences.map((e) => e.sale_id),
    },
  };

  bffState.runs.set(run_id, result);
  return result;
}

export function evaluateCatchment({
  tenant_id = "tenant-mitsui-stamp",
  cutoff_minutes = 10,
  bridge_open = true,
  geometry_mode = "network",
  store_a = [3, 3],
  store_b = [1, 5],
} = {}) {
  const fixtures = loadFixtures();
  const grid = fixtures.catchment_grid.populations;
  const stepMinutes = 2.5;
  const maxSteps = Math.round(Number(cutoff_minutes) / stepMinutes);

  const [rA, cA] = store_a.map(Number);
  const [rB, cB] = store_b.map(Number);

  let pop_a = 0;
  let pop_b = 0;
  let pop_overlap = 0;
  let pop_union = 0;
  let pop_added_b = 0;
  const cells = [];

  for (let r = 0; r < grid.length; r++) {
    for (let c = 0; c < grid[r].length; c++) {
      const pop = Number(grid[r][c]);
      const stepsA =
        geometry_mode === "euclidean"
          ? Math.abs(r - rA) + Math.abs(c - cA)
          : shortestNetworkSteps(rA, cA, r, c, 1, 3, bridge_open);
      const stepsB =
        geometry_mode === "euclidean"
          ? Math.abs(r - rB) + Math.abs(c - cB)
          : shortestNetworkSteps(rB, cB, r, c, 1, 3, bridge_open);

      const inA = stepsA <= maxSteps;
      const inB = stepsB <= maxSteps;
      const wA = inA ? 1 : 0;
      const wB = inB ? 1 : 0;
      const wOv = inA && inB ? 1 : 0;
      const wUn = inA || inB ? 1 : 0;
      const wAddB = inB && !inA ? 1 : 0;

      pop_a += pop * wA;
      pop_b += pop * wB;
      pop_overlap += pop * wOv;
      pop_union += pop * wUn;
      pop_added_b += pop * wAddB;

      let category = "OUTSIDE";
      if (inA && inB) category = "OVERLAP";
      else if (inA) category = "A_ONLY";
      else if (inB) category = "B_ONLY";

      cells.push({
        mesh_code: `M-${r + 1}-${c + 1}`,
        row: r,
        col: c,
        population: pop,
        minutes_from_a: stepsA < 999 ? Number((stepsA * stepMinutes).toFixed(1)) : null,
        minutes_from_b: stepsB < 999 ? Number((stepsB * stepMinutes).toFixed(1)) : null,
        weight_a: wA,
        weight_b: wB,
        added_pop: pop * wAddB,
        category,
      });
    }
  }

  const run_id = `cat-${cutoff_minutes}m-${bridge_open ? "bridge" : "nobridge"}-${geometry_mode}`;
  const result = {
    run_id,
    tenant_id,
    run_kind: "catchment",
    cutoff_minutes: Number(cutoff_minutes),
    bridge_open: Boolean(bridge_open),
    geometry_mode,
    store_a: { row: rA, col: cA },
    store_b: { row: rB, col: cB },
    pop_a,
    pop_b,
    pop_overlap,
    pop_union,
    pop_added_b,
    naive_sum: pop_a + pop_b,
    overcount_prevented: pop_a + pop_b - pop_union,
    conservation_holds: pop_union === pop_a + pop_added_b && pop_union === pop_a + pop_b - pop_overlap,
    cells,
  };
  bffState.runs.set(run_id, result);
  return result;
}
