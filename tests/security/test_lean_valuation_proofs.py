"""The source bridge fails closed without depending on a Lean installation."""

from pathlib import Path

import pytest

from tests.security import lean_valuation_proofs as proofs

ROOT = Path(__file__).resolve().parents[2]
SOURCE_PATHS = proofs.VALUATION_SOURCE, proofs.POSTGIS_SOURCE, proofs.VERIFIER, proofs.SQL_SOURCE


@pytest.fixture
def sources() -> dict[str, str]:
    return {path: (ROOT / path).read_text(encoding="utf-8") for path in SOURCE_PATHS}


@pytest.mark.parametrize(("path", "original", "replacement", "error"), [
    (proofs.VALUATION_SOURCE, "known_at_dt = parse_iso_date(known_at)", "known_at_dt = parse_iso_date(as_of)",
     "inputs and empty accumulators"),
    (proofs.VALUATION_SOURCE, 'pub_dt = parse_iso_date(s["published_at"])', 'pub_dt = parse_iso_date(s["tx_end_date"])',
     "candidate date and precision binding"),
    (proofs.VALUATION_SOURCE, "elif pub_dt > known_at_dt:", "elif pub_dt >= known_at_dt:",
     "candidate guard"),
    (proofs.VALUATION_SOURCE, 'dist = float(s["distance_m"])', 'dist = float(s["display_distance_m"])',
     "distance and numeric bindings"),
    (proofs.VALUATION_SOURCE, 's.get("outside_radius", dist > radius_m)', "dist > radius_m",
     "finite-input guard and radius-source binding"),
    (proofs.VALUATION_SOURCE, "(dist, base_unit, adjustment_factor, adj_unit)", "(dist, base_unit, adjustment_factor)",
     "finite-input guard and radius-source binding"),
    (proofs.VALUATION_SOURCE, "adopted_units.append(adj_unit)", "adopted_units.append(dist)",
     "adopted unit and ID append"),
    (proofs.VALUATION_SOURCE, '"adopted": adopted', '"adopted": True', "evidence binding: adopted"),
    (proofs.VALUATION_SOURCE, "round(sorted_units[0] * area_m2, 2)", "round(sorted_units[0 - 1] * area_m2, 2)",
     "list index"),
    (proofs.VALUATION_SOURCE, "median_unit_man = 0.0", "median_unit_man = sorted_units[0]",
     "arithmetic"),
    (proofs.VALUATION_SOURCE, 'result["ai_narrative"] = ', 'result["total_price_yen"] = ',
     "narrative attachment"),
    (proofs.VALUATION_SOURCE, "summary = (", 'summary = valuation_result.update({"total_price_yen": 0}) or (',
     "effect in valuation narration"),
    (proofs.POSTGIS_SOURCE, "s.published_at <= %s::date", "s.published_at < %s::date", "PostGIS candidate SQL"),
    (proofs.POSTGIS_SOURCE, "                region_code,\n                known_at,",
     "                region_code,\n                as_of,", "PostGIS candidate SQL"),
    (proofs.POSTGIS_SOURCE, '"distance_m": float(r[2])', '"distance_m": float(r[11])', "PostGIS candidate SQL"),
    (proofs.POSTGIS_SOURCE, '"outside_radius": r[15] == "EXCLUDED_OUTSIDE_RADIUS"', '"outside_radius": not r[14]',
     "PostGIS candidate SQL"),
    (proofs.POSTGIS_SOURCE, "sales_records=sales", "sales_records=[]", "evaluator handoff"),
    (proofs.SQL_SOURCE, "WHEN NOT ST_DWithin", "WHEN ST_DWithin", "PostGIS radius CASE"),
])
def test_source_bridge_rejects_missing_guards_and_wrong_bindings(
    sources: dict[str, str], path: str, original: str, replacement: str, error: str,
) -> None:
    assert original in sources[path]
    sources[path] = sources[path].replace(original, replacement, 1)
    with pytest.raises(ValueError, match=error):
        proofs._render(*(sources[path] for path in SOURCE_PATHS))


@pytest.mark.parametrize(("original", "replacement", "lean"), [
    ("len(sorted_units) < 3", "len(sorted_units) < 4", "if n < 4 then"),
    ("round(sorted_units[0] * area_m2, 2)", "round(sorted_units[0] * area_m2, 3)",
     "(p.roundDigits (p.mul (ordered[0]?.getD (p.literal 0)) area) 3)"),
    ("int(round(median_unit_man * 10000))", "int(round(total_man_yen * 10000))",
     "⟨median, total, low, high, (p.roundWhole (p.mul total (p.literal 10000)))"),
])
def test_supported_price_mutations_reach_lean(
    sources: dict[str, str], original: str, replacement: str, lean: str,
) -> None:
    valuation = sources[proofs.VALUATION_SOURCE]
    assert original in valuation
    generated = proofs._render(
        valuation.replace(original, replacement, 1), sources[proofs.POSTGIS_SOURCE], sources[proofs.VERIFIER],
        sources[proofs.SQL_SOURCE],
    )
    # The translated declaration changes; the specification and proof obligations do not.
    implementation, contract = generated.split("private def eligible ", 1)
    shipped, shipped_contract = proofs.render(ROOT).split("private def eligible ", 1)
    assert lean in implementation
    assert lean not in shipped
    assert contract == shipped_contract
