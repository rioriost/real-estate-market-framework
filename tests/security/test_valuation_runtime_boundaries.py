"""Exercise the shipped valuation and PostGIS adapter without a database."""

from contextlib import nullcontext
from datetime import date
from decimal import Decimal
from unittest.mock import Mock

import pytest

from api.domain.valuation import evaluate_valuation_records
from api.repositories.postgis_repo import PostGISRepository


def _repository(monkeypatch, *, display_distance: str, sql_reason: str, zone: str = "residential",
                base_unit: str = "10") -> tuple[PostGISRepository, Mock]:
    repo = PostGISRepository("local fixture: no connection")
    connection = Mock()
    connection.execute.return_value.fetchone.return_value = (139.7, 35.6, "test-region")
    connection.execute.return_value.fetchall.return_value = [
        (
            "s1", "p1", Decimal(display_distance), zone, "vacant_land", "verified_point",
            date(2026, 8, 1), date(2026, 8, 1), date(2026, 9, 1), Decimal(base_unit), Decimal("1"),
            Decimal("10"), "MASKED", "MASKED", sql_reason == "ADOPTED", sql_reason,
        ),
    ]
    save = Mock(side_effect=lambda record: record)
    monkeypatch.setattr(repo, "_connect", lambda: nullcontext(connection))
    monkeypatch.setattr(repo, "save_analysis_run", save)
    return repo, save


@pytest.mark.parametrize(("display", "radius", "zone", "sql_reason", "expected"), [
    # Raw 600.004 is outside but displays as 600.00.
    ("600.00", 600.0, "residential", "EXCLUDED_OUTSIDE_RADIUS", "EXCLUDED_OUTSIDE_RADIUS"),
    # Raw 600.006 is inside but displays as 600.01.
    ("600.01", 600.007, "residential", "ADOPTED", "ADOPTED"),
    ("600.00", 600.0, "residential", "ADOPTED", "ADOPTED"),
    ("600.01", 600.007, "industrial", "EXCLUDED_ZONE_MISMATCH", "EXCLUDED_ZONE_MISMATCH"),
])
def test_postgis_radius_decision_overrides_display_rounding(monkeypatch, display, radius, zone, sql_reason, expected):
    repo, save = _repository(monkeypatch, display_distance=display, sql_reason=sql_reason, zone=zone)
    result = repo.run_valuation("proof-tenant", radius_m=radius, subject_site_id="site")
    save.assert_called_once()
    evidence, = result["evidences"]
    assert evidence["distance_m"] == float(display)
    assert evidence["reason_code"] == expected
    assert evidence["adopted"] is (expected == "ADOPTED")
    assert result["adopted_count"] == int(expected == "ADOPTED")
    assert "outside_radius" not in evidence
    if expected == "EXCLUDED_OUTSIDE_RADIUS":
        assert "測地距離" in evidence["reason"]


def _sale(**fields):
    return {
        "sale_id": "s1", "parcel_pseudo_id": "p1", "distance_m": 600.0,
        "zone_category": "residential", "land_type": "vacant_land", "precision_level": "verified_point",
        "tx_end_date": "2026-08-01", "published_at": "2026-09-01",
        "base_unit_man_yen": 10.0, "time_adj_factor": 1.0, **fields,
    }


@pytest.mark.parametrize(("distance", "expected"), [(600, "ADOPTED"), (600.001, "EXCLUDED_OUTSIDE_RADIUS")])
def test_direct_comparables_use_inclusive_supplied_distance(distance, expected):
    result = evaluate_valuation_records([_sale(distance_m=distance)], radius_m=600)
    assert result["evidences"][0]["reason_code"] == expected


@pytest.mark.parametrize("fields", [
    {"distance_m": float("nan")},
    {"distance_m": float("inf")},
    {"base_unit_man_yen": float("nan")},
    {"time_adj_factor": float("-inf")},
    {"base_unit_man_yen": 1e308, "time_adj_factor": 2.0},  # finite operands, infinite product
])
def test_nonfinite_comparables_fail_before_valuation(fields):
    with pytest.raises(ValueError, match="INVALID_COMPARABLE_NUMERIC_VALUES"):
        evaluate_valuation_records([_sale(**fields)])


def test_nonfinite_postgis_comparable_does_not_persist_run(monkeypatch):
    repo, save = _repository(monkeypatch, display_distance="600.00", sql_reason="ADOPTED", base_unit="NaN")
    with pytest.raises(ValueError, match="INVALID_COMPARABLE_NUMERIC_VALUES"):
        repo.run_valuation("proof-tenant", subject_site_id="site")
    save.assert_not_called()
