from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from shapely.geometry import Point, box

from api.domain.catchment import Mesh, compute_spatial_catchment
from routing import isochrone_engine
from tests.security.lean_catchment_proofs import GRID, MARKER, PROOF_SOURCES, SPATIAL, render

ROOT = Path(__file__).resolve().parents[2]


def test_catchment_render_links_proofs_to_both_python_sources() -> None:
    lean = render(ROOT)
    assert MARKER not in lean
    assert f"-- {SPATIAL}:" in lean
    assert f"-- {GRID}:" in lean
    assert all(f"theorem {name} " in lean for name in PROOF_SOURCES)


@pytest.mark.parametrize(("path", "old", "new"), (
    (SPATIAL, "nx.DiGraph()", "nx.Graph()"),
    (SPATIAL, "road.minutes < graph", "road.minutes > graph"),
    (SPATIAL, "road.bidirectional and road.end in distances", "road.end in distances"),
    (SPATIAL, 'weight="minutes")', 'weight="distance_m")'),
    (SPATIAL, "b.difference(a)", "a.difference(b)"),
    (SPATIAL, "min(1.0, mesh.geometry", "min(2.0, mesh.geometry"),
    (SPATIAL, "if mesh.population is None:\n", "if mesh.population == 0:\n"),
    (SPATIAL, "and mesh.population < 0:", "and mesh.population <= 0:"),
    (SPATIAL, "if b_only > b_only + shared:", "if b_only < b_only + shared:"),
    (SPATIAL, '"pop_b": b_only + shared', '"pop_b": b_only - shared'),
    (GRID, "elif bridge_open and r == bridge_row:", "elif bridge_open or r == bridge_row:"),
    (GRID, "int(parts[2]) - 1", "int(parts[2])"),
    (GRID, "float(cutoff_minutes) + 1e-9", "float(cutoff_minutes) - 1e-9"),
    (GRID, 'and geometry_mode == "euclidean":', 'and geometry_mode != "euclidean":'),
    (GRID, "if raw_pop < 0:", "if raw_pop <= 0:"),
    (GRID, "if pop_added_b > pop_b:", "if pop_added_b >= pop_b:"),
    (GRID, "0 if is_conf else raw_pop", "raw_pop if is_conf else 0"),
    (GRID, '"population": None if is_conf else raw_pop', '"population": raw_pop'),
    (GRID, "pop_added_b = int(round(exact_pop_added_b))", "pop_added_b = int(round(exact_pop_a))"),
    (GRID, "pop_overlap += contrib_ov", "pop_overlap += contrib_b"),
    (GRID, "pop_overlap = pop_a + pop_b - pop_union", "pop_overlap = pop_a + pop_b + pop_union"),
))
def test_catchment_render_fails_closed_on_policy_mutations(
    monkeypatch: pytest.MonkeyPatch, path: str, old: str, new: str,
) -> None:
    read = Path.read_text
    source = ROOT / path
    text = read(source, encoding="utf-8")
    assert old in text

    def mutated_read(file: Path, *args, **kwargs) -> str:
        return text.replace(old, new, 1) if file == source else read(file, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", mutated_read)
    with pytest.raises(ValueError, match=path):
        render(ROOT)


@pytest.mark.parametrize("confidential_cells", [None, [(0, 1)]])
def test_signed_grid_populations_are_rejected_even_if_confidential(confidential_cells) -> None:
    with pytest.raises(ValueError, match="^INVALID_CATCHMENT_POPULATION$"):
        isochrone_engine.compute_catchment_grid(
            cutoff_minutes=3, store_a=(0, 0), store_b=(0, 1),
            populations=[[20, -30, 50]], confidential_cells=confidential_cells,
        )


def test_negative_spatial_population_is_rejected_even_outside_both_sites() -> None:
    with pytest.raises(ValueError, match="^INVALID_CATCHMENT_POPULATION$"):
        compute_spatial_catchment(
            sites=(Point(0, 0), Point(400, 0)), roads=[],
            meshes=[Mesh("negative", 0, 0, -1, box(1000, 0, 1010, 10))],
            cutoff_minutes=1, geometry_mode="euclidean", interpolation_mode="centroid",
        )


@pytest.mark.parametrize(("mode", "grid_a", "grid_b"), [
    ("centroid", 20, 50),
    ("areal_polygon", 10, 25),
])
def test_ordinary_catchments_preserve_totals_when_added_equals_b(mode: str, grid_a: int, grid_b: int) -> None:
    grid = isochrone_engine.compute_catchment_grid(
        cutoff_minutes=1, store_a=(0, 0), store_b=(0, 2), geometry_mode="euclidean",
        populations=[[20, 0, 50]], interpolation_mode=mode,
    )
    spatial = compute_spatial_catchment(
        sites=(Point(0, 0), Point(400, 0)), roads=[], meshes=[
            Mesh("A", 0, 0, 20, box(-5, -5, 5, 5)),
            Mesh("B", 0, 1, 50, box(395, -5, 405, 5)),
            Mesh("X", 0, 2, None, box(405, -5, 415, 5)),
            Mesh("zero", 0, 3, 0, box(500, -5, 510, 5)),
        ], cutoff_minutes=1, geometry_mode="euclidean", interpolation_mode=mode,
    )
    for result, a, b in [(grid, grid_a, grid_b), (spatial, 20, 50)]:
        assert tuple(result[key] for key in ("pop_a", "pop_b", "pop_overlap", "pop_union", "pop_added_b")) == (
            a, b, 0, a + b, b,
        )
        assert result["conservation_holds"] is True
    assert spatial["confidential_cells_reached"] == 1
    assert [cell["population"] for cell in spatial["cells"]] == [20, 50, None, 0]


class _MeasuredCell:
    area = 1.0

    def __init__(self, *intersections: float):
        self._intersections = iter(intersections)

    def intersection(self, _):
        return SimpleNamespace(area=next(self._intersections))


def test_spatial_final_guard_rejects_bad_integer_totals_that_pass_conservation() -> None:
    # Fault-inject inconsistent area measurements that still satisfy both conservation identities.
    geometry = _MeasuredCell(0.5, 0.25, -0.25, 1.0, 0.5)
    with pytest.raises(RuntimeError, match="^CATCHMENT_ADDED_POPULATION_EXCEEDS_CANDIDATE$"):
        compute_spatial_catchment(
            sites=(Point(0, 0), Point(400, 0)), roads=[], meshes=[Mesh("cell", 0, 0, 20, geometry)],
            cutoff_minutes=1, geometry_mode="euclidean", interpolation_mode="areal_polygon",
        )


@pytest.mark.parametrize("population", [1, 20])
def test_grid_final_guard_compares_integers_not_exact_measures(monkeypatch: pytest.MonkeyPatch, population: int) -> None:
    monkeypatch.setattr(
        isochrone_engine, "_cell_metric_polygon", lambda *_: _MeasuredCell(0.0, 0.25, 0.0, 0.375, 0.375),
    )

    def compute():
        return isochrone_engine.compute_catchment_grid(
            cutoff_minutes=1, store_a=(0, 0), store_b=(0, 0), geometry_mode="euclidean",
            populations=[[population]], interpolation_mode="areal_polygon",
        )

    if population == 1:
        result = compute()
        assert result["exact_pop_added_b"] > result["exact_pop_b"]
        assert result["pop_added_b"] == result["pop_b"] == 0
    else:
        with pytest.raises(RuntimeError, match="^CATCHMENT_ADDED_POPULATION_EXCEEDS_CANDIDATE$"):
            compute()
