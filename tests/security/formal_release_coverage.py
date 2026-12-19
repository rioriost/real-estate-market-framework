"""Measure Lean coverage over first-party behavioral proof obligations."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tests.security import (
    lean_access_rls,
    lean_api_contract,
    lean_api_error_proofs,
    lean_catchment_proofs,
    lean_deployment_template,
    lean_erasure_proofs,
    lean_principal_proofs,
    lean_spatial_import,
    lean_valuation_proofs,
    lean_workflow_proofs,
)
from tests.security.lean_runtime_coverage import (
    JOB_COMPLETION_PROOF,
    JOB_IDEMPOTENCY_PROOF,
    JOB_SOURCE,
    VALUATION_SOURCE,
)
from tests.source_fingerprint import worktree_files

GATE = "complete_formal_proof_coverage"


@dataclass(frozen=True)
class LeanArtifact:
    gate: str
    source: str
    verifier: str
    theorem: str
    start_at: str | None = None
    related_theorems: tuple[str, ...] = ()
    program_sources: tuple[str, ...] = ()
    read_program: Callable[[Path], bytes] | None = None

    @property
    def theorems(self) -> tuple[str, ...]:
        return (self.theorem, *self.related_theorems)


@dataclass(frozen=True)
class LeanSourceArtifact:
    gate: str
    render: Callable[[Path], str]
    proof_sources: Mapping[str, tuple[str, ...]]


FABRIC_SCOPE = LeanArtifact(
    "lean4_fabric_publication_scope", "infra/fabric/verify-onelake-publication.sql",
    "VerifyFabricPublication.lean", "fabric_publication_scope_refines_contract",
)
MESH_VISIBILITY = LeanArtifact(
    "lean4_mesh_count_visibility", "db/migrations/020_mesh_count_visibility.sql",
    "VerifyMeshCountVisibility.lean", "mesh_count_visibility_refines_contract",
)
FABRIC_MATERIALIZATION = LeanArtifact(
    "lean4_fabric_materialization", "db/migrations/008_fabric_snapshot_materialization.sql",
    "VerifyFabricMaterialization.lean", "fabric_k_anonymity_refines_contract",
    related_theorems=("fabric_approval_refines_contract",),
)
JOB_COMPLETION = LeanArtifact(
    "lean4_job_completion", "db/migrations/022_job_completion_deadline.sql",
    "VerifyJobCompletion.lean", "job_completion_write_refines_contract",
)
JOB_IDEMPOTENCY = LeanArtifact(
    "lean4_job_idempotency", "db/migrations/007_gis_runtime.sql",
    "VerifyJobIdempotency.lean", "job_idempotency_sql_refines_contract",
    "CREATE OR REPLACE FUNCTION gis_core.enqueue_async_job(\n",
)
WORKFLOW = LeanArtifact(
    "lean4_workflow_transitions", "db/migrations/015_seal_dataset_staging.sql",
    lean_workflow_proofs.WORKFLOW_VERIFIER, lean_workflow_proofs.WORKFLOW_THEOREMS[0],
    related_theorems=lean_workflow_proofs.WORKFLOW_THEOREMS[1:],
    program_sources=lean_workflow_proofs.WORKFLOW_SOURCES, read_program=lean_workflow_proofs.workflow_source,
)
ACCESS_RLS = LeanArtifact(
    "lean4_access_rls", "db/migrations/003_rls_and_entitlements.sql",
    lean_access_rls.VERIFIER, lean_access_rls.TENANT_ENTITLEMENT,
    related_theorems=lean_access_rls.RELEASE_REGION_THEOREMS,
    program_sources=lean_access_rls.PROGRAM_SOURCES, read_program=lean_access_rls.read_program,
)
ACCESS_REVIEW = LeanArtifact(
    "lean4_access_review", "db/migrations/012_review_run_integrity.sql",
    lean_access_rls.REVIEW_VERIFIER, lean_access_rls.REVIEW,
    program_sources=lean_access_rls.REVIEW_SOURCES, read_program=lean_access_rls.read_review_program,
)
LEAN_ARTIFACTS = (
    FABRIC_SCOPE, MESH_VISIBILITY, FABRIC_MATERIALIZATION, JOB_COMPLETION, JOB_IDEMPOTENCY, WORKFLOW, ACCESS_RLS, ACCESS_REVIEW,
)
LEAN_SOURCE_ARTIFACTS = (
    LeanSourceArtifact("lean4_valuation_rules", lean_valuation_proofs.render, lean_valuation_proofs.PROOF_SOURCES),
    LeanSourceArtifact("lean4_principal_bindings", lean_principal_proofs.render, lean_principal_proofs.PROOF_SOURCES),
    LeanSourceArtifact("lean4_catchment_rules", lean_catchment_proofs.render, lean_catchment_proofs.PROOF_SOURCES),
    LeanSourceArtifact("lean4_erasure", lean_erasure_proofs.render, lean_erasure_proofs.PROOF_SOURCES),
    LeanSourceArtifact("lean4_deployment_template", lean_deployment_template.render, lean_deployment_template.PROOF_SOURCES),
    LeanSourceArtifact("lean4_api_contract", lean_api_contract.render, lean_api_contract.PROOF_SOURCES),
    LeanSourceArtifact("lean4_api_errors", lean_api_error_proofs.render, lean_api_error_proofs.PROOF_SOURCES),
)
CATCHMENT_RULE_SOURCES = (lean_catchment_proofs.SPATIAL, lean_catchment_proofs.GRID)
CATCHMENT_RULES = lean_catchment_proofs.OBLIGATION_PROOFS
API_PROOFS = lean_api_contract.PROOF_SOURCES | lean_api_error_proofs.PROOF_SOURCES


@dataclass(frozen=True)
class Obligation:
    subject: str
    sources: tuple[str, ...]
    specification: tuple[str, ...] = ()
    implementation: tuple[str, ...] = ()
    partial_theorems: tuple[str, ...] = ()
    remaining_scope: tuple[str, ...] = ()


def _model(*names: str) -> tuple[str, ...]:
    return tuple(f"GisSpec.{name}" for name in names)


OBLIGATIONS = {
    "valuation.bitemporal": Obligation(
        "Effective date and publication cutoff exclude unavailable sales",
        (VALUATION_SOURCE, lean_valuation_proofs.POSTGIS_SOURCE),
        _model("thm_bitemporal_no_future_leakage", "thm_future_published_sale_excluded"),
        ("runtime_valuation_bitemporal_refines_contract", "runtime_postgis_candidate_gate_refines_contract"),
    ),
    "valuation.comparable_soundness": Obligation(
        "Adopted sales satisfy the eligibility predicates",
        (VALUATION_SOURCE, lean_valuation_proofs.POSTGIS_SOURCE, lean_valuation_proofs.SQL_SOURCE),
        _model("thm_valuation_comparable_soundness"),
        ("runtime_valuation_candidate_refines_mapped_predicates", "runtime_postgis_candidate_gate_refines_contract",
         "runtime_postgis_raw_radius_refines_contract"),
    ),
    "valuation.minimum_comparables": Obligation(
        "Completed versus insufficient-evidence status from adopted count", (VALUATION_SOURCE,),
        _model("thm_valuation_insufficient_when_below_min_comps"), ("runtime_valuation_status_refines_spec",),
    ),
    "valuation.exclusion_priority": Obligation(
        "Adoption and first exclusion reason given the eight comparison results", (VALUATION_SOURCE,),
        ("runtime_comparable_decision_refines_spec",), ("runtime_comparable_decision_refines_spec",),
    ),
    "valuation.price": Obligation(
        "Adjusted unit prices, median, price range, total and rounding", (VALUATION_SOURCE,),
        ("runtime_valuation_price_refines_contract",), ("runtime_valuation_price_refines_contract",),
    ),
    "catchment.population_conservation": Obligation(
        "Inclusion-exclusion and partition of the public integer totals", CATCHMENT_RULE_SOURCES,
        _model(
            "cell_inclusion_exclusion", "cell_partition_added_b",
            "thm_catchment_inclusion_exclusion", "thm_catchment_partition_identity",
        ), ("runtime_catchment_counts_refine_spec", "runtime_grid_counts_refine_contract"),
    ),
    "catchment.added_bound": Obligation(
        "Added population does not exceed candidate coverage", CATCHMENT_RULE_SOURCES,
        _model("cell_added_b_le_b", "thm_catchment_added_bounded_by_candidate"),
        CATCHMENT_RULES["catchment.added_bound"],
    ),
    "catchment.confidential_contribution": Obligation(
        "Confidential cells contribute no population to public aggregate totals", CATCHMENT_RULE_SOURCES,
        _model("cell_confidential_zero_disclosure"),
        CATCHMENT_RULES["catchment.confidential_contribution"],
    ),
    "catchment.mesh_projection": Obligation(
        "Scoped mesh reader redacts confidential counts and grants no raw restricted columns",
        (MESH_VISIBILITY.source,), (MESH_VISIBILITY.theorem,), (MESH_VISIBILITY.theorem,),
    ),
    "catchment.reachability": Obligation(
        "Reachable links respect direction and the remaining time budget given graph inputs",
        CATCHMENT_RULE_SOURCES, CATCHMENT_RULES["catchment.reachability"], CATCHMENT_RULES["catchment.reachability"],
    ),
    "catchment.weights": Obligation(
        "Centroid membership and areal input ratios produce the documented cell weights",
        CATCHMENT_RULE_SOURCES, CATCHMENT_RULES["catchment.weights"], CATCHMENT_RULES["catchment.weights"],
    ),
    "access.tenant_entitlement": Obligation(
        "The requester tenant matches the feature and requested zoom is within the entitlement",
        (ACCESS_RLS.source, "db/migrations/005_quality_hardening.sql", lean_access_rls.REPOSITORY_SOURCE),
        _model("thm_tenant_entitlement_isolation"),
        (lean_access_rls.TENANT_ENTITLEMENT,),
    ),
    "access.release_region": Obligation(
        "Spatial features, stored analyses and child evidence require frozen releases and live region entitlement",
        (ACCESS_RLS.source, "db/migrations/005_quality_hardening.sql", "db/migrations/007_gis_runtime.sql",
         "db/migrations/019_analysis_run_read_scope.sql", MESH_VISIBILITY.source),
        lean_access_rls.RELEASE_REGION_THEOREMS, lean_access_rls.RELEASE_REGION_THEOREMS,
    ),
    "access.missing_tenant": Obligation(
        "Tenant-scoped requests without a bound tenant fail closed", (lean_principal_proofs.SOURCE,),
        _model("thm_unauthenticated_tenant_fails_closed"),
        (lean_principal_proofs.MISSING_TENANT,),
    ),
    "access.claim_binding": Obligation(
        "After signature verification, claim validity and conflicting actor, role and tenant are checked",
        (lean_principal_proofs.SOURCE,), (lean_principal_proofs.CLAIM_BINDING,), (lean_principal_proofs.CLAIM_BINDING,),
    ),
    "access.review": Obligation(
        "Review requires a frozen release and a reviewer distinct from the creator",
        ("db/migrations/012_review_run_integrity.sql", "db/migrations/014_review_entitlement.sql"),
        _model("thm_release_immutability_and_sod", "thm_self_approval_always_rejected"),
        (lean_access_rls.REVIEW,),
    ),
    "privacy.erasure_preserves_valuation": Obligation(
        "Erasure clears key availability without mutating the reference price",
        lean_erasure_proofs.PROOF_SOURCES[lean_erasure_proofs.ERASURE],
        _model("thm_crypto_shred_preserves_valuation"), (lean_erasure_proofs.ERASURE,),
    ),
    "fabric.k_anonymity": Obligation(
        "Given the distinct parcel count, a cell below the disclosure threshold is suppressed",
        (FABRIC_MATERIALIZATION.source,), _model("thm_k_anonymity_suppression_gate"),
        (FABRIC_MATERIALIZATION.theorem,),
    ),
    "fabric.approval": Obligation(
        "Materialization requires export entitlement and approval of the exact reviewed aggregate",
        (FABRIC_MATERIALIZATION.source,), ("fabric_approval_refines_contract",), ("fabric_approval_refines_contract",),
    ),
    "fabric.publication_scope": Obligation(
        "Catalog verifier permits only an explicitly selected single aggregate table",
        (FABRIC_SCOPE.source,), (FABRIC_SCOPE.theorem,), (FABRIC_SCOPE.theorem,),
    ),
    "jobs.fencing": Obligation(
        "A stale attempt cannot pass the fencing check",
        (JOB_SOURCE, JOB_COMPLETION.source),
        (*_model("thm_fenced_lease_rejects_stale_worker"), JOB_COMPLETION.theorem),
        (JOB_COMPLETION_PROOF, JOB_COMPLETION.theorem),
    ),
    "jobs.exclusive_deadline": Obligation(
        "A completion at or after the deadline cannot write a result, and a no-row write cannot succeed",
        (JOB_SOURCE, JOB_COMPLETION.source),
        (JOB_COMPLETION.theorem,), (JOB_COMPLETION_PROOF, JOB_COMPLETION.theorem),
    ),
    "jobs.idempotency": Obligation(
        "For a tenant and idempotency key, the same job kind and payload replay; conflicting requests reject",
        (JOB_SOURCE, JOB_IDEMPOTENCY.source),
        (JOB_IDEMPOTENCY.theorem,), (JOB_IDEMPOTENCY_PROOF, JOB_IDEMPOTENCY.theorem),
    ),
    "workflow.validated_stage": Obligation(
        "Only the validated stage may be published", WORKFLOW.program_sources,
        _model("thm_staging_publish_requires_validated"),
        ("workflow_validated_stage_refines_contract",),
    ),
    "workflow.stage_seal": Obligation(
        "Registered and frozen releases cannot be modified or moved across dataset kinds",
        WORKFLOW.program_sources, ("workflow_stage_seal_refines_contract",), ("workflow_stage_seal_refines_contract",),
    ),
    "workflow.active_release": Obligation(
        "Each tenant and dataset kind has at most one active release; rollback consumes the previous pointer",
        WORKFLOW.program_sources, ("workflow_active_release_refines_contract",), ("workflow_active_release_refines_contract",),
    ),
    "narrative.price_immutability": Obligation(
        "Grounded appraisal narration does not mutate the reference price", (VALUATION_SOURCE,),
        _model("thm_grounded_ai_never_mutates_price"),
        ("runtime_narrative_price_immutability",),
    ),
    "api.contract": Obligation(
        "Request and response data satisfy declared API schemas, and the routes bind the intended operations",
        tuple(dict.fromkeys(source for paths in API_PROOFS.values() for source in paths)),
        tuple(API_PROOFS), tuple(API_PROOFS),
    ),
    "deployment.template_defaults": Obligation(
        "Declared isolation, network and export settings satisfy static constraints before provider execution",
        lean_deployment_template.SOURCES,
        tuple(lean_deployment_template.PROOF_SOURCES), tuple(lean_deployment_template.PROOF_SOURCES),
    ),
    "migration.spatial_input": Obligation(
        "Import policy separates records with missing or invalid CRS or geometry validation results",
        (lean_spatial_import.SOURCE,), (lean_spatial_import.PROOF,), (lean_spatial_import.PROOF,),
    ),
}

TRUST_BOUNDARIES = (
    "Language runtimes, proof kernel, source translation, and SQL rendering",
    "JSON decoding and encoding, HTTP transport, and Draft 2020-12 validation primitives",
    "Cryptography, clocks, floating-point and spatial library primitives outside the modeled rules",
    "Execution of PostgreSQL and Azure/Fabric services, live state and delivery",
    "UI rendering, prose, fixtures, packaging and test infrastructure",
)


def _coverage_group(
    kind: str, proofs: set[str], bindings: Mapping[str, tuple[str, ...]] | None = None,
) -> dict[str, Any]:
    proved = sorted(
        identifier for identifier, obligation in OBLIGATIONS.items()
        if not obligation.remaining_scope and (required := getattr(obligation, kind)) and set(required) <= proofs
        and (bindings is None or set(obligation.sources) <= {
            source for theorem in required for source in bindings.get(theorem, ())
        })
    )
    unproved = sorted(OBLIGATIONS.keys() - set(proved))
    total = len(OBLIGATIONS)
    return {"total": total, "proved": proved, "unproved": unproved, "percent": 100 * len(proved) / total if total else None}


def audit_obligations(
    root: Path, *, model_proofs: dict[str, Any], implementation_proofs: dict[str, Any],
    checked_artifacts: list[dict[str, Any]], source_checks: tuple[dict[str, Any], ...] = (),
) -> dict[str, Any]:
    try:
        files = {os.fsdecode(name) for name, _mode in worktree_files(root)}
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return {"gate": GATE, "status": "BLOCKED", "error": f"Cannot verify the Lean coverage sources: {error}"}
    missing_sources = sorted({source for item in OBLIGATIONS.values() for source in item.sources} - files)
    if missing_sources:
        return {"gate": GATE, "status": "BLOCKED", "error": "Required coverage sources missing", "missing_sources": missing_sources}

    audited_models = set(model_proofs.get("theorems", ())) if model_proofs["status"] == "PASS" else set()
    artifact_bindings = {
        theorem: artifact.program_sources or (artifact.source,)
        for artifact in LEAN_ARTIFACTS
        for check in checked_artifacts
        if check["gate"] == artifact.gate and check["status"] == "PASS"
        and (certificate := check.get("proved_artifact", {})).get("path") == artifact.source
        and (not artifact.program_sources or certificate.get("sources") == artifact.program_sources)
        for theorem in artifact.theorems
        if theorem in certificate.get("proof_axioms", {})
    }
    source_bindings = {
        theorem: artifact.proof_sources[theorem]
        for artifact in LEAN_SOURCE_ARTIFACTS
        for check in source_checks
        if check["gate"] == artifact.gate and check["status"] == "PASS"
        and check.get("proof_sources") == artifact.proof_sources
        for theorem in artifact.proof_sources.keys() & check.get("proved_source_fragments", {}).keys()
    }
    fragment_proofs = set(implementation_proofs.get("proved_python_fragments", {}))
    fragment_bindings = {
        theorem: sources for theorem, sources in implementation_proofs.get("proof_sources", {}).items()
        if theorem in fragment_proofs
    }
    runtime_bindings = artifact_bindings | source_bindings | fragment_bindings
    runtime_proofs = runtime_bindings.keys() | fragment_proofs
    groups = {
        "specification": _coverage_group("specification", audited_models | runtime_proofs),
        "implementation": _coverage_group("implementation", runtime_proofs, runtime_bindings),
    }
    registered_models = {name for item in OBLIGATIONS.values() for name in item.specification}
    registered_runtime = {name for item in OBLIGATIONS.values() for name in (*item.implementation, *item.partial_theorems)}
    unregistered = sorted((audited_models - registered_models) | (runtime_proofs - registered_runtime))
    complete = not unregistered and all(group["total"] > 0 and not group["unproved"] for group in groups.values())
    return {
        "gate": GATE,
        "status": "PASS" if complete else "FAIL",
        "unit": "lean_eligible_obligation",
        "required_percent": 100,
        "groups": groups,
        "unregistered_theorems": unregistered,
        "obligations": {
            identifier: {
                "subject": item.subject, "sources": item.sources,
                "specification_theorems": item.specification, "implementation_theorems": item.implementation,
                **({
                    "partial_theorems_verified": sorted(runtime_bindings.keys() & set(item.partial_theorems)),
                    "remaining_scope": item.remaining_scope,
                } if item.remaining_scope else {}),
            }
            for identifier, item in sorted(OBLIGATIONS.items())
        },
        "trust_boundaries": TRUST_BOUNDARIES,
    }
