"""Drain committed audit events to Azure Confidential Ledger, without sending audit records.

GIS_LEDGER_POSTGRES_MANAGED_IDENTITY_CLIENT_ID opts in to managed identity for
Postgres, independently of GIS_LEDGER_MANAGED_IDENTITY_CLIENT_ID for Ledger.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from uuid import UUID

import psycopg
from azure.confidentialledger import ConfidentialLedgerClient
from azure.confidentialledger.receipt import verify_receipt
from azure.core.exceptions import AzureError
from azure.identity import ManagedIdentityCredential
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from psycopg.types.json import Jsonb

from api.security.postgres_auth import connect_postgres, validate_managed_identity_dsn

LOGGER = logging.getLogger(__name__)
COLLECTION = "gis-audit-v1"
TRANSACTION_ID = re.compile(r"[0-9]+\.[0-9]+")
SHA256_HEX = re.compile(r"[0-9a-fA-F]{64}")


class LedgerProtocolError(ValueError):
    """The service response did not establish the expected audit anchor."""


def _verified_receipt(
    response: object, transaction_id: str, commitment: bytes, service_certificate: str,
) -> dict[str, Any] | None:
    if not isinstance(response, dict) or response.get("transactionId") != transaction_id:
        raise LedgerProtocolError("Unexpected Ledger receipt transaction ID")
    if response.get("state") == "Loading":
        return None
    receipt = response.get("receipt")
    claims = response.get("applicationClaims")
    if (response.get("state") != "Ready" or not isinstance(receipt, dict)
            or not isinstance(claims, list) or len(claims) != 1):
        raise LedgerProtocolError("Expected a ready Ledger receipt with one application claim")

    claim = claims[0]
    entry = claim.get("ledgerEntry") if isinstance(claim, dict) and claim.get("kind") == "LedgerEntry" else None
    if (not isinstance(entry, dict) or entry.get("protocol") != "LedgerEntryV1"
            or entry.get("collectionId") != COLLECTION or entry.get("contents") != commitment.hex()
            or not isinstance(entry.get("secretKey"), str)):
        raise LedgerProtocolError("Ledger receipt claim does not match the submitted commitment")

    leaf = receipt.get("leafComponents")
    if not isinstance(leaf, dict):
        raise LedgerProtocolError("Ledger receipt has no signed leaf components")
    evidence = leaf.get("commitEvidence")
    if not isinstance(evidence, str) or not re.fullmatch(rf"ce:{re.escape(transaction_id)}:[0-9a-f]{{64}}", evidence):
        raise LedgerProtocolError("Signed Ledger commit evidence does not bind the transaction ID")

    path = receipt.get("proof")
    if not isinstance(path, list):
        raise LedgerProtocolError("Ledger receipt has no Merkle proof")
    merkle_path: list[dict[str, str]] = []
    for node in path:
        if not isinstance(node, dict) or ("left" in node) == ("right" in node):
            raise LedgerProtocolError("Ledger receipt proof node must have exactly one direction")
        side = "left" if "left" in node else "right"
        digest = node[side]
        if not isinstance(digest, str) or SHA256_HEX.fullmatch(digest) is None:
            raise LedgerProtocolError("Ledger receipt proof node must contain a SHA-256 digest")
        merkle_path.append({side: digest})

    # Pass only recognized fields, including inside the Merkle path, to the SDK.
    proof = {key: receipt[key] for key in ("cert", "nodeId", "signature", "serviceEndorsements") if key in receipt}
    proof["proof"] = merkle_path
    proof["leafComponents"] = {
        "commitEvidence": evidence,
        "claimsDigest": leaf.get("claimsDigest"),
        "writeSetDigest": leaf.get("writeSetDigest"),
    }
    bound_claims = [{
        "kind": "LedgerEntry",
        "ledgerEntry": {
            "protocol": "LedgerEntryV1",
            "collectionId": COLLECTION,
            "contents": commitment.hex(),
            "secretKey": entry["secretKey"],
        },
    }]
    try:
        verify_receipt(proof, service_certificate, application_claims=bound_claims)
    except ValueError as exc:
        raise LedgerProtocolError("Ledger claim digest or signature verification failed") from exc
    return {"transactionId": transaction_id, "receipt": proof, "applicationClaims": bound_claims}


def _process_next(
    conn: psycopg.Connection[tuple[Any, ...]],
    client: ConfidentialLedgerClient,
    endpoint: str,
    service_certificate: str,
    certificate_sha256: str,
) -> bool | None:
    with conn.transaction():
        conn.execute("SELECT gis_audit.require_ledger_destination(%s, %s)", (endpoint, certificate_sha256))
        event = conn.execute(
            """
            SELECT outbox_id, commitment, ledger_endpoint, transaction_id
              FROM gis_audit.ledger_outbox
             WHERE verified_at IS NULL AND next_attempt_at <= clock_timestamp()
             ORDER BY next_attempt_at, outbox_id
             LIMIT 1 FOR UPDATE SKIP LOCKED
            """
        ).fetchone()
        if event is None:
            return None

        outbox_id, commitment, submitted_endpoint, transaction_id = event
        try:
            if transaction_id is None:
                # Persist the returned ID before requesting a receipt; retries after this do not append again.
                new_id = client.create_ledger_entry(
                    {"contents": commitment.hex()},
                    collection_id=COLLECTION,
                    cls=lambda _response, _body, headers: headers.get("x-ms-ccf-transaction-id"),
                )
                if not isinstance(new_id, str) or TRANSACTION_ID.fullmatch(new_id) is None:
                    raise LedgerProtocolError("Ledger append response lacked a valid transaction ID")
                conn.execute(
                    """
                    UPDATE gis_audit.ledger_outbox
                       SET ledger_endpoint = %s, transaction_id = %s, next_attempt_at = clock_timestamp()
                     WHERE outbox_id = %s
                    """,
                    (endpoint, new_id, outbox_id),
                )
            else:
                if submitted_endpoint != endpoint:
                    raise LedgerProtocolError("Ledger endpoint differs from the original submission endpoint")
                proof = _verified_receipt(client.get_receipt(transaction_id), transaction_id, commitment, service_certificate)
                if proof is None:
                    _reschedule(conn, outbox_id, 5)
                else:
                    conn.execute(
                        """
                        UPDATE gis_audit.ledger_outbox SET receipt = %s, verified_at = clock_timestamp()
                         WHERE outbox_id = %s
                        """,
                        (Jsonb(proof), outbox_id),
                    )
        except (AzureError, LedgerProtocolError) as exc:
            # Do not log request/response bodies, commits, or SDK errors containing their contents.
            error = str(exc) if isinstance(exc, LedgerProtocolError) else type(exc).__name__
            LOGGER.error("Ledger anchoring retry for outbox %s: %s", outbox_id, error)
            _reschedule(conn, outbox_id, 30)
            return False
        return True


def _reschedule(conn: psycopg.Connection[tuple[Any, ...]], outbox_id: UUID, delay: int) -> None:
    conn.execute(
        """
        UPDATE gis_audit.ledger_outbox SET next_attempt_at = clock_timestamp() + make_interval(secs => %s)
         WHERE outbox_id = %s
        """,
        (delay, outbox_id),
    )


def drain_due(
    dsn: str,
    client: ConfidentialLedgerClient,
    endpoint: str,
    service_certificate: str,
    *,
    managed_identity_client_id: str | None = None,
) -> int:
    certificates = x509.load_pem_x509_certificates(service_certificate.encode("ascii"))
    if len(certificates) != 1 or not isinstance(certificates[0].public_key(), EllipticCurvePublicKey):
        raise ValueError("GIS_LEDGER_SERVICE_CERTIFICATE must contain the pinned Ledger service certificate")
    certificate_sha256 = certificates[0].fingerprint(hashes.SHA256()).hex()
    failures = 0
    if managed_identity_client_id is None:
        connection = psycopg.connect(dsn, connect_timeout=5, autocommit=True)
    else:
        try:
            connection = connect_postgres(
                dsn, managed_identity_client_id=managed_identity_client_id, connect_timeout=5, autocommit=True,
            )
        except (AzureError, psycopg.Error):
            raise RuntimeError("Ledger worker could not connect to Postgres using managed identity") from None
    with connection as conn:
        role = conn.execute(
            """
            SELECT NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)
                   AND pg_has_role(current_user, 'gis_ledger_worker_role', 'USAGE')
                   AND NOT pg_has_role(current_user, 'gis_app_role', 'MEMBER')
                   AND NOT pg_has_role(current_user, 'gis_platform_admin_role', 'MEMBER')
                   AND NOT EXISTS (
                       SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                        WHERE n.nspname IN ('gis_audit', 'gis_core', 'owner_pii')
                          AND pg_has_role(current_user, c.relowner, 'MEMBER')
                   )
              FROM pg_roles WHERE rolname = current_user
            """
        ).fetchone()
        if role != (True,):
            raise RuntimeError("Ledger worker requires a dedicated, non-owner database login")
        for _ in range(50):
            result = _process_next(conn, client, endpoint, service_certificate, certificate_sha256)
            if result is None:
                break
            if not result:
                failures += 1
    return 1 if failures else 0


def main() -> int:
    logging.basicConfig(level=logging.WARNING)
    endpoint = os.environ["GIS_LEDGER_ENDPOINT"].rstrip("/")
    if not re.fullmatch(r"https://[a-z0-9][a-z0-9-]*\.confidential-ledger\.azure\.com", endpoint):
        raise ValueError("GIS_LEDGER_ENDPOINT must be an Azure Confidential Ledger HTTPS endpoint")
    dsn = os.environ["GIS_LEDGER_DATABASE_URL"]
    postgres_identity = os.environ.get("GIS_LEDGER_POSTGRES_MANAGED_IDENTITY_CLIENT_ID")
    if postgres_identity is not None:
        validate_managed_identity_dsn(dsn, postgres_identity)
    pem = Path(os.environ["GIS_LEDGER_SERVICE_CERTIFICATE"]).read_text(encoding="ascii")

    # Give TLS and receipt verification the same pin; the SDK fetches a certificate if its input path is missing.
    with TemporaryDirectory(prefix="gis-ledger-") as directory:
        pin = Path(directory, "ledger.pem")
        pin.write_text(pem, encoding="ascii")
        with ManagedIdentityCredential(client_id=os.environ.get("GIS_LEDGER_MANAGED_IDENTITY_CLIENT_ID")) as credential:
            client = ConfidentialLedgerClient(
                endpoint, credential, api_version="2026-02-23", ledger_certificate_path=str(pin), permit_redirects=False,
                retry_total=0, connection_timeout=5, read_timeout=10,
            )
            with client:
                return drain_due(dsn, client, endpoint, pem, managed_identity_client_id=postgres_identity)


if __name__ == "__main__":
    raise SystemExit(main())
