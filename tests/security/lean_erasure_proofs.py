"""Translate the checked PostGIS and local-volume erasure path, without running it."""

from __future__ import annotations

import ast
from hashlib import sha256
from pathlib import Path
from textwrap import dedent

REPOSITORY = "api/repositories/postgis_repo.py"
KEYS = "api/security/pii_keys.py"
CONNECT = "api/security/postgres_auth.py"
MIGRATION = "db/migrations/010_pii_erasure_intent.sql"
VERIFIER = "formal/VerifyErasure.lean"
ERASURE = "runtime_erasure_refines_contract"
MARKER = "-- ERASURE_RUNTIME_DECLARATIONS"

# The other reviewed migrations establish the base tables and the audit outbox.
# Seal the full migration set to catch indirect triggers, cascades, or overrides,
# even when they do not contain a literal reference to a PII relation.
_INHERITED = (
    "001_gis_schema.sql", "002_spatial_partitions_indexes.sql", "003_rls_and_entitlements.sql",
    "004_pii_and_anonymizer.sql", "005_quality_hardening.sql", "006_release_safety.sql",
    "007_gis_runtime.sql", "008_fabric_snapshot_materialization.sql", "009_audit_ledger_outbox.sql",
    "011_frozen_release_features.sql", "012_review_run_integrity.sql", "013_run_evidence_projection.sql",
    "014_review_entitlement.sql", "015_seal_dataset_staging.sql", "016_dataset_publication_integrity.sql",
    "017_catchment_source_kinds.sql", "018_analysis_run_entitlement.sql", "019_analysis_run_read_scope.sql",
    "020_mesh_count_visibility.sql", "021_frozen_zoning_features.sql", "022_job_completion_deadline.sql",
)
_INHERITED_DIGEST = "c7f26996ea2fbf4f0d62dc3b21386a0abc3489249108ec8006d75d4150ec0193"
PROOF_SOURCES = {ERASURE: (REPOSITORY, KEYS, CONNECT, MIGRATION, *(f"db/migrations/{p}" for p in _INHERITED))}


def _sql(source: str) -> str:
    # Only normalize whole-line indentation; SQL string contents must be exact.
    return "\n".join(line.strip() for line in source.strip().splitlines())


class _SqlLiterals(ast.NodeTransformer):
    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, str) and node.value.lstrip().startswith(("SELECT ", "UPDATE ", "INSERT ")):
            return ast.Constant(_sql(node.value))
        return node


def _shape(node: ast.AST) -> str:
    return ast.dump(_SqlLiterals().visit(node))


def _matches(body: list[ast.stmt], template: str) -> bool:
    return list(map(_shape, body)) == list(map(_shape, ast.parse(dedent(template)).body))


def _expect(body: list[ast.stmt], template: str, label: str) -> None:
    if not _matches(body, template):
        raise ValueError(f"Unsupported erasure source: {label}")


def _plain_class(module: ast.Module, name: str) -> ast.ClassDef:
    classes = [x for x in module.body if isinstance(x, ast.ClassDef) and x.name == name]
    if len(classes) != 1 or classes[0].bases or classes[0].keywords or classes[0].decorator_list:
        raise ValueError(f"Expected one plain erasure class: {name}")
    return classes[0]


def _body(node: ast.Module | ast.ClassDef, name: str, parameters: str, *decorators: str) -> list[ast.stmt]:
    definitions = [x for x in node.body if isinstance(x, ast.FunctionDef) and x.name == name]
    if len(definitions) != 1:
        raise ValueError(f"Expected one erasure function: {name}")
    function = definitions[0]
    if [_shape(x) for x in function.decorator_list] != [_shape(ast.parse(x, mode="eval").body) for x in decorators]:
        raise ValueError(f"Unsupported decorations on erasure function: {name}")
    expected = ast.parse(f"def {name}({parameters}): pass").body[0]
    assert isinstance(expected, ast.FunctionDef)
    for argument in ast.walk(function.args):
        if isinstance(argument, ast.arg):
            argument.annotation = None
    if _shape(function.args) != _shape(expected.args):
        raise ValueError(f"Unsupported erasure parameters: {name}")
    return function.body[1:] if ast.get_docstring(function) is not None else function.body


def _scope(statement: ast.stmt, expression: str, label: str) -> list[ast.stmt]:
    expected = ast.parse(f"with {expression}:\n    pass").body[0]
    if not isinstance(statement, ast.With) or not isinstance(expected, ast.With) or (
        list(map(_shape, statement.items)) != list(map(_shape, expected.items))
    ):
        raise ValueError(f"Unsupported erasure scope: {label}")
    return statement.body


def _steps(body: list[ast.stmt], choices: tuple[tuple[str, str], ...], label: str) -> list[str]:
    result = []
    for statement in body:
        for template, step in choices:
            if _matches([statement], template):
                result.append(step)
                break
        else:
            raise ValueError(f"Unsupported erasure step: {label}")
    return result


def _lean_list(steps: list[str]) -> str:
    return "[" + ", ".join(steps) + "]"


def _volume(source: str) -> list[str]:
    keys = _plain_class(ast.parse(source), "ParcelKeyStore")
    _expect(_body(keys, "__init__", "self, directory, wrapping_key=None, *, volume_id=None"), """
        if not directory or not Path(directory).is_absolute():
            raise KeyStoreUnavailable("GIS_PII_KEY_DIRECTORY must identify the separate key volume")
        if (wrapping_key is not None or volume_id is not None) and not VOLUME_ID_PATTERN.fullmatch(volume_id or ""):
            raise KeyStoreUnavailable("GIS_PII_KEY_VOLUME_ID must be the configured 32-character volume ID")
        self.directory = Path(directory)
        self.wrapping_key = wrapping_key
        self.volume_id = volume_id
    """, "configured local volume")
    _expect(_body(keys, "from_environment", "cls", "classmethod"), """
        key_id = os.environ.get("GIS_PII_KEY_VAULT_KEY_ID")
        managed_identity = os.environ.get("GIS_PII_MANAGED_IDENTITY_CLIENT_ID")
        if key_id is None and (os.environ.get("APP_ENV", "").strip().lower() == "production" or managed_identity is not None):
            raise KeyStoreUnavailable("GIS_PII_KEY_VAULT_KEY_ID is required for managed PII keys")
        wrapping_key = KeyVaultWrappingKey(key_id, managed_identity) if key_id is not None else None
        return cls(os.environ.get("GIS_PII_KEY_DIRECTORY"), wrapping_key, volume_id=os.environ.get("GIS_PII_KEY_VOLUME_ID"))
    """, "key store selection")
    _expect(_body(keys, "_volume", "self", "contextmanager"), """
        try:
            fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                info = os.fstat(fd)
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                    raise KeyStoreUnavailable("PII key volume must be owned by the process UID with mode 0700")
                if self.volume_id is not None:
                    expected = self.volume_id.encode("ascii") + b"\\n"
                    try:
                        actual = self._read_file(fd, VOLUME_ID_FILE, len(expected) + 1)
                    except FileNotFoundError as exc:
                        raise KeyStoreUnavailable("PII key volume has no identity marker") from exc
                    if actual != expected:
                        raise KeyStoreUnavailable("PII key volume identity does not match")
                yield fd
            finally:
                os.close(fd)
        except OSError as exc:
            raise KeyStoreUnavailable("PII key volume I/O failed") from exc
    """, "verified directory descriptor")
    _expect(_body(keys, "_check_file", "info", "staticmethod"), """
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise KeyStoreUnavailable("Unexpected or linked file on the PII key volume")
    """, "file and link validation")
    _expect(_body(keys, "_unlink", "directory_fd, name", "staticmethod"), """
        try:
            os.unlink(name, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
    """, "relative unlink and error propagation")
    _expect(_body(keys, "_read_file", "cls, directory_fd, name, limit=-1", "classmethod"), """
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(fd)
            cls._check_file(info)
            if name == VOLUME_ID_FILE and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
                raise KeyStoreUnavailable("PII key volume identity marker must be owned by the process UID with mode 0600")
            return file.read(limit)
    """, "relative key and volume-marker read")
    _expect(_body(keys, "get", "self, key_id"), """
        with self._volume() as fd:
            try:
                contents = self._read_file(fd, UUID(key_id).hex)
            except FileNotFoundError as exc:
                raise KeyStoreUnavailable("Parcel key is missing; erasure is not confirmed") from exc
        if self.wrapping_key is not None:
            return self.wrapping_key.unwrap(contents)
        if len(contents) != 32:
            raise KeyStoreUnavailable("PII key is not a local parcel key")
        return contents
    """, "main-entry key lookup and missing-key error")
    destroy = _body(keys, "destroy", "self, key_id")
    if len(destroy) != 3:
        raise ValueError("Unsupported erasure volume destruction path")
    _expect(destroy[:1], "name = UUID(key_id).hex", "canonical file name")
    match destroy[1]:
        case ast.Assign(targets=[ast.Name(id="entries")], value=ast.Tuple(elts=entries)):
            names = {_shape(ast.parse(expr, mode="eval").body): tag for expr, tag in (
                ('f".wrap-{name}"', ".staged"), ("name", ".main")
            )}
            files = [names.get(_shape(e)) for e in entries]
            if any(entry is None for entry in files):
                raise ValueError("Unsupported erasure volume entry")
        case _:
            raise ValueError("Unsupported erasure volume entry list")
    io = _scope(destroy[2], "self._volume() as fd", "destruction")
    _expect(io[:1], """
        for entry in entries:
            try:
                self._check_file(os.stat(entry, dir_fd=fd, follow_symlinks=False))
            except FileNotFoundError:
                continue
    """, "validate the entries on the same descriptor")
    actions = _steps(io[1:], (
        ("for entry in entries:\n    self._unlink(fd, entry)", "unlink"),
        ("os.fsync(fd)", "sync"),
    ), "unlink and directory sync")
    return [step for action in actions for step in (
        [f".unlink {entry}" for entry in files] if action == "unlink" else [".sync"]
    )]


_LOCK = """
    row = conn.execute(
        '''
        SELECT key_vault_kid, aead_ciphertext_b64, shredded_at IS NOT NULL, shred_request_audit_id
        FROM owner_pii.parcel_owner_vault WHERE tenant_id = %s AND parcel_pseudo_id = %s FOR UPDATE
        ''',
        (tenant_id, parcel),
    ).fetchone()
    if row is None:
        raise KeyError(parcel)
    return row[0], row[1], row[2], row[3]
"""
_AUDIT = """
    audit_id = f"aud-{uuid4().hex}"
    conn.execute(
        '''
        INSERT INTO owner_pii.pii_decryption_audit
            (audit_id, tenant_id, parcel_pseudo_id, actor_id, actor_role, access_reason)
        VALUES (%s, %s, %s, %s, %s, %s)
        ''',
        (audit_id, tenant_id, parcel, actor, role, reason),
    )
    return audit_id
"""
_REQUEST_WRITE = """
    if request_audit_id is None:
        request_audit_id = self._audit_pii(
            conn, tenant_id, parcel_pseudo_id, actor_id, actor_role, f"CRYPTO_SHRED_REQUEST: {reason.strip()}",
        )
        conn.execute(
            '''
            UPDATE owner_pii.parcel_owner_vault SET shred_request_audit_id = %s
             WHERE tenant_id = %s AND parcel_pseudo_id = %s
            ''',
            (request_audit_id, tenant_id, parcel_pseudo_id),
        )
"""
_DESTROY = """
    try:
        self._keys().destroy(locked_key_id)
    except OSError as exc:
        raise KeyStoreUnavailable("Parcel key deletion could not be confirmed") from exc
"""
_REDACT = """
    conn.execute(
        '''
        UPDATE owner_pii.parcel_owner_vault
           SET aead_ciphertext_b64 = 'SHREDDED', lot_number_hmac = 'SHREDDED',
               lot_number_masked = 'SHREDDED', owner_name_masked = 'SHREDDED',
               shredded_at = clock_timestamp()
         WHERE tenant_id = %s AND parcel_pseudo_id = %s
        ''',
        (tenant_id, parcel_pseudo_id),
    )
"""
_COMPLETE_AUDIT = """
    audit_id = self._audit_pii(
        conn, tenant_id, parcel_pseudo_id, actor_id, actor_role,
        f"CRYPTO_SHRED: {reason.strip()} (request {request_audit_id})",
    )
"""


def _shred(repo: ast.ClassDef) -> tuple[list[str], list[str]]:
    shred = _body(repo, "shred_pii", "self, tenant_id, parcel_pseudo_id, actor_id, actor_role, reason")
    if len(shred) != 3:
        raise ValueError("Expected one shred connection and a return after both transactions")
    _expect(shred[:1], """
        if actor_role != "PRIVACY_OFFICER" or len(reason.strip()) < 5:
            raise PermissionError("PII_SHRED_FORBIDDEN")
    """, "shred authorization")
    _expect(shred[-1:], """
        return {
            "shredded": True,
            "parcel_pseudo_id": parcel_pseudo_id,
            "audit_id": audit_id,
            "request_audit_id": request_audit_id,
            "audit_backend": "postgresql",
            "ledger_receipt_id": None,
        }
    """, "shred success return")
    tx = _scope(shred[1], "self._connect(autocommit=True) as conn", "autocommit connection")
    if len(tx) != 3:
        raise ValueError("Expected two distinct erasure transactions")
    _expect(tx[:1], 'conn.execute("SET synchronous_commit = on")', "synchronous transaction commit")
    request = _scope(tx[1], "conn.transaction()", "request transaction")
    _expect(request[:3], """
        self._set_tx_context(conn, tenant_id, actor_id, actor_role)
        key_id, _, shredded, request_audit_id = self._lock_pii(conn, tenant_id, parcel_pseudo_id)
        if shredded:
            raise PiiShreddedError("Parcel PII was already erased")
    """, "request row lock")
    _expect(request[3:], _REQUEST_WRITE, "durable request and its audit")
    completion = _scope(tx[2], "conn.transaction()", "completion transaction")
    _expect(completion[:4], """
        self._set_tx_context(conn, tenant_id, actor_id, actor_role)
        locked_key_id, _, shredded, locked_request_id = self._lock_pii(conn, tenant_id, parcel_pseudo_id)
        if shredded:
            raise PiiShreddedError("Parcel PII was already erased")
        if (locked_key_id, locked_request_id) != (key_id, request_audit_id):
            raise KeyStoreUnavailable("Parcel erasure request changed before completion")
    """, "same row, key and request re-locked for completion")
    steps = _steps(completion[4:], (
        (_DESTROY, ".destroyKey"), (_REDACT, ".redact"), (_COMPLETE_AUDIT, ".insertAudit"),
    ), "completion bindings")
    if sorted(steps) != [".destroyKey", ".insertAudit", ".redact"]:
        raise ValueError("Expected one key deletion, completion update and completion audit")
    # Each audit insert also writes an outbox entry via migration 009.
    writes = [".audit", ".outbox", ".ownerVault"]
    for step in steps:
        if step == ".redact":
            writes.append(".ownerVault")
        elif step == ".insertAudit":
            writes.extend((".audit", ".outbox"))
    return steps, writes


def _read(repo: ast.ClassDef) -> list[str]:
    decrypt = _body(repo, "decrypt_pii", "self, tenant_id, parcel_pseudo_id, actor_id, actor_role, access_reason")
    _expect(decrypt[:1], """
        if actor_role not in {"LICENSED_APPRAISER", "PRIVACY_OFFICER"} or len(access_reason.strip()) < 5:
            raise PermissionError("PII_DECRYPT_FORBIDDEN")
    """, "decrypt authorization")
    if len(decrypt) != 3:
        raise ValueError("Unsupported decrypt connection or response")
    _expect(decrypt[-1:], """
        return {**plaintext, "parcel_pseudo_id": parcel_pseudo_id, "audit_id": audit_id,
                "audit_backend": "postgresql", "ledger_receipt_id": None}
    """, "plaintext response")
    read = _scope(decrypt[1], "self._connect() as conn", "read transaction")
    _expect(read[:2], """
        self._set_tx_context(conn, tenant_id, actor_id, actor_role)
        key_id, ciphertext, shredded, request_audit_id = self._lock_pii(conn, tenant_id, parcel_pseudo_id)
    """, "locked read bindings")
    _expect(read[-4:], """
        payload = base64.b64decode(ciphertext, validate=True)
        aad = json.dumps([tenant_id, parcel_pseudo_id], separators=(",", ":")).encode()
        plaintext = json.loads(AESGCM(key).decrypt(payload[:12], payload[12:], aad))
        audit_id = self._audit_pii(conn, tenant_id, parcel_pseudo_id, actor_id, actor_role, access_reason.strip())
    """, "decryption and audit after gates")
    return _steps(read[2:-4], (
        ('if shredded:\n    raise PiiShreddedError("Parcel PII was erased")', ".rejectShredded"),
        ('if request_audit_id is not None:\n    raise PiiErasurePendingError("Parcel PII is pending erasure")',
         ".rejectIntent"),
        ("key = self._keys().get(key_id)", ".loadMain"),
    ), "repository read gate")


def _repository(source: str, connection: str) -> tuple[list[str], list[str], list[str]]:
    repo = _plain_class(ast.parse(source), "PostGISRepository")
    _expect(_body(repo, "_keys", "self"),
            "return self.key_store or ParcelKeyStore.from_environment()", "repository key store")
    _expect(_body(repo, "_connect", "self, *, connect_timeout=None, autocommit=False"), """
        return connect_postgres(
            self.dsn, managed_identity_client_id=self._managed_identity_client_id,
            connect_timeout=connect_timeout, autocommit=autocommit,
        )
    """, "repository connection mode")
    _expect(_body(ast.parse(connection), "connect_postgres",
                  "dsn, *, managed_identity_client_id=None, connect_timeout=None, autocommit=False"), r"""
        if managed_identity_client_id is None:
            return psycopg.connect(dsn, connect_timeout=connect_timeout, autocommit=autocommit)
        identity, params = _managed_identity_params(dsn, managed_identity_client_id)
        try:
            token = _credential(identity).get_token(_POSTGRES_SCOPE).token
        except (AzureError, ValueError):
            raise psycopg.OperationalError("PostgreSQL managed identity token acquisition failed") from None
        if not isinstance(token, str) or not token.strip() or "\0" in token:
            raise psycopg.OperationalError("PostgreSQL managed identity token acquisition failed")
        return psycopg.connect(
            make_conninfo("", **params), connect_timeout=connect_timeout, autocommit=autocommit, password=token
        )
    """, "driver autocommit binding")
    _expect(_body(repo, "_set_tx_context", 'self, conn, tenant_id, actor_id="system", actor_role="VIEWER"'), """
        conn.execute(
            '''
            SELECT set_config('app.current_tenant_id', %s, true),
                   set_config('app.current_actor_id', %s, true),
                   set_config('app.current_actor_role', %s, true)
            ''',
            (tenant_id, actor_id, actor_role),
        )
    """, "transaction-local principal parameters")
    _expect(_body(repo, "_lock_pii", "self, conn, tenant_id, parcel"), _LOCK, "row lock, column and parameter bindings")
    _expect(_body(repo, "_audit_pii", "self, conn, tenant_id, parcel, actor, role, reason"),
            _AUDIT, "audit table and parameter bindings")
    completion, writes = _shred(repo)
    return completion, writes, _read(repo)


_TRIGGER = """
    ALTER TABLE owner_pii.parcel_owner_vault
        ADD COLUMN shred_request_audit_id TEXT REFERENCES owner_pii.pii_decryption_audit (audit_id);

    CREATE FUNCTION owner_pii.guard_parcel_erasure()
    RETURNS TRIGGER
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
    BEGIN
        IF OLD.shred_request_audit_id IS NOT NULL AND
           (NEW.tenant_id, NEW.parcel_pseudo_id, NEW.key_vault_kid, NEW.shred_request_audit_id)
           IS DISTINCT FROM (OLD.tenant_id, OLD.parcel_pseudo_id, OLD.key_vault_kid, OLD.shred_request_audit_id) THEN
            RAISE EXCEPTION 'PII_ERASURE_INTENT_IMMUTABLE';
        END IF;

        IF NEW.shred_request_audit_id IS DISTINCT FROM OLD.shred_request_audit_id AND NOT EXISTS (
            SELECT 1
            FROM owner_pii.pii_decryption_audit AS audit
            WHERE audit.audit_id = NEW.shred_request_audit_id
              AND audit.tenant_id = OLD.tenant_id
              AND audit.parcel_pseudo_id = OLD.parcel_pseudo_id
              AND audit.actor_id = gis_core.current_actor_id()
              AND audit.actor_role = 'PRIVACY_OFFICER'
              AND gis_core.current_actor_role() = 'PRIVACY_OFFICER'
              AND starts_with(audit.access_reason, 'CRYPTO_SHRED_REQUEST: ')
        ) THEN
            RAISE EXCEPTION 'PII_ERASURE_INTENT_REQUIRES_AUDIT';
        END IF;

        IF NEW.shredded_at IS DISTINCT FROM OLD.shredded_at AND
           (OLD.shredded_at IS NOT NULL OR OLD.shred_request_audit_id IS NULL
            OR gis_core.current_actor_role() <> 'PRIVACY_OFFICER'
            OR NEW.aead_ciphertext_b64 <> 'SHREDDED' OR NEW.lot_number_hmac <> 'SHREDDED'
            OR NEW.lot_number_masked <> 'SHREDDED' OR NEW.owner_name_masked <> 'SHREDDED') THEN
            RAISE EXCEPTION 'PII_ERASURE_COMPLETION_INVALID';
        END IF;
        RETURN NEW;
    END;
    $$;

    CREATE TRIGGER trg_guard_parcel_erasure
    BEFORE UPDATE ON owner_pii.parcel_owner_vault
    FOR EACH ROW EXECUTE FUNCTION owner_pii.guard_parcel_erasure();
"""
_MASK = """
    CASE
        WHEN v.shredded_at IS NOT NULL THEN '[CRYPTO-SHREDDED]'
        WHEN v.shred_request_audit_id IS NOT NULL THEN '[ERASURE-PENDING]'
        ELSE v.{column}_masked
    END AS {column}_display,
"""
_VIEW = """
    CREATE OR REPLACE VIEW gis_core.v_parcel_owner_masked AS
    SELECT
        v.tenant_id,
        v.parcel_pseudo_id,
    {mask}
        v.key_vault_kid,
        (v.shredded_at IS NOT NULL) AS is_shredded
    FROM owner_pii.parcel_owner_vault AS v
    WHERE v.tenant_id = gis_core.current_tenant_id();
"""


def _migration(source: str) -> str:
    view = _VIEW.format(mask="\n".join(_MASK.strip().format(column=c) for c in ("lot_number", "owner_name")))
    trigger, delimiter, body = _sql(source).partition("\n\nCREATE OR REPLACE VIEW ")
    if trigger != _sql(_TRIGGER):
        raise ValueError("Unsupported erasure migration trigger or audit relationship")
    if not delimiter or "CREATE OR REPLACE VIEW " + body != _sql(view):
        raise ValueError("Unsupported erasure masked view")
    return dedent("""
        private def runtimeGuard (f : GuardFacts) : Bool :=
          !(f.oldIntent && f.bindingChanged) &&
          !(f.intentChanged && !f.matchingRequestAudit) &&
          !(f.completionChanged && (f.oldCompletion || !f.oldIntent || !f.privacyOfficer || !f.redacted))

        private def runtimeMasked (shredded intent : Bool) (lot owner : String) : String × String :=
          if shredded then ("[CRYPTO-SHREDDED]", "[CRYPTO-SHREDDED]")
          else if intent then ("[ERASURE-PENDING]", "[ERASURE-PENDING]")
          else (lot, owner)
    """).strip()


def _render(repository: str, keys: str, connection: str, migration: str, template: str) -> str:
    completion, writes, read = _repository(repository, connection)
    volume = _volume(keys)
    if template.count(MARKER) != 1:
        raise ValueError("Expected one Lean erasure insertion point")
    declarations = "\n".join((
        f"private def runtimeVolume : List VolumeStep := {_lean_list(volume)}",
        f"private def runtimeRead : List ReadStep := {_lean_list(read)}",
        "private def runtimeRequest : List RequestStep := [.insertAudit, .updateIntent]",
        f"private def runtimeCompletion : List CompletionStep := {_lean_list(completion)}",
        f"private def runtimeWrites : List Surface := {_lean_list(writes)}",
        _migration(migration),
    ))
    return template.replace(MARKER, declarations)


def render(root: Path) -> str:
    """Build a self-contained artifact for the release gate to verify in Lake."""
    paths = sorted((root / "db/migrations").glob("*.sql"))
    reviewed = [path for path in paths if path.name != Path(MIGRATION).name]
    if tuple(path.name for path in reviewed) != _INHERITED:
        raise ValueError("Unreviewed migration set for erasure")
    digest = sha256(b"".join(p.name.encode() + b"\0" + sha256(p.read_bytes()).digest() for p in reviewed))
    if digest.hexdigest() != _INHERITED_DIGEST:
        raise ValueError("Changed inherited erasure migrations (schema, triggers, or outbox)")
    return _render(*((root / path).read_text(encoding="utf-8") for path in
                     (REPOSITORY, KEYS, CONNECT, MIGRATION, VERIFIER)))
