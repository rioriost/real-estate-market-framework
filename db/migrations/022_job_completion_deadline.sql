CREATE OR REPLACE FUNCTION gis_core.complete_async_job(
    p_tenant_id TEXT, p_job_id TEXT, p_attempt_token TEXT, p_result_json JSONB
)
RETURNS gis_core.async_job LANGUAGE plpgsql AS $$
DECLARE
    v_job gis_core.async_job%ROWTYPE;
BEGIN
    IF p_tenant_id IS DISTINCT FROM gis_core.current_tenant_id() THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: session tenant does not match p_tenant_id.';
    END IF;

    SELECT * INTO v_job
      FROM gis_core.async_job
     WHERE tenant_id = p_tenant_id
       AND job_id = p_job_id
       FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'JOB_NOT_FOUND: job % not found.', p_job_id;
    END IF;

    IF v_job.status = 'completed' THEN
        RAISE EXCEPTION 'JOB_ALREADY_COMPLETED: job % is already completed.', p_job_id;
    END IF;

    IF v_job.status <> 'running' THEN
        RAISE EXCEPTION 'JOB_NOT_RUNNING: job % is in status %.', p_job_id, v_job.status;
    END IF;

    IF p_attempt_token IS NULL OR v_job.attempt_token IS DISTINCT FROM p_attempt_token THEN
        RAISE EXCEPTION 'FENCING_TOKEN_REJECTED: attempt token does not match the active lease for job %.', p_job_id;
    END IF;

    IF v_job.lease_until IS NULL OR v_job.lease_until <= clock_timestamp() THEN
        RAISE EXCEPTION 'JOB_LEASE_EXPIRED: lease for job % expired at %.', p_job_id, v_job.lease_until;
    END IF;

    UPDATE gis_core.async_job
       SET status = 'completed',
           result_json = p_result_json,
           updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant_id
       AND job_id = p_job_id
       AND status = 'running'
       AND attempt_token = p_attempt_token
       AND lease_until > clock_timestamp()
     RETURNING * INTO v_job;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'JOB_LEASE_EXPIRED: lease for job % expired before the completion update.', p_job_id;
    END IF;

    RETURN v_job;
END;
$$;
