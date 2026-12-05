CREATE TABLE IF NOT EXISTS public.admin_login_attempts (
    client_key text PRIMARY KEY CHECK (client_key ~ '^[0-9a-f]{64}$'),
    window_started_at timestamptz NOT NULL,
    failed_attempts integer NOT NULL CHECK (failed_attempts >= 0)
);

CREATE INDEX IF NOT EXISTS admin_login_attempts_window_started_at_idx
    ON public.admin_login_attempts (window_started_at);

ALTER TABLE public.admin_login_attempts ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.admin_login_attempts FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.admin_login_attempts TO service_role;

CREATE OR REPLACE FUNCTION public.is_admin_login_blocked(
    p_client_key text,
    p_max_attempts integer,
    p_window_seconds integer
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_failed_attempts integer;
BEGIN
    IF p_client_key IS NULL
       OR p_client_key !~ '^[0-9a-f]{64}$'
       OR p_max_attempts IS NULL
       OR p_max_attempts < 1
       OR p_window_seconds IS NULL
       OR p_window_seconds < 1 THEN
        RAISE EXCEPTION 'Invalid login rate-limit parameters';
    END IF;

    SELECT failed_attempts
      INTO v_failed_attempts
      FROM public.admin_login_attempts
     WHERE client_key = p_client_key
       AND window_started_at > now() - make_interval(secs => p_window_seconds);

    RETURN COALESCE(v_failed_attempts >= p_max_attempts, false);
END;
$$;

CREATE OR REPLACE FUNCTION public.record_admin_login_failure(
    p_client_key text,
    p_max_attempts integer,
    p_window_seconds integer
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_window_started_at timestamptz;
    v_failed_attempts integer;
BEGIN
    IF p_client_key IS NULL
       OR p_client_key !~ '^[0-9a-f]{64}$'
       OR p_max_attempts IS NULL
       OR p_max_attempts < 1
       OR p_window_seconds IS NULL
       OR p_window_seconds < 1 THEN
        RAISE EXCEPTION 'Invalid login rate-limit parameters';
    END IF;

    DELETE FROM public.admin_login_attempts
     WHERE window_started_at <= v_now - make_interval(secs => p_window_seconds);

    INSERT INTO public.admin_login_attempts (client_key, window_started_at, failed_attempts)
    VALUES (p_client_key, v_now, 1)
    ON CONFLICT (client_key) DO NOTHING;

    SELECT window_started_at, failed_attempts
      INTO v_window_started_at, v_failed_attempts
      FROM public.admin_login_attempts
     WHERE client_key = p_client_key
     FOR UPDATE;

    IF v_window_started_at <= v_now - make_interval(secs => p_window_seconds) THEN
        UPDATE public.admin_login_attempts
           SET window_started_at = v_now, failed_attempts = 1
         WHERE client_key = p_client_key;
        RETURN true;
    END IF;

    IF v_failed_attempts >= p_max_attempts THEN
        RETURN false;
    END IF;

    UPDATE public.admin_login_attempts
       SET failed_attempts = v_failed_attempts + 1
     WHERE client_key = p_client_key;

    RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION public.clear_admin_login_attempts(p_client_key text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    IF p_client_key IS NULL OR p_client_key !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'Invalid login rate-limit client key';
    END IF;

    DELETE FROM public.admin_login_attempts
     WHERE client_key = p_client_key;
END;
$$;

REVOKE ALL ON FUNCTION public.is_admin_login_blocked(text, integer, integer) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.record_admin_login_failure(text, integer, integer) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.clear_admin_login_attempts(text) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.is_admin_login_blocked(text, integer, integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.record_admin_login_failure(text, integer, integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.clear_admin_login_attempts(text) TO service_role;
