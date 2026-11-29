-- +goose Up
UPDATE public.plans
SET entitlements=jsonb_set(entitlements,'{limits,api_requests_per_minute}',
  to_jsonb(CASE code WHEN 'business' THEN 600 WHEN 'enterprise' THEN 6000 ELSE 0 END),true),
  updated_at=now()
WHERE code IN ('free','pro','business','enterprise');

DROP FUNCTION public.tenant_authenticate_api_key(bytea);
CREATE FUNCTION public.tenant_authenticate_api_key(p_hash bytea)
RETURNS TABLE(key_id uuid, tenant_id uuid, user_id uuid, role text, scopes text[], request_limit bigint)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  WITH authorized AS (
    SELECT k.id AS key_id,k.tenant_id,k.created_by,m.role,k.scopes,p.entitlements
      FROM public.api_keys AS k
      JOIN public.memberships AS m ON m.tenant_id=k.tenant_id AND m.user_id=k.created_by
      JOIN public.users AS u ON u.id=m.user_id AND u.status='active'
      JOIN public.subscriptions AS s ON s.tenant_id=k.tenant_id AND s.status='active'
      JOIN public.plans AS p ON p.id=s.plan_id AND p.entitlements->'features'->>'api_access'='true'
     WHERE k.key_hash=p_hash
       AND k.revoked_at IS NULL
       AND (k.expires_at IS NULL OR k.expires_at>pg_catalog.now())
       AND (m.role='owner' OR 'rules:write' <> ALL(k.scopes))
     ORDER BY s.created_at DESC
     LIMIT 1
  ), used AS (
    UPDATE public.api_keys AS k
       SET last_used_at=pg_catalog.now(),updated_at=pg_catalog.now()
      FROM authorized AS a
     WHERE k.id=a.key_id
    RETURNING a.key_id,a.tenant_id,a.created_by,a.role,a.scopes,a.entitlements
  )
  SELECT used.key_id,used.tenant_id,used.created_by,used.role,used.scopes,
         coalesce((used.entitlements #>> '{limits,api_requests_per_minute}')::bigint,0)
    FROM used
$$;

ALTER FUNCTION public.tenant_authenticate_api_key(bytea) OWNER TO waf_worker;
REVOKE ALL ON FUNCTION public.tenant_authenticate_api_key(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.tenant_authenticate_api_key(bytea) TO waf_api;

-- +goose Down
DROP FUNCTION public.tenant_authenticate_api_key(bytea);
CREATE FUNCTION public.tenant_authenticate_api_key(p_hash bytea)
RETURNS TABLE(key_id uuid, tenant_id uuid, user_id uuid, role text, scopes text[])
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  UPDATE public.api_keys AS k
     SET last_used_at=pg_catalog.now(),updated_at=pg_catalog.now()
    FROM public.memberships AS m
    JOIN public.users AS u ON u.id=m.user_id AND u.status='active'
   WHERE k.key_hash=p_hash
     AND k.revoked_at IS NULL
     AND (k.expires_at IS NULL OR k.expires_at>pg_catalog.now())
     AND m.tenant_id=k.tenant_id
     AND m.user_id=k.created_by
     AND (m.role='owner' OR 'rules:write' <> ALL(k.scopes))
     AND EXISTS (
       SELECT 1 FROM public.subscriptions AS s
       JOIN public.plans AS p ON p.id=s.plan_id
        WHERE s.tenant_id=k.tenant_id AND s.status='active'
          AND p.entitlements->'features'->>'api_access'='true'
     )
  RETURNING k.id,k.tenant_id,k.created_by,m.role,k.scopes
$$;
ALTER FUNCTION public.tenant_authenticate_api_key(bytea) OWNER TO waf_worker;
REVOKE ALL ON FUNCTION public.tenant_authenticate_api_key(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.tenant_authenticate_api_key(bytea) TO waf_api;

UPDATE public.plans
SET entitlements=entitlements #- '{limits,api_requests_per_minute}',updated_at=now()
WHERE code IN ('free','pro','business','enterprise');
