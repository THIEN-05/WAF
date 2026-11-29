-- +goose Up
CREATE OR REPLACE FUNCTION public.tenant_create_api_key(
  p_id uuid,p_tenant uuid,p_name text,p_hash bytea,p_scopes text[],p_actor uuid,p_audit_id uuid,p_expires timestamptz
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
  IF NULLIF(pg_catalog.current_setting('app.tenant_id',true),'') IS DISTINCT FROM p_tenant::text
     OR NULLIF(pg_catalog.current_setting('app.user_id',true),'') IS DISTINCT FROM p_actor::text
     OR p_scopes IS NULL OR pg_catalog.cardinality(p_scopes)=0
     OR EXISTS (SELECT 1 FROM pg_catalog.unnest(p_scopes) AS s(scope)
       WHERE s.scope <> ALL(ARRAY['sites:read','rules:write','analytics:read']::text[]))
     OR (p_expires IS NOT NULL AND p_expires<=pg_catalog.now())
     OR NOT EXISTS (
       SELECT 1 FROM public.memberships AS m
        WHERE m.tenant_id=p_tenant AND m.user_id=p_actor
          AND m.role IN ('owner','admin')
          AND (m.role='owner' OR 'rules:write' <> ALL(p_scopes))
     )
     OR NOT EXISTS (
       SELECT 1 FROM public.subscriptions AS s
       JOIN public.plans AS p ON p.id=s.plan_id
        WHERE s.tenant_id=p_tenant AND s.status='active'
          AND p.entitlements->'features'->>'api_access'='true'
     ) THEN
    RAISE EXCEPTION 'forbidden' USING ERRCODE='42501';
  END IF;
  INSERT INTO public.api_keys(id,tenant_id,name,key_hash,scopes,created_by,expires_at)
    VALUES(p_id,p_tenant,p_name,p_hash,p_scopes,p_actor,p_expires);
  INSERT INTO public.audit_logs(id,tenant_id,actor_type,actor_id,action,entity,entity_id,diff)
    VALUES(p_audit_id,p_tenant,'user',p_actor,'api_key.create','api_key',p_id,
      pg_catalog.jsonb_build_object('name',p_name,'scopes',p_scopes));
END $$;

CREATE OR REPLACE FUNCTION public.tenant_authenticate_api_key(p_hash bytea)
RETURNS TABLE(key_id uuid, tenant_id uuid, user_id uuid, role text, scopes text[])
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  UPDATE public.api_keys AS k
     SET last_used_at=pg_catalog.now(), updated_at=pg_catalog.now()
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

ALTER FUNCTION public.tenant_create_api_key(uuid,uuid,text,bytea,text[],uuid,uuid,timestamptz) OWNER TO waf_worker;
ALTER FUNCTION public.tenant_authenticate_api_key(bytea) OWNER TO waf_worker;
REVOKE ALL ON FUNCTION public.tenant_create_api_key(uuid,uuid,text,bytea,text[],uuid,uuid,timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.tenant_authenticate_api_key(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.tenant_create_api_key(uuid,uuid,text,bytea,text[],uuid,uuid,timestamptz) TO waf_api;
GRANT EXECUTE ON FUNCTION public.tenant_authenticate_api_key(bytea) TO waf_api;

-- +goose Down
CREATE OR REPLACE FUNCTION public.tenant_authenticate_api_key(p_hash bytea)
RETURNS TABLE(key_id uuid, tenant_id uuid, user_id uuid, role text, scopes text[])
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  UPDATE public.api_keys AS k
     SET last_used_at=pg_catalog.now(), updated_at=pg_catalog.now()
    FROM public.memberships AS m
    JOIN public.users AS u ON u.id=m.user_id AND u.status='active'
   WHERE k.key_hash=p_hash
     AND k.revoked_at IS NULL
     AND (k.expires_at IS NULL OR k.expires_at>pg_catalog.now())
     AND m.tenant_id=k.tenant_id AND m.user_id=k.created_by
     AND EXISTS (
       SELECT 1 FROM public.subscriptions AS s
       JOIN public.plans AS p ON p.id=s.plan_id
        WHERE s.tenant_id=k.tenant_id AND s.status='active'
          AND p.entitlements->'features'->>'api_access'='true'
     )
  RETURNING k.id,k.tenant_id,k.created_by,m.role,k.scopes
$$;

CREATE OR REPLACE FUNCTION public.tenant_create_api_key(
  p_id uuid,p_tenant uuid,p_name text,p_hash bytea,p_scopes text[],p_actor uuid,p_audit_id uuid,p_expires timestamptz
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
  IF NULLIF(pg_catalog.current_setting('app.tenant_id',true),'') IS DISTINCT FROM p_tenant::text
     OR NULLIF(pg_catalog.current_setting('app.user_id',true),'') IS DISTINCT FROM p_actor::text
     OR p_scopes IS NULL OR pg_catalog.cardinality(p_scopes)=0
     OR EXISTS (SELECT 1 FROM pg_catalog.unnest(p_scopes) AS s(scope)
       WHERE s.scope <> ALL(ARRAY['sites:read','rules:write','analytics:read']::text[]))
     OR NOT EXISTS (SELECT 1 FROM public.memberships WHERE tenant_id=p_tenant AND user_id=p_actor AND role IN ('owner','admin')) THEN
    RAISE EXCEPTION 'forbidden' USING ERRCODE='42501';
  END IF;
  INSERT INTO public.api_keys(id,tenant_id,name,key_hash,scopes,created_by,expires_at)
    VALUES(p_id,p_tenant,p_name,p_hash,p_scopes,p_actor,p_expires);
  INSERT INTO public.audit_logs(id,tenant_id,actor_type,actor_id,action,entity,entity_id,diff)
    VALUES(p_audit_id,p_tenant,'user',p_actor,'api_key.create','api_key',p_id,
      pg_catalog.jsonb_build_object('name',p_name,'scopes',p_scopes));
END $$;

ALTER FUNCTION public.tenant_create_api_key(uuid,uuid,text,bytea,text[],uuid,uuid,timestamptz) OWNER TO waf_worker;
ALTER FUNCTION public.tenant_authenticate_api_key(bytea) OWNER TO waf_worker;
REVOKE ALL ON FUNCTION public.tenant_create_api_key(uuid,uuid,text,bytea,text[],uuid,uuid,timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.tenant_authenticate_api_key(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.tenant_create_api_key(uuid,uuid,text,bytea,text[],uuid,uuid,timestamptz) TO waf_api;
GRANT EXECUTE ON FUNCTION public.tenant_authenticate_api_key(bytea) TO waf_api;
