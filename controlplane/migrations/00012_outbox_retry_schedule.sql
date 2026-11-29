-- +goose Up
ALTER TABLE public.config_change_outbox
  ADD COLUMN available_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN dead_lettered_at timestamptz,
  ADD COLUMN last_error text;

CREATE INDEX config_change_outbox_ready_idx
  ON public.config_change_outbox(available_at,created_at,id)
  WHERE published_at IS NULL AND dead_lettered_at IS NULL;

REVOKE ALL ON public.config_change_outbox FROM PUBLIC, waf_api;
GRANT SELECT (id,payload,attempts,created_at,published_at,available_at,dead_lettered_at,last_error),
  UPDATE (published_at,attempts,updated_at,available_at,dead_lettered_at,last_error)
  ON public.config_change_outbox TO waf_worker;

-- +goose Down
DROP INDEX IF EXISTS public.config_change_outbox_ready_idx;
ALTER TABLE public.config_change_outbox
  DROP COLUMN IF EXISTS last_error,
  DROP COLUMN IF EXISTS dead_lettered_at,
  DROP COLUMN IF EXISTS available_at;
