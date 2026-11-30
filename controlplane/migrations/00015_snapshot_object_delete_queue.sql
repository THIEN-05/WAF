-- +goose Up
CREATE TABLE public.snapshot_object_delete_queue (
  object_key text PRIMARY KEY,
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  available_at timestamptz NOT NULL DEFAULT now(),
  last_error text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (length(object_key) BETWEEN 1 AND 1024)
);
CREATE INDEX snapshot_object_delete_queue_available_idx
  ON public.snapshot_object_delete_queue(available_at,created_at);
REVOKE ALL ON public.snapshot_object_delete_queue FROM PUBLIC, waf_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.snapshot_object_delete_queue TO waf_worker;

-- +goose Down
DROP TABLE IF EXISTS public.snapshot_object_delete_queue;
