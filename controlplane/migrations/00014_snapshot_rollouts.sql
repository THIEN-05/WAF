-- +goose Up
ALTER TABLE public.edges
  ADD COLUMN rollout_group text NOT NULL DEFAULT 'stable'
  CHECK (length(rollout_group) BETWEEN 1 AND 64);

ALTER TABLE public.config_snapshots
  ADD COLUMN rollback_of bigint;

CREATE TABLE public.snapshot_rollout_policies (
  region text PRIMARY KEY,
  canary_group text NOT NULL DEFAULT '',
  observation_seconds integer NOT NULL DEFAULT 180 CHECK (observation_seconds BETWEEN 1 AND 86400),
  max_error_rate double precision NOT NULL DEFAULT 0.05 CHECK (max_error_rate BETWEEN 0 AND 1),
  max_block_rate double precision NOT NULL DEFAULT 0.25 CHECK (max_block_rate BETWEEN 0 AND 1),
  max_p99_ms double precision NOT NULL DEFAULT 1000 CHECK (max_p99_ms >= 0),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.snapshot_rollouts (
  id uuid PRIMARY KEY,
  region text NOT NULL,
  version bigint NOT NULL,
  previous_version bigint,
  rollback_of bigint,
  state text NOT NULL CHECK (state IN ('pending','canary','promoted','aborted','rolled_back')),
  started_at timestamptz NOT NULL DEFAULT now(),
  observation_until timestamptz NOT NULL,
  finished_at timestamptz,
  reason text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(region, version)
);
CREATE UNIQUE INDEX snapshot_rollouts_one_active_per_region
  ON public.snapshot_rollouts(region) WHERE state IN ('pending','canary');
CREATE INDEX snapshot_rollouts_observation_idx
  ON public.snapshot_rollouts(observation_until) WHERE state='canary';

CREATE TABLE public.edge_emergency_commands (
  id uuid PRIMARY KEY,
  region text NOT NULL,
  edge_id uuid NOT NULL REFERENCES public.edges(id),
  nonce text NOT NULL,
  expires_at timestamptz NOT NULL,
  action text NOT NULL CHECK (action IN ('ban_ip','purge_cache','under_attack','acme_token','drain')),
  command jsonb NOT NULL,
  published_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(edge_id,nonce)
);
CREATE INDEX edge_emergency_commands_pending_idx
  ON public.edge_emergency_commands(created_at) WHERE published_at IS NULL;

REVOKE ALL ON public.snapshot_rollout_policies, public.snapshot_rollouts, public.edge_emergency_commands FROM PUBLIC, waf_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.snapshot_rollout_policies, public.snapshot_rollouts, public.edge_emergency_commands TO waf_worker;

-- +goose Down
DROP TABLE IF EXISTS public.edge_emergency_commands;
DROP TABLE IF EXISTS public.snapshot_rollouts;
DROP TABLE IF EXISTS public.snapshot_rollout_policies;
ALTER TABLE public.config_snapshots DROP COLUMN IF EXISTS rollback_of;
ALTER TABLE public.edges DROP COLUMN IF EXISTS rollout_group;
