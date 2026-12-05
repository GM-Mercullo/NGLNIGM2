ALTER TABLE public.anonymous_messages
    ADD COLUMN IF NOT EXISTS is_read boolean NOT NULL DEFAULT false;
