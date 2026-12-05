ALTER TABLE public.anonymous_messages
    ADD COLUMN IF NOT EXISTS message_id uuid NOT NULL DEFAULT gen_random_uuid();

CREATE UNIQUE INDEX IF NOT EXISTS anonymous_messages_message_id_idx
    ON public.anonymous_messages (message_id);
