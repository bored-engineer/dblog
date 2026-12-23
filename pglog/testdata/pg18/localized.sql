-- Run in several lc_messages languages by localized.sh.
SELECT 1/0;
SELECT no_such_fn();
DO $$BEGIN RAISE NOTICE 'notice' USING DETAIL = 'detail', HINT = 'hint'; END$$;
DO $$BEGIN RAISE WARNING 'warning'; END$$;
DO $$BEGIN EXECUTE 'SELECT no_such_column FROM pg_class'; END$$;
