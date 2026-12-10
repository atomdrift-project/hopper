"""Exercise scripts/replica/indexes.sh with a simulated PostgreSQL catalog."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


REPLICA_DIR = Path(__file__).resolve().parents[1]
REPLICATED_TABLES = REPLICA_DIR / "replicated-tables.sh"
INDEXES_SH = REPLICA_DIR / "indexes.sh"

FAKE_PSQL = r'''#!/usr/bin/env python3
import hashlib, json, os, sys

args = sys.argv[1:]
sql = (args[args.index('-tAc') + 1] if '-tAc' in args else
       args[args.index('-c') + 1] if '-c' in args else sys.stdin.read())
state = json.loads(os.environ['STATE_JSON'])
is_remote = '-h' in args

def md5(s):
    return hashlib.md5(s.encode()).hexdigest()

def record(sql_text):
    with open(os.environ['LOG_FILE'], 'a') as f:
        f.write(sql_text.strip() + '\n---\n')

if is_remote:
    if 'pg_publication_tables' in sql:
        for idx in state.get('pub_indexes', []):
            print(f"{idx['table']}|{idx['name']}|{idx.get('unique','f')}|{idx.get('ucon','f')}|{md5(idx['def'])}")
    elif 'pg_get_indexdef(c.oid)' in sql:
        for idx in state.get('pub_indexes', []):
            if f"c.relname = '{idx['name']}'" in sql:
                print(idx['def'])
                break
    else:
        raise SystemExit('Unexpected remote SQL: ' + sql)
else:
    if 'pg_subscription_rel' in sql:
        for tbl in state.get('copying_tables', []):
            print(tbl)
    elif 'SELECT c.relname, i.indisunique,' in sql:
        for idx in state.get('local_indexes', []):
            print(f"{idx['name']}|{idx.get('unique','f')}|{idx.get('con','f')}")
    elif 'SELECT c.relname, i.indisvalid,' in sql:
        for idx in state.get('local_indexes', []):
            print(f"{idx['name']}|{idx.get('valid','t')}|{idx.get('con','f')}|{md5(idx['def'])}")
    elif any(k in sql for k in ('CREATE ', 'DROP ', 'ALTER ', 'SET ROLE', 'DO $do$')):
        record(sql)
        if os.environ.get('FAIL_CREATE') and 'CREATE ' in sql:
            sys.exit(1)
    else:
        raise SystemExit('Unexpected local SQL: ' + sql)
'''

MULTILINE_DEFAULT_FLAGGED = """CREATE INDEX verdicts_default_flagged ON verdict.verdicts USING btree ((
CASE
    WHEN (fires_at < 0) THEN 'benign'::verdict.class
    ELSE 'hostile'::verdict.class
END), sample_id) WHERE (scanner_id = 1)"""


class IndexesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.log = self.root / 'sql.log'
        psql = self.root / 'psql'
        psql.write_text(FAKE_PSQL)
        psql.chmod(0o755)
        self.base_env = dict(
            os.environ,
            PATH=f'{self.root}:{os.environ["PATH"]}',
            LOG_FILE=str(self.log),
            REMOTE_HOST='hopper-db',
            REMOTE_USER='hopper',
            REMOTE_DB='hopper',
            LOCAL_DB='hopper',
            LOCAL_USER='hopper',
            PUBLICATION='hopper_replica',
            SUBSCRIPTION='hopper_replica_test',
            REPLICA_SCHEMA='verdict',
        )

    def run_fn(self, fn_call, state, **extra_env):
        harness = f'''
set -eu
die() {{ echo "error: $*" >&2; exit 1; }}
log() {{ echo "==> $*"; }}
validate_ident() {{
    case "$2" in
        ""|[!A-Za-z_]*|*[!A-Za-z0-9_]*) die "bad ident $2" ;;
    esac
}}
admin() {{ psql "$@"; }}
. "{REPLICATED_TABLES}"
. "{INDEXES_SH}"
{fn_call}
'''
        env = dict(self.base_env, STATE_JSON=json.dumps(state), **extra_env)
        return subprocess.run(['sh', '-c', harness], env=env, capture_output=True, text=True)

    def recorded(self):
        if not self.log.exists():
            return []
        return [chunk.strip() for chunk in self.log.read_text().split('\n---\n') if chunk.strip()]

    def test_parity_is_noop(self):
        state = {
            'pub_indexes': [
                {'table': 'verdicts', 'name': 'verdicts_default_flagged', 'def': MULTILINE_DEFAULT_FLAGGED},
            ],
            'local_indexes': [
                {'name': 'verdicts_default_flagged', 'def': MULTILINE_DEFAULT_FLAGGED},
            ],
        }
        res = self.run_fn('replica_reconcile_indexes', state)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.recorded(), [])
        self.assertIn('created=0 rebuilt=0 skipped=0', res.stdout)

    def test_missing_multiline_index_created_concurrently_as_local_user(self):
        state = {
            'pub_indexes': [
                {'table': 'verdicts', 'name': 'verdicts_default_flagged', 'def': MULTILINE_DEFAULT_FLAGGED},
            ],
            'local_indexes': [],
        }
        res = self.run_fn('replica_reconcile_indexes', state)
        self.assertEqual(res.returncode, 0, res.stderr)
        sqls = self.recorded()
        self.assertEqual(len(sqls), 1)
        self.assertIn('SET ROLE "hopper";', sqls[0])
        self.assertIn('CREATE INDEX CONCURRENTLY verdicts_default_flagged ON verdict.verdicts', sqls[0])
        self.assertIn("WHEN (fires_at < 0) THEN 'benign'::verdict.class", sqls[0])
        self.assertIn('created=1 rebuilt=0 skipped=0', res.stdout)

    def test_skipped_indexes_dropped_and_not_created_while_unique_protected(self):
        state = {
            'pub_indexes': [
                {'table': 'queue', 'name': 'queue_newest', 'def': 'CREATE INDEX queue_newest ON verdict.queue USING btree (priority)'},
                {'table': 'refs', 'name': 'refs_referrers', 'def': 'CREATE INDEX refs_referrers ON verdict.refs USING btree (name_id)'},
                {'table': 'samples', 'name': 'samples_sha256_key', 'unique': 't', 'ucon': 't',
                 'def': 'CREATE UNIQUE INDEX samples_sha256_key ON verdict.samples USING btree (sha256)'},
            ],
            'local_indexes': [
                {'name': 'refs_referrers', 'def': 'CREATE INDEX refs_referrers ON verdict.refs USING btree (name_id)'},
                {'name': 'samples_sha256_key', 'unique': 't', 'con': 't',
                 'def': 'CREATE UNIQUE INDEX samples_sha256_key ON verdict.samples USING btree (sha256)'},
            ],
        }
        # Even if a caller puts a unique index in REPLICA_SKIP_INDEXES, it must be kept.
        res = self.run_fn(
            'replica_reconcile_indexes', state,
            REPLICA_SKIP_INDEXES='queue_newest refs_referrers samples_sha256_key',
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        sqls = self.recorded()
        self.assertEqual(sqls, ['DROP INDEX CONCURRENTLY IF EXISTS "verdict"."refs_referrers"'])
        self.assertIn("keeping 'verdict.samples_sha256_key'", res.stdout)
        self.assertIn('created=0 rebuilt=0 skipped=2', res.stdout)

    def test_invalid_local_index_is_dropped_and_rebuilt(self):
        state = {
            'pub_indexes': [
                {'table': 'verdicts', 'name': 'verdicts_default_flagged', 'def': MULTILINE_DEFAULT_FLAGGED},
            ],
            'local_indexes': [
                {'name': 'verdicts_default_flagged', 'valid': 'f', 'def': MULTILINE_DEFAULT_FLAGGED},
            ],
        }
        res = self.run_fn('replica_reconcile_indexes', state)
        self.assertEqual(res.returncode, 0, res.stderr)
        sqls = self.recorded()
        self.assertEqual(len(sqls), 2)
        self.assertEqual(sqls[0], 'DROP INDEX CONCURRENTLY IF EXISTS "verdict"."verdicts_default_flagged"')
        self.assertIn('CREATE INDEX CONCURRENTLY verdicts_default_flagged ON verdict.verdicts', sqls[1])

    def test_changed_definition_rebuilds_via_temp_index_and_swaps(self):
        old_def = "CREATE INDEX verdicts_default_flagged ON verdict.verdicts USING btree (sample_id) WHERE (fires_at <= 25)"
        state = {
            'pub_indexes': [
                {'table': 'verdicts', 'name': 'verdicts_default_flagged', 'def': MULTILINE_DEFAULT_FLAGGED},
            ],
            'local_indexes': [
                {'name': 'verdicts_default_flagged', 'valid': 't', 'def': old_def},
            ],
        }
        res = self.run_fn('replica_reconcile_indexes', state)
        self.assertEqual(res.returncode, 0, res.stderr)
        sqls = self.recorded()
        self.assertEqual(len(sqls), 4)
        self.assertEqual(sqls[0], 'DROP INDEX CONCURRENTLY IF EXISTS "verdict"."verdicts_default_flagged_replica_new"')
        self.assertIn('CREATE INDEX CONCURRENTLY "verdicts_default_flagged_replica_new" ON verdict.verdicts', sqls[1])
        self.assertEqual(sqls[2], 'DROP INDEX CONCURRENTLY IF EXISTS "verdict"."verdicts_default_flagged"')
        self.assertEqual(sqls[3], 'ALTER INDEX "verdict"."verdicts_default_flagged_replica_new" RENAME TO "verdicts_default_flagged"')
        self.assertIn('created=0 rebuilt=1 skipped=0', res.stdout)

    def test_copying_tables_are_deferred(self):
        state = {
            'pub_indexes': [
                {'table': 'verdicts', 'name': 'verdicts_default_flagged', 'def': MULTILINE_DEFAULT_FLAGGED},
            ],
            'local_indexes': [],
            'copying_tables': ['verdicts'],
        }
        res = self.run_fn('replica_reconcile_indexes', state)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.recorded(), [])
        self.assertIn('deferring verdict.verdicts_default_flagged', res.stdout)

    def test_missing_unique_constraint_index_attaches_constraint(self):
        state = {
            'pub_indexes': [
                {'table': 'names', 'name': 'names_name_key', 'unique': 't', 'ucon': 't',
                 'def': 'CREATE UNIQUE INDEX names_name_key ON verdict.names USING btree (name)'},
            ],
            'local_indexes': [],
        }
        res = self.run_fn('replica_reconcile_indexes', state)
        self.assertEqual(res.returncode, 0, res.stderr)
        sqls = self.recorded()
        self.assertEqual(len(sqls), 2)
        self.assertIn('CREATE UNIQUE INDEX CONCURRENTLY names_name_key ON verdict.names', sqls[0])
        self.assertIn('ADD CONSTRAINT "names_name_key" UNIQUE USING INDEX "names_name_key"', sqls[1])

    def test_sync_indexes_false_is_noop(self):
        state = {
            'pub_indexes': [
                {'table': 'verdicts', 'name': 'verdicts_default_flagged', 'def': MULTILINE_DEFAULT_FLAGGED},
            ],
            'local_indexes': [
                {'name': 'refs_referrers', 'def': 'CREATE INDEX refs_referrers ON verdict.refs USING btree (name_id)'},
            ],
        }
        res = self.run_fn('replica_reconcile_indexes', state, SYNC_INDEXES='false')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.recorded(), [])


if __name__ == '__main__':
    unittest.main()
