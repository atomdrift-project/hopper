"""Exercise scripts/replica/replica-textfile.sh index parity against REPLICA_SKIP_INDEXES."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


REPLICA_DIR = Path(__file__).resolve().parents[1]
TEXTFILE_SH = REPLICA_DIR / "replica-textfile.sh"

FAKE_PSQL = r'''#!/usr/bin/env python3
import json, os, sys

args = sys.argv[1:]
vars_map = {}
i = 0
while i < len(args):
    if args[i] == '-v' and i + 1 < len(args):
        k, _, v = args[i + 1].partition('=')
        vars_map[k] = v
        i += 2
    else:
        i += 1

sql = (args[args.index('-tAc') + 1] if '-tAc' in args else
       args[args.index('-c') + 1] if '-c' in args else sys.stdin.read())
state = json.loads(os.environ['STATE_JSON'])
is_remote = '-h' in args

if is_remote:
    if 'pg_wal_lsn_diff' in sql:
        print(state.get('lag_bytes', 0))
    elif 'pg_publication_tables' in sql:
        # Enforce the expected SQL filter shape and simulate Postgres semantics.
        assert "string_to_array(:'skip', ' ')" in sql, sql
        assert 'i.indisvalid' in sql and 'i.indisready' in sql, sql
        assert 'NOT i.indisprimary' in sql and 'NOT i.indisunique' in sql, sql
        skip = set(vars_map.get('skip', '').split())
        for idx in state.get('pub_indexes', []):
            if not idx.get('valid', True) or not idx.get('ready', True):
                continue
            is_skippable = (
                not idx.get('primary', False)
                and not idx.get('unique', False)
                and not idx.get('constraint', False)
            )
            if is_skippable and idx['name'] in skip:
                continue
            print(f"{idx.get('schema', 'verdict')}.{idx['table']}.{idx['name']}")
    else:
        raise SystemExit('Unexpected remote SQL: ' + sql)
else:
    if sql.strip() == 'SELECT 1':
        print('1')
    elif 'SELECT subname FROM pg_subscription' in sql:
        print('hopper_replica_test')
    elif 'SELECT subenabled::int' in sql:
        print('1')
    elif 'SELECT count(*)::int FROM pg_stat_subscription' in sql:
        print('1')
    elif 'apply_error_count' in sql or 'sync_error_count' in sql:
        print('0')
    elif 'SELECT count(*)::int FROM pg_subscription_rel' in sql:
        print('26')
    elif 'latest_end_lsn' in sql:
        print('0/100')
    elif 'pg_subscription_rel r' in sql and 'pg_index i' in sql:
        assert 'i.indisvalid' in sql, sql
        for idx in state.get('local_indexes', []):
            if not idx.get('valid', True):
                continue
            print(f"{idx.get('schema', 'verdict')}.{idx['table']}.{idx['name']}")
    else:
        raise SystemExit('Unexpected local SQL: ' + sql)
'''


class ReplicaTextfileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.out_dir = self.root / 'textfile'
        self.pgpass = self.root / 'pgpass'
        self.pgpass.write_text('hopper-db:5432:hopper:hopper:secret\n')
        psql = self.root / 'psql'
        psql.write_text(FAKE_PSQL)
        psql.chmod(0o755)
        self.base_env = dict(
            os.environ,
            PATH=f'{self.root}:{os.environ["PATH"]}',
            HOST_MON_TEXTFILE_DIR=str(self.out_dir),
            PGPASSFILE=str(self.pgpass),
        )
        self.base_env.pop('REPLICA_SKIP_INDEXES', None)

    def run_textfile(self, state, **extra_env):
        env = dict(self.base_env, STATE_JSON=json.dumps(state), **extra_env)
        res = subprocess.run([str(TEXTFILE_SH)], env=env, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        metrics = {}
        for line in (self.out_dir / 'hopper-replica.prom').read_text().splitlines():
            if not line or line.startswith('#'):
                continue
            name, val = line.rsplit(' ', 1)
            metrics[name] = int(val)
        return metrics

    def test_default_skipped_indexes_are_not_counted_missing(self):
        state = {
            'pub_indexes': [
                {'table': 'samples', 'name': 'samples_pkey', 'primary': True},
                {'table': 'verdicts', 'name': 'verdicts_default_flagged'},
                {'table': 'queue', 'name': 'queue_next'},
                {'table': 'queue', 'name': 'queue_newest'},
                {'table': 'scans', 'name': 'scans_describable'},
                {'table': 'sighting_acquisitions', 'name': 'sighting_acquisitions_due'},
                {'table': 'sighting_acquisitions', 'name': 'sighting_acquisitions_unfinished'},
                {'table': 'refs', 'name': 'refs_referrers'},
            ],
            'local_indexes': [
                {'table': 'samples', 'name': 'samples_pkey'},
                {'table': 'verdicts', 'name': 'verdicts_default_flagged'},
            ],
        }
        m = self.run_textfile(state)
        self.assertEqual(m['hopper_replica_index_policy_known'], 1)
        self.assertEqual(m['hopper_replica_index_policy_missing'], 0)
        self.assertEqual(m['hopper_replica_index_policy_extra'], 0)

    def test_unslimmed_skipped_index_on_replica_counts_as_extra(self):
        state = {
            'pub_indexes': [
                {'table': 'samples', 'name': 'samples_pkey', 'primary': True},
                {'table': 'refs', 'name': 'refs_referrers'},
            ],
            'local_indexes': [
                {'table': 'samples', 'name': 'samples_pkey'},
                {'table': 'refs', 'name': 'refs_referrers'},
            ],
        }
        m = self.run_textfile(state)
        self.assertEqual(m['hopper_replica_index_policy_missing'], 0)
        self.assertEqual(m['hopper_replica_index_policy_extra'], 1)

    def test_missing_or_invalid_policy_index_counts_as_missing(self):
        state = {
            'pub_indexes': [
                {'table': 'samples', 'name': 'samples_pkey', 'primary': True},
                {'table': 'verdicts', 'name': 'verdicts_default_flagged'},
                {'table': 'samples', 'name': 'samples_sha256_key', 'unique': True, 'constraint': True},
                {'table': 'refs', 'name': 'refs_referrers'},
            ],
            'local_indexes': [
                {'table': 'samples', 'name': 'samples_pkey'},
                {'table': 'verdicts', 'name': 'verdicts_default_flagged', 'valid': False},
            ],
        }
        # Unique index must not be skipped even if listed in REPLICA_SKIP_INDEXES.
        m = self.run_textfile(state, REPLICA_SKIP_INDEXES='refs_referrers samples_sha256_key')
        self.assertEqual(m['hopper_replica_index_policy_missing'], 2)
        self.assertEqual(m['hopper_replica_index_policy_extra'], 0)

    def test_empty_skip_list_checks_all_publisher_indexes(self):
        state = {
            'pub_indexes': [
                {'table': 'samples', 'name': 'samples_pkey', 'primary': True},
                {'table': 'refs', 'name': 'refs_referrers'},
            ],
            'local_indexes': [
                {'table': 'samples', 'name': 'samples_pkey'},
            ],
        }
        m = self.run_textfile(state, REPLICA_SKIP_INDEXES='')
        self.assertEqual(m['hopper_replica_index_policy_missing'], 1)
        self.assertEqual(m['hopper_replica_index_policy_extra'], 0)


if __name__ == '__main__':
    unittest.main()
