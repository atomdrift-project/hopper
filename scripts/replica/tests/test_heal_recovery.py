"""Exercise the actual healer with simulated PostgreSQL failures and progress."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


HEALER = Path(__file__).resolve().parents[1] / "replica-heal.sh"
PSQL = r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path
args = sys.argv[1:]
sql = args[args.index('-tAc') + 1] if '-tAc' in args else (
    args[args.index('-c') + 1] if '-c' in args else sys.stdin.read())
new = os.environ.get('NEW_TABLE')
scanner_max = os.environ.get('SCANNER_MAX')
def record(name):
    with open(os.environ[name], 'a') as f: f.write(sql + '\n')
if '-h' in args:
    if os.environ.get('OFFLINE'): sys.exit(1)
    if 'ALTER PUBLICATION' in sql:
        record('PUBS')
        sys.exit(1 if os.environ.get('PUB_FAIL') else 0)
    if 'confirmed_flush_lsn' in sql: print(os.environ.get('LAG_GB', '100'))
    elif 'min(max_scanner_id)' in sql: print(scanner_max)
    elif 'pg_get_indexdef' in sql:
        if new: print('verdict.rulesets|CREATE INDEX rulesets_feed ON verdict.rulesets USING btree (feed)')
    elif 'pg_constraint' in sql:
        if new: print('verdict.rulesets|ALTER TABLE verdict.rulesets ADD CONSTRAINT rulesets_pkey PRIMARY KEY (ruleset)')
    else:
        print('public.samples|id|ALTER TABLE public.samples ADD COLUMN id integer|')
        if scanner_max: print('verdict.verdicts|scanner_id|ALTER TABLE verdict.verdicts ADD COLUMN scanner_id smallint|')
        if new: print('verdict.rulesets|ruleset|ALTER TABLE verdict.rulesets ADD COLUMN ruleset text|notnull_unenforced')
elif 'ALTER SUBSCRIPTION' in sql:
    record('CALLS')
    sys.exit(1 if os.environ.get('ENABLE_FAIL') else 0)
elif sql.startswith('BEGIN;'):
    record('DDL')
elif 'nspowner' in sql: pass
elif 'subenabled' in sql: print(os.environ.get('ENABLED', 'f'))
elif 'pg_replication_origin_status' in sql: print(os.environ.get('POSITION', '42:1/100'))
elif 'pg_subscription_rel' in sql:
    print('public.samples')
    if scanner_max: print('verdict.verdicts')
    if os.environ.get('SUBSCRIBED'): print('verdict.rulesets')
elif 'SELECT EXISTS' in sql: print(os.environ.get('HAS_ROWS', 'f'))
elif 'WHERE max_scanner_id <' in sql:
    if int(os.environ.get('LOCAL_SCANNER_MAX', '9')) < int(scanner_max):
        print('ALTER TABLE verdict.verdicts DROP CONSTRAINT verdicts_scanner_id_check, '
              'ADD CONSTRAINT verdicts_scanner_id_check CHECK (scanner_id BETWEEN 1 AND '
              f'{scanner_max}) NOT VALID;')
elif 'pg_class' in sql:
    if "a.attgenerated = 's'" in sql: pass
    elif 'a.attgenerated' in sql:
        print('public.samples|id|')
        if scanner_max: print('verdict.verdicts|scanner_id|')
        if Path(os.environ['DDL']).exists(): print('verdict.rulesets|ruleset|')
    else:
        print('public.samples|id')
        if scanner_max: print('verdict.verdicts|scanner_id')
        if os.environ.get('LOCAL_TABLE'): print('verdict.rulesets|ruleset')
elif 'SELECT 1' in sql: print('1')
else: raise SystemExit('Unexpected SQL: ' + sql)
'''


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root / 'state'
        self.state.mkdir()
        self.calls = self.root / 'calls'
        self.ddl = self.root / 'ddl'
        self.pubs = self.root / 'pubs'
        self.retry = self.state / 'retry-test_replica'
        for name, content in [('psql', PSQL), ('date', '#!/bin/sh\nif [ "$1" = +%s ]; then echo "$TEST_NOW"; else echo test-time; fi\n')]:
            path = self.root / name
            path.write_text(content)
            path.chmod(0o755)
        self.env = dict(os.environ, PATH=f'{self.root}:{os.environ["PATH"]}',
                        HEAL_STATE_DIR=str(self.state), SUBSCRIPTION='test_replica',
                        REPLICA_MATCH_RELOPTIONS='false', CALLS=str(self.calls),
                        DDL=str(self.ddl), PUBS=str(self.pubs))

    def run_healer(self, now=1000, **env):
        return subprocess.run(['sh', str(HEALER)], env=dict(self.env, TEST_NOW=str(now), **env),
                              capture_output=True, text=True)

    def attempts(self):
        return len(self.calls.read_text().splitlines()) if self.calls.exists() else 0

    def test_transient_failure_reenabled(self):
        result = self.run_healer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.attempts(), 1)
        self.assertEqual(self.retry.read_text().strip(), '42:1/100 60 1060')

    def test_persistent_failure_backs_off_and_caps(self):
        now = 1000
        for attempts, delay in enumerate([60, 120, 240, 480, 900, 900], 1):
            self.assertEqual(self.run_healer(now).returncode, 0)
            self.assertEqual(self.attempts(), attempts)
            self.assertEqual(self.run_healer(now + 1).returncode, 1)
            self.assertEqual(self.attempts(), attempts)
            self.assertEqual(int(self.retry.read_text().split()[1]), delay)
            now += delay

    def test_committed_progress_resets_backoff(self):
        self.run_healer()
        result = self.run_healer(1001, POSITION='42:1/200')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.attempts(), 2)
        self.assertEqual(self.retry.read_text().strip(), '42:1/200 60 1061')

    def test_maintenance_and_unreachable_publisher_leave_disabled(self):
        (self.state / 'maintenance').touch()
        self.assertEqual(self.run_healer().returncode, 0)
        (self.state / 'maintenance').unlink()
        self.assertEqual(self.run_healer(OFFLINE='1').returncode, 1)
        self.assertEqual(self.attempts(), 0)

    def test_enabled_lagging_subscription_is_not_restarted(self):
        result = self.run_healer(ENABLED='t')
        self.assertEqual(result.returncode, 1)
        self.assertIn('behind the publisher', result.stderr)
        self.assertEqual(self.attempts(), 0)

    def test_lag_alert_floor_is_the_threshold(self):
        for lag, floor in [('50', '50'), ('78', '50'), ('100', '100'), ('278', '200')]:
            with self.subTest(lag=lag):
                result = self.run_healer(ENABLED='t', LAG_GB=lag)
                self.assertEqual(result.returncode, 1)
                self.assertIn(f'~{floor}+ GB behind', result.stderr)
                self.assertIn(f'lag {lag} GB', result.stdout)

    def test_failed_enable_also_backs_off(self):
        self.assertEqual(self.run_healer(ENABLE_FAIL='1').returncode, 1)
        self.assertEqual(self.run_healer(1001, ENABLE_FAIL='1').returncode, 1)
        self.assertEqual(self.attempts(), 1)

    def test_publication_reconciled_to_the_rule(self):
        self.run_healer(ENABLED='t')
        sql = self.pubs.read_text()
        self.assertIn("n.nspname = 'verdict'", sql)
        self.assertIn("c.relpersistence = 'p'", sql)
        self.assertIn("string_to_array('llm_inputs', ' ')", sql)

    def test_publication_failure_never_reports_parity(self):
        result = self.run_healer(ENABLED='t', PUB_FAIL='1', HEAL_LAG_WARN_GB='1000')
        self.assertEqual(result.returncode, 1)
        self.assertIn('could not reconcile publication', result.stderr)
        self.assertNotIn('ok:', result.stdout)

    def test_new_published_table_created_owned_and_refreshed(self):
        result = self.run_healer(ENABLED='t', NEW_TABLE='1', HEAL_LAG_WARN_GB='1000')
        self.assertEqual(result.returncode, 0, result.stderr)
        ddl = self.ddl.read_text()
        for want in ['CREATE TABLE IF NOT EXISTS verdict.rulesets ();',
                     'ADD COLUMN ruleset text NOT NULL;',
                     'ADD CONSTRAINT rulesets_pkey PRIMARY KEY (ruleset);',
                     'CREATE INDEX rulesets_feed ON verdict.rulesets USING btree (feed);',
                     'OWNER TO']:
            self.assertIn(want, ddl)
        self.assertLess(ddl.index('PRIMARY KEY'), ddl.index('CREATE INDEX'))
        self.assertLess(ddl.index('CREATE INDEX'), ddl.index('OWNER TO'))
        self.assertNotIn('NULLABLE', result.stderr)
        calls = self.calls.read_text()
        self.assertIn('ENABLE', calls)
        self.assertIn('REFRESH PUBLICATION', calls)

    def test_published_unsubscribed_empty_table_refreshed(self):
        result = self.run_healer(ENABLED='t', NEW_TABLE='1', LOCAL_TABLE='1', HEAL_LAG_WARN_GB='1000')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.ddl.exists())
        self.assertIn('REFRESH PUBLICATION', self.calls.read_text())

    def test_published_unsubscribed_table_with_rows_not_refreshed(self):
        result = self.run_healer(ENABLED='t', NEW_TABLE='1', LOCAL_TABLE='1', HAS_ROWS='t')
        self.assertEqual(result.returncode, 1)
        self.assertIn('TRUNCATE', result.stderr)
        self.assertEqual(self.attempts(), 0)

    def test_subscribed_table_in_parity_is_left_alone(self):
        result = self.run_healer(ENABLED='t', NEW_TABLE='1', LOCAL_TABLE='1', SUBSCRIBED='1', HEAL_LAG_WARN_GB='1000')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('ok:', result.stdout)
        self.assertEqual(self.attempts(), 0)

    def test_setup_mode_heals_schema_without_touching_subscription(self):
        (self.state / 'maintenance').touch()
        result = self.run_healer(HEAL_MODE='setup', NEW_TABLE='1', SUBSCRIPTION='')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CREATE TABLE IF NOT EXISTS verdict.rulesets', self.ddl.read_text())
        self.assertEqual(self.attempts(), 0)

    def test_scanner_range_drift_heals_before_resuming_subscription(self):
        result = self.run_healer(SCANNER_MAX='10')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CHECK (scanner_id BETWEEN 1 AND 10) NOT VALID', self.ddl.read_text())
        self.assertLess(result.stdout.index('widening verdict.verdicts scanner IDs'),
                        result.stdout.index('re-enabling subscription'))
        self.assertIn('ENABLE', self.calls.read_text())
        self.assertNotIn('REFRESH', self.calls.read_text())

    def test_scanner_range_drift_heals_in_setup_mode(self):
        result = self.run_healer(HEAL_MODE='setup', SCANNER_MAX='10')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CHECK (scanner_id BETWEEN 1 AND 10) NOT VALID', self.ddl.read_text())
        self.assertEqual(self.attempts(), 0)


if __name__ == '__main__':
    unittest.main()
