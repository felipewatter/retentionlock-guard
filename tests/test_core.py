import copy
from datetime import timedelta
from itertools import combinations, permutations
import json
from pathlib import Path
import tempfile
import unittest

from retentionlock.core import (InputError, MAX_BYTES, audit, compare, load, matching,
                                policy, snapshot, timestamp)

ROOT = Path(__file__).resolve().parents[1]
NOW = timestamp('2026-11-30T13:00:00Z')


def fixture(name):
    return json.loads((ROOT / 'examples' / (name + '.json')).read_text())


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.raw = fixture('healthy')
        self.p = policy(fixture('policy'))

    def check(self, rule, count=None):
        findings, cap = audit(self.p, snapshot(self.raw), NOW)
        self.assertIn(rule, {f.rule for f in findings})
        if count is not None:
            self.assertEqual(cap['db-backup']['count'], count)

    def test_healthy(self):
        f, c = audit(self.p, snapshot(self.raw), NOW)
        self.assertFalse(f)
        self.assertEqual(c['db-backup']['count'], 2)

    def test_incomplete(self):
        self.raw['complete'] = False
        self.check('RL001', 0)

    def test_future(self):
        self.raw['collected_at'] = '2026-12-01T00:00:00Z'
        self.check('RL002', 0)

    def test_stale(self):
        self.raw['collected_at'] = '2026-11-27T00:00:00Z'
        self.check('RL002', 0)

    def test_freshness_boundary(self):
        self.raw['collected_at'] = '2026-11-28T13:00:00Z'
        self.assertFalse(audit(self.p, snapshot(self.raw), NOW)[0])

    def test_missing_bucket(self):
        self.raw['buckets'].pop()
        self.raw['versions'].pop()
        self.check('RL003', 1)

    def test_lock_disabled(self):
        self.raw['buckets'][0]['lock_enabled'] = False
        self.check('RL004', 1)

    def test_versioning_suspended(self):
        self.raw['buckets'][0]['versioning'] = 'suspended'
        self.check('RL004', 1)

    def test_default_weak(self):
        self.raw['buckets'][0]['default_days'] = 1
        self.check('RL005', 2)

    def test_all_digests_wrong(self):
        for v in self.raw['versions']:
            v['sha256'] = 'b' * 64
        self.check('RL006', 0)
        self.check('RL007', 0)

    def test_governance_not_eligible(self):
        self.raw['versions'][0]['mode'] = 'GOVERNANCE'
        self.check('RL008', 1)

    def test_hold_not_substitute(self):
        self.raw['versions'][0].update(mode='NONE', retain_until=None, legal_hold='on')
        self.check('RL008', 1)

    def test_retention_exact_horizon(self):
        self.raw['versions'][0]['retain_until'] = '2026-12-30T13:00:00Z'
        self.assertFalse(audit(self.p, snapshot(self.raw), NOW)[0])

    def test_retention_short_one_second(self):
        self.raw['versions'][0]['retain_until'] = '2026-12-30T12:59:59Z'
        self.check('RL008', 1)

    def test_key_disabled(self):
        self.raw['keys'][0]['state'] = 'disabled'
        self.check('RL009', 1)

    def test_key_unknown(self):
        self.raw['keys'][0]['state'] = 'unknown'
        self.check('RL009', 1)

    def test_key_missing(self):
        self.raw['keys'].pop()
        self.check('RL009', 1)

    def test_pending_even_after_horizon(self):
        self.raw['keys'][0].update(state='pending_deletion', deletion_at='2027-04-01T00:00:00Z')
        self.check('RL009', 1)

    def test_sse_s3(self):
        self.raw['versions'][0].update(encryption='SSE-S3', key_id=None)
        self.assertFalse(audit(self.p, snapshot(self.raw), NOW)[0])

    def test_unencrypted(self):
        self.raw['versions'][0].update(encryption='NONE', key_id=None)
        self.check('RL009', 1)

    def test_unapproved_bucket(self):
        self.raw['buckets'][0]['id'] = 'other'
        self.raw['versions'][0]['bucket'] = 'other'
        self.check('RL010', 1)

    def test_marker_does_not_delete_old_copy(self):
        v = self.raw['versions'][0]
        v['latest'] = False
        self.raw['versions'].append(dict(v, version_id='marker', latest=True, delete_marker=True,
                                         sha256=None, mode='NONE', retain_until=None,
                                         encryption='NONE', key_id=None))
        self.check('RL011', 2)

    def test_same_account(self):
        self.raw['buckets'][1]['account'] = 'account-a'
        self.check('RL012', 1)

    def test_same_region(self):
        self.raw['buckets'][1]['region'] = 'region-a'
        self.check('RL012', 1)

    def test_governance_bypass_unknown(self):
        self.raw['buckets'][0]['bypass'] = 'unknown'
        self.check('RL013', 2)

    def test_event_hold_on(self):
        self.raw['versions'][0]['event_hold'] = 'on'
        self.check('RL014', 1)

    def test_event_hold_unknown(self):
        self.raw['versions'][0]['event_hold'] = 'unknown'
        self.check('RL014', 1)

    def test_object_missing(self):
        self.raw['versions'] = []
        self.check('RL015', 0)

    def test_shared_key(self):
        self.raw['versions'][1]['key_id'] = 'key-a'
        self.check('RL021', 0)

    def test_shared_key_alternative(self):
        v = self.raw['versions'][1]
        v['key_id'] = 'key-a'
        v['latest'] = False
        self.raw['versions'].append(dict(v, version_id='v2', latest=True, key_id='key-b'))
        self.check('RL021', 1)

    def test_missing_version(self):
        after = copy.deepcopy(self.raw)
        after['versions'].pop()
        f, _, _ = compare(self.p, snapshot(self.raw), snapshot(after), NOW)
        self.assertIn('RL016', {x.rule for x in f})

    def test_regression_fixture(self):
        f, cap, delta = compare(self.p, snapshot(self.raw), snapshot(fixture('regression')), NOW)
        self.assertEqual(cap['db-backup']['count'], 1)
        self.assertEqual({x.rule for x in f}, {'RL005','RL008','RL009','RL012','RL013','RL017','RL018','RL019'})
        self.assertEqual(f, delta['new'])

    def test_shortened_compliance(self):
        after = copy.deepcopy(self.raw)
        after['versions'][0]['retain_until'] = '2027-02-01T00:00:00Z'
        f, _, _ = compare(self.p, snapshot(self.raw), snapshot(after), NOW)
        self.assertIn('RL017', {x.rule for x in f})

    def test_regression_order(self):
        f, _, _ = compare(self.p, snapshot(fixture('regression')), snapshot(self.raw), NOW)
        self.assertIn('RL020', {x.rule for x in f})

    def test_resolved_persistent(self):
        before = fixture('regression')
        after = copy.deepcopy(before)
        after['versions'][1] = self.raw['versions'][1]
        _, _, delta = compare(self.p, snapshot(before), snapshot(after), NOW)
        self.assertIn('RL008', {f.rule for f in delta['resolved']})
        self.assertIn('RL005', {f.rule for f in delta['persistent']})

    def test_expired_baseline_not_missing_protected(self):
        self.raw['versions'][1]['retain_until'] = '2026-11-30T12:00:00Z'
        after = copy.deepcopy(self.raw)
        after['versions'].pop()
        f, _, _ = compare(self.p, snapshot(self.raw), snapshot(after), NOW)
        self.assertNotIn('RL016', {x.rule for x in f})

    def test_determinism(self):
        other = copy.deepcopy(self.raw)
        for name in ('versions', 'keys', 'buckets'):
            other[name].reverse()
        self.assertEqual(audit(self.p, snapshot(self.raw), NOW), audit(self.p, snapshot(other), NOW))


class ValidationTests(unittest.TestCase):
    def test_invalid_fields(self):
        cases = [('schema', True), ('complete', 1), ('collected_at', '2026-11-30'), ('versions', {})]
        for key, value in cases:
            with self.subTest(key=key):
                r = fixture('healthy'); r[key] = value
                with self.assertRaises(InputError): snapshot(r)

    def test_invalid_version_fields(self):
        cases = [('object_id', '../x'), ('sha256', 'abc'), ('mode', 'invalid'), ('retain_until', None),
                 ('latest', 1), ('key_id', None), ('bucket', 'missing'), ('event_hold', 'bad')]
        for key, value in cases:
            with self.subTest(key=key):
                r = fixture('healthy'); r['versions'][0][key] = value
                with self.assertRaises(InputError): snapshot(r)

    def test_invalid_duplicate(self):
        for name in ('versions', 'keys', 'buckets'):
            with self.subTest(name=name):
                r = fixture('healthy'); r[name].append(copy.deepcopy(r[name][0]))
                with self.assertRaises(InputError): snapshot(r)

    def test_missing_latest(self):
        r = fixture('healthy'); r['versions'][0]['latest'] = False
        with self.assertRaises(InputError): snapshot(r)

    def test_extra_field(self):
        r = fixture('healthy'); r['secret'] = 'x'
        with self.assertRaises(InputError): snapshot(r)

    def test_policy_invalid(self):
        for key, value in [('required_buckets', []), ('required_buckets', ['x','x']), ('objects', []),
                           ('horizon_days', True), ('min_copies', 0), ('max_age_hours', 99999)]:
            with self.subTest(key=key):
                r = fixture('policy'); r[key] = value
                with self.assertRaises(InputError): policy(r)

    def test_pending_key_without_date(self):
        r = fixture('healthy'); r['keys'][0]['state'] = 'pending_deletion'
        with self.assertRaises(InputError): snapshot(r)

    def test_invalid_dates(self):
        for t in ['2026-02-30T00:00:00Z','2026-01-01T00:00:00+00:00','9999-01-01T00:00:00Z']:
            with self.subTest(t=t), self.assertRaises(InputError): timestamp(t)

    def test_json_rejects_bad_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/'x'
            for data in (b'{"a":1,"a":2}', b'{"a":NaN}', b'\xff', b'{', b'['*(1100)+b']'*1100, b' '* (MAX_BYTES+1)):
                with self.subTest(size=len(data)), self.assertRaises(InputError):
                    p.write_bytes(data); load(p)


class MatchingTests(unittest.TestCase):
    def test_exhaustive_three_by_three(self):
        edges = [(a,b) for a in 'abc' for b in 'xyz']
        # Independent brute-force oracle enumerates all 6 complete permutations and subsets.
        possible = [set(zip('abc', perm)) for perm in permutations('xyz')]
        for mask in range(512):
            e = {edge for i, edge in enumerate(edges) if mask & (1 << i)}
            expected = max(len(e & p) for p in possible)
            result = matching(e)
            self.assertEqual(len(result), expected, e)
            self.assertTrue(set(result) <= e)
            self.assertEqual(len({a for a,b in result}), expected)
            self.assertEqual(len({b for a,b in result}), expected)

    def test_non_greedy(self):
        self.assertEqual(len(matching([('a','x'),('a','y'),('b','x')])), 2)

    def test_duplicates(self):
        self.assertEqual(matching([('a','x'),('a','x')]), [('a','x')])
