# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Contracts specific to the independent local edition, using temporary data only."""
from pathlib import Path
import tempfile
import unittest

from logos import Actor, Engine, Store
from logos.backup import backup, restore, verify_backup
from logos.models import AccessDenied, ApprovalRequired, Conflict, IntegrityError, InvalidInput
from logos.store import DEFAULT_EXIFORM_TEMPLATES

TOPIC = 'L3-认知与关系/判断簿.md'
ANCHOR = 'L1-价值/核心原则.md'
NEW = dict(kind='entry', op='create', path=TOPIC, title='Reopening',
           body='The museum will provide a print.', reason='Fictional voucher.')


class LocalEdition(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='museum-check-')
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.store = Store.initialize(self.base / 'desk', templates=DEFAULT_EXIFORM_TEMPLATES,
            persona_id='desk', relationship_id='museum', owner_id='owner', primary_id='curator',
            shared_readers=('other',))
        self.actor = Actor('primary', 'curator', 'museum', 'morning', 'voucher')
        self.desk = Engine(self.store, self.actor)
        self.owner = Engine(self.store, Actor('owner', 'owner', 'museum'))
        self.worker = Engine(self.store, Actor('worker', 'other', 'museum'))

    def test_managed_paths_rejected_before_initialization(self):
        managed = self.base / 'libraries' / 'sample' / 'store'
        with self.assertRaises(AccessDenied):
            Store.create(managed)
        self.assertFalse(managed.exists())

    def test_worker_cannot_read_private_state_or_publish(self):
        self.desk.commit('promise', [NEW])
        self.assertEqual(self.worker.catalog(), [])
        self.assertEqual(self.worker.search('Reopening'), [])
        for action in (self.worker.snapshot, lambda: self.worker.read(TOPIC),
                       lambda: self.worker.commit('another', [NEW]), self.desk.snapshot):
            with self.assertRaises(AccessDenied):
                action()
        self.assertEqual(self.owner.snapshot().version, self.store.head_id())

    def test_wrong_relationship_denied_for_read_and_write(self):
        self.desk.commit('promise', [NEW])
        wrong = Engine(self.store.root, Actor('primary', 'curator', 'another'))
        head = self.store.head_id()
        for action in (wrong.health, lambda: wrong.commit('other', [NEW]), lambda: wrong.read(TOPIC)):
            with self.assertRaises(AccessDenied):
                action()
        self.assertEqual(self.store.head_id(), head)

    def test_unsupported_external_material_aborts_the_whole_batch(self):
        head = self.store.head_id()
        invalid = dict(NEW, materials=[{'kind': 'host', 'ref': '1' * 64}])
        with self.assertRaisesRegex(InvalidInput, 'External host evidence'):
            self.desk.commit('unsupported', [NEW, invalid])
        self.assertEqual(self.store.head_id(), head)
        self.assertEqual(self.desk.lookup('unsupported')['state'], 'not_observed')

    def test_owner_review_is_separate_from_the_proposal(self):
        head = self.store.head_id()
        change = dict(path=ANCHOR, text='# Values\n\nVerify both parties first.\n')
        with self.assertRaises(ApprovalRequired):
            self.desk.write_topic(**change, expected_hash=self.desk.read(ANCHOR)['sha256'], why='fixture')
        proposal = self.desk.propose(base_version=head, changes=[change], reason='Correct the desk policy.')
        key = proposal['proposal_id']
        self.assertIn('Verify both parties', self.owner.review(key)['changes'][0]['diff'])
        with self.assertRaises(AccessDenied):
            self.desk.apply(key, confirmation=key)
        with self.assertRaises(ApprovalRequired):
            self.owner.apply(key, confirmation='wrong')
        self.assertEqual(self.store.head_id(), head)
        self.assertTrue(self.owner.apply(key, confirmation=key)['changed'])
        self.assertEqual(self.desk.read(ANCHOR)['text'], change['text'])
        self.assertFalse(self.owner.apply(key, confirmation=key)['changed'])

    def test_unverified_observation_is_not_host_evidence(self):
        first = self.desk.remember('Voucher exists.', 'Synthetic example.', 'slip')
        self.assertEqual(first['source']['kind'], 'unverified')
        self.assertFalse(self.desk.remember('Voucher exists.', 'Synthetic example.', 'slip')['appended'])
        self.assertEqual(self.desk.digest()['candidate_receipts'], [])
        with self.assertRaises(Conflict):
            self.desk.remember('Something else.', 'Synthetic example.', 'slip')

    def test_turn_projection_follows_lineage_and_changes(self):
        start = self.store.head_id()
        lineage = self.store.read_manifest(start)['lineage']
        options = dict(lineage=lineage, bound_version=start, local_date='2030-01-02')
        self.desk.commit('promise', [NEW])
        first = self.desk.compile_turn(**options)
        self.assertTrue(first['binding_ok'])
        self.assertIn('Reopening', first['layer_b'])
        self.assertEqual(self.desk.compile_turn(**options), first)
        self.assertFalse(self.desk.compile_turn(**dict(options, lineage='wrong'))['binding_ok'])
        self.desk.commit('independent', [dict(NEW, title='Postcards')])
        self.assertIn('Postcards', self.desk.compile_turn(**options)['layer_b'])

    def test_backup_keeps_corrected_and_historical_read_separate(self):
        first = self.desk.commit('promise', [NEW])
        pin, = first['targets']
        self.desk.commit('clarify', [dict(kind='entry', op='revise', entry_id=pin['id'],
            base_rev=1, change='narrow', body='Only on reopening.', reason='Check the voucher.')])
        saved = self.base / 'backup'
        checksum = backup(self.store, saved)['inventory_sha256']
        with self.assertRaises(IntegrityError):
            verify_backup(saved, expected_inventory='0' * 64)
        recovered = restore(self.base / 'restored', saved, expected_inventory=checksum)
        reader = Engine(recovered, self.actor)
        self.assertEqual(reader.read(entry_id=pin['id'])['text'], 'Only on reopening.')
        old = reader.read(entry_id=pin['id'], view='historical', version=first['version'])
        self.assertEqual(old['text'], NEW['body'])
        self.assertTrue(reader.verify(full=True)['ok'])
