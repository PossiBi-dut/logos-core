# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""An offline, fictional museum handover. No API key, private store or model."""
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'src'))

from logos import Actor, Engine, Store
from logos.models import AccessDenied, Conflict
from logos.store import DEFAULT_EXIFORM_TEMPLATES

TOPIC = 'L3-认知与关系/判断簿.md'
ORIGINAL = 'The visitor owes the museum a print when the gallery reopens.'
CORRECTED = 'The museum owes the visitor a print when the gallery reopens.'


def run(root):
    store = Store.initialize(root, templates=DEFAULT_EXIFORM_TEMPLATES, persona_id='desk',
                             relationship_id='museum', owner_id='owner', primary_id='curator')
    # Session and event labels in this fixture are not proof of authentication.
    morning = Engine(store, Actor('primary', 'curator', 'museum', 'morning', 'draft'))
    first = morning.commit('record-draft', [{
        'kind': 'entry', 'op': 'create', 'path': TOPIC, 'title': 'The reopening promise',
        'body': ORIGINAL, 'status': 'tentative', 'reason': 'Provisional handover; verify the direction.'
    }])
    pin, = first['targets']
    print('1 / Draft:     ', morning.read(entry_id=pin['id'])['text'])

    # A new caller reopens the same on-disk store and records a synthetic source.
    evening = Engine(root, Actor('primary', 'curator', 'museum', 'evening', 'voucher'))
    receipt = evening.remember('Voucher: the museum will give the visitor a print upon reopening.',
                               'Keep the terms, not the visitor identity.', 'voucher-1')
    revision = {
        'kind': 'entry', 'op': 'revise', 'entry_id': pin['id'], 'base_rev': pin['rev'],
        'body': CORRECTED, 'change': 'correction', 'status': 'adopted',
        'reason': 'The voucher reverses the parties in the draft.',
        'materials': [{'kind': 'receipt', 'id': receipt['id'], 'version': receipt['version']}]
    }
    second = evening.commit('fix-parties', [revision])
    current = evening.read(entry_id=pin['id'])
    historical = evening.read(entry_id=pin['id'], view='historical', version=first['version'])
    if (current['rev'], current['text'], historical['rev'], historical['text']) != (2, CORRECTED, 1, ORIGINAL):
        raise RuntimeError('Unexpected revision history')
    print('2 / Corrected: ', current['text'])
    print('3 / History:    revision 1 is still readable; revision 2 cites the voucher.')
    try:
        morning.commit('stale-edit', [{**revision, 'body': ORIGINAL}])
    except Conflict:
        print('4 / Conflict:   the stale writer cannot overwrite revision 2.')
    else:
        raise RuntimeError('Stale write unexpectedly succeeded')
    try:
        Engine(root, Actor('primary', 'curator', 'another-desk')).read(entry_id=pin['id'])
    except AccessDenied:
        print('5 / Isolation:  a different relationship cannot read the entry.')
    else:
        raise RuntimeError('Unexpected cross-relationship read')
    if store.head_id() != second['version'] or not evening.verify(full=True)['ok']:
        raise RuntimeError('History verification failed')
    print('PASS: verified the local history. No model or network used.')


if __name__ == '__main__':
    with TemporaryDirectory(prefix='museum-demo-') as temp:
        run(Path(temp) / 'desk')
