# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Compatibility key used for entries created before unified transactions."""
from .cognition import _hash
from .models import checked_text


def operation_address(manifest, snap, actor, key):
    """Scope a caller's stable operation key to this live semantic lineage."""
    checked_text(key, "operation key", 128)
    return _hash({"lineage": manifest["lineage"], "runtime": snap.cognition["runtime_binding"],
                  "relationship": actor.relationship_id, "principal": actor.principal_id, "key": key})
