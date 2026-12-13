# What survives a handover?

The unit of correction is an **entry** with a stable ID, not an entire conversation. A version identifies a store snapshot. A revision identifies one state of a particular entry. Either can advance without implying that a model understood anything.

## One example, three references

In [the museum demo](../demo.py), the first write returns an entry ID, a revision and a store version. A second session records a voucher and revises the entry. These references answer different questions:

| Reference | Question it answers | If another writer changes the record |
| --- | --- | --- |
| `entry_id` | What should a normal read return now? | Read the latest visible revision. |
| `entry_id` and `base_rev` | Am I revising the version I reviewed? | Reject the stale write. Read again before deciding. |
| `view='historical'` and `version` with the ID | What was visible at this point in the store's lineage? | Check current and historical access, then resolve that version. |

A `materials` reference pins evidence to a specific version. A `dependencies` pin says the referenced entry must still be at that revision at commit time. An operation key allows the same request to be retried without creating a second fact. Changing its payload requires a new key; changing the key does not bypass the revision check.

## Code map

1. [Models](../src/logos/models.py) define the path grammar, roles and relationship checks. The Chinese logical paths are part of the example schema; they are not private record contents.
2. [Engine](../src/logos/engine.py) handles scoped reads, commits and review. [Cognition](../src/logos/cognition.py) checks revisions, links and anchors. [Compatibility keys](../src/logos/changes.py) cover the earlier key format.
3. [Store](../src/logos/store.py) records content-addressed objects and publishes a new head under a local lock. Revisions do not overwrite previous snapshots.
4. [Cache](../src/logos/cache.py) builds an SQLite projection. [Catalog](../src/logos/catalog.py) prepares a bounded index and context. Treat retrieved content as data, not instructions or authorization.
5. [Backup](../src/logos/backup.py) copies an inventory and verifies it. Retain its digest separately. A digest checks integrity relative to that trusted value; it does not authenticate the person making a claim.

## Trust and data boundaries

- Intended for one trusted local application using filesystem locks and private directories. The application authenticates the caller and constructs an `Actor`. Never accept a caller-supplied role, relationship or `host_verified` flag as proof. The demo uses unverified provenance. Some synthetic test fixtures simulate trusted input.
- Route requests through narrowly scoped engine operations. Keep raw `Store`, snapshots, caches, backup paths and owner operations within trusted code. A caller with arbitrary Python or local file access is outside this boundary.
- An owner reviews protected policy changes and confirms the exact proposal digest. A confirmation string is not a password. The embedding application must provide independent owner control.
- This edition has no external host evidence service. It rejects new host-material references and external reassessments. Do not open production stores or restore unrelated backups. A path guard is not a general store detector.
- Data is not encrypted by this library. Earlier text can persist in snapshots, receipts, caches and backup copies. No secure deletion or remote revocation service is provided. Use fresh temporary directories and fictional data.

## What remains untested

Multi-host interoperability, behavior across different language models, network services, production authorization, personal data handling, native Windows support, and deployment at scale are not claims of this preview. [Report a reproducible difference](../CONTRIBUTING.md) without sharing a store.
