# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Governed transaction, CAS and compatibility regressions."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from logos import Actor, Engine, Store
from logos.models import AccessDenied, Conflict, LogosError
from logos.store import DEFAULT_EXIFORM_TEMPLATES

TOPIC = "L3-认知与关系/判断簿.md"
KNOWLEDGE = "L4-知识与能力/演练/记录.md"


class Transactions(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="logos-transactions-")
        self.addCleanup(temp.cleanup)
        self.store = Store.initialize(Path(temp.name) / "repo", templates=DEFAULT_EXIFORM_TEMPLATES,
            persona_id="fixture", relationship_id="museum", owner_id="owner", primary_id="curator",
            shared_readers=("assistant",))
        owner = Actor("owner", "owner", "museum")
        fmt = {"expected_version": self.store.head_id(), "runtime_binding": "1" * 64}
        plan = self.store.cognition_plan(owner, **fmt)
        self.v0 = self.store.enable_cognition(owner, confirmation=plan["confirmation"], **fmt)

    def engine(self, session="A", event="authorized-write"):
        return Engine(Store(self.store.root), Actor("primary", "curator", "museum", session, event,
                                                    host_verified=True))

    def commit(self, key, rows, session="A"):
        items = []
        for row in rows:
            item = dict(row)
            item["body"] = item.pop("text")
            item.update(kind="entry", op="revise" if "id" in item else "create")
            if "id" in item:
                item["entry_id"] = item.pop("id")
            items.append(item)
        return self.engine(session).commit(key, items)

    def resolve(self, pin, **options):
        return self.engine().read(entry_id=pin["id"], **options)

    def metadata(self, pin):
        return self.store.snapshot().cognition["entries"][pin["id"]]

    def add(self, *bodies):
        return self.commit("start", [{"path": TOPIC, "text": body, "reason": "observed"} for body in bodies])

    def edit(self, pin, text, *, change="progress", **extra):
        return {"id": pin["id"], "base_rev": pin["rev"], "text": text, "reason": "new evidence",
                "change": change, **extra}

    def test_independent_parallel_edits_to_one_markdown_preserve_both_entries_and_initial_bytes(self):
        first = self.add("One with trailing bytes.  \r\n", "Two\n")
        a, b = first["targets"]
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(self.commit, "first-edit", [self.edit(a, "Revised A.")], "A"),
                    pool.submit(self.commit, "second-edit", [self.edit(b, "Revised B.")], "B")]
            versions = [j.result()["version"] for j in jobs]
        self.assertNotEqual(*versions)
        self.assertEqual(self.resolve(a)["text"], "Revised A.")
        self.assertEqual(self.resolve(b)["text"], "Revised B.")
        self.assertEqual(self.resolve(a, view="historical", version=first["version"])["text"],
                         "One with trailing bytes.  \r\n")
        with self.assertRaises(LogosError) as stale:
            self.commit("stale", [self.edit(a, "lost update")])
        self.assertEqual(stale.exception.code, "version_conflict")
        self.assertEqual(self.resolve(a)["rev"], 2)

    def test_competing_processes_same_target_only_one_commits(self):
        a, = self.add("One")["targets"]
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results = [pool.submit(self.commit, k, [self.edit(a, k)], k) for k in ("A", "B")]
            outcomes = []
            for result in results:
                try:
                    outcomes.append(result.result()["state"])
                except LogosError as err:
                    outcomes.append(err.code)
        self.assertCountEqual(outcomes, ["committed", "version_conflict"])
        self.assertEqual(self.resolve(a)["rev"], 2)

    def test_known_answer_preserves_question_revision_and_operation_identity(self):
        start = self.add("Question? Unanswered.", "Answer applies only on weekdays.")
        q, a = start["targets"]
        row = self.edit(q, "Partly answered. Still unknown on holidays.", status="partial",
                        links=[{"kind": "answer", "target": a, "reason": "Only weekday observations"}])
        result = self.commit("answer", [row], "B")
        self.assertEqual(result, self.commit("answer", [row], "B"))
        self.commit("other", [self.edit(a, "Changed on Friday.", change="world_change")])
        self.assertEqual(self.engine("B").lookup("answer"), result)
        after = self.resolve(q)
        self.assertEqual(after["status"], "partial")
        self.assertEqual(after["links"][0]["target"], a)
        self.assertEqual(after["links"][0]["entry"]["rev"], 2)
        self.assertEqual(self.resolve(a, view="historical", version=start["version"])["text"],
                         "Answer applies only on weekdays.")
        before = self.resolve(q, view="historical", version=start["version"])
        self.assertEqual(before["links"], [])
        self.assertEqual(before["text"], "Question? Unanswered.")
        with self.assertRaises(LogosError) as mismatch:
            self.commit("answer", [self.edit(q, "different")], "B")
        self.assertEqual(mismatch.exception.code, "version_conflict")

    def test_changed_current_dependency_and_fixed_historical_fact_are_distinct(self):
        start = self.add("Original rule.", "Scope unknown.")
        a, b = start["targets"]
        narrowed = self.commit("narrow", [self.edit(a, "Only for paper.", change="narrow")])["targets"][0]
        with self.assertRaises(LogosError) as denied:
            self.commit("stale-dep", [self.edit(b, "Old claim", dependencies=[a])])
        self.assertEqual(denied.exception.code, "version_conflict")
        fixed = {"kind": "entry", "version": start["version"], **a}
        result = self.commit("history-is-valid", [self.edit(b, "Historical wording was broader.",
                         change="correction", materials=[fixed], dependencies=[narrowed])])
        self.assertEqual(self.metadata(b)["materials"][0]["version"], start["version"])
        self.assertEqual(self.metadata(b)["dependencies"][0]["rev"], narrowed["rev"])
        self.assertEqual(result["targets"][0]["rev"], 2)

    def test_source_span_is_byte_verified_and_never_substituted(self):
        a, = self.add("A linked diagnosis.")["targets"]
        snapshot = self.resolve(a)["version"]
        old = self.engine().read("L2-身份/身份卡.md")
        text = old["text"][:5]
        src = {"kind": "asset", "version": snapshot, "path": old["path"], "start": 0, "end": len(text),
               "sha256": hashlib.sha256(text.encode()).hexdigest()}
        self.commit("span", [{"path": KNOWLEDGE, "text": "A scoped inference.", "reason": "read excerpt",
                              "materials": [src]}])
        with self.assertRaises(LogosError) as mismatch:
            self.commit("wrong-span", [self.edit(a, "wrong", materials=[{**src, "sha256": "0" * 64}])])
        self.assertEqual(mismatch.exception.code, "integrity_error")
        self.assertEqual(self.engine().lookup("wrong-span"),
                         {"state": "not_observed"})

    def test_known_hidden_entry_and_missing_entry_are_indistinguishable(self):
        a, = self.add("Private.")["targets"]
        results = []
        for id_ in (a["id"], "f"*64):
            with self.assertRaises(LogosError) as failure:
                Engine(self.store, Actor("worker", "assistant", "museum")).read(entry_id=id_)
            results.append((failure.exception.code, str(failure.exception)))
        self.assertEqual(results[0][0], "access_denied")
        self.assertEqual(*results)

    def test_only_supported_targets_and_fixed_materials_are_admitted(self):
        paths = ["L2-身份/身份卡.md", "L3-认知与关系/共同约定.md", "L3-认知与关系/常驻导览.md",
                 "独立留白/意图草稿箱.md", "L4-知识与能力/展馆/工程手册.md", "L5-经历与证据/新一代日记/2026-01-01.md"]
        for i, path in enumerate(paths):
            with self.subTest(path=path), self.assertRaises(LogosError):
                self.commit(f"forbidden-{i}", [{"path": path, "text": "new", "reason": "test"}])
        with self.assertRaises(LogosError):
            self.commit("bad", [{"path": TOPIC, "text": "bad <!-- logos-entry:reserved -->", "reason": "test"}])
        self.assertEqual(self.store.head_id(), self.v0)

    def test_fixed_journal_receipt_and_competing_explanation_remain_distinct(self):
        original = self.engine("witness", "observed-lantern").remember(
            "Paper lantern observed.", "concrete synthetic event", "lantern")
        self.engine("witness", "observed-sign").remember("Later sign was different.", "distinct observation", "sign")
        ref = {"kind": "receipt", "id": original["id"], "version": original["version"]}
        first = self.commit("interpret", [{"path": TOPIC, "text": "Possible interpretation. The guide was absent.",
                            "reason": "Source is an observation", "materials": [ref], "status": "tentative"}])
        c, = first["targets"]
        self.commit("alternative", [self.edit(c, "Two explanations remain; neither is established.",
                                               change="alternative", status="suspended")])
        current = self.metadata(c)
        self.assertEqual(current["change"], "alternative")
        self.assertEqual(current["status"], "suspended")
        self.assertEqual(self.store.snapshot().receipts[original["id"]]["source"]["event_id"], "observed-lantern")
        self.assertEqual(current["materials"][0]["version"], original["version"])
        self.assertEqual(self.resolve(c, view="historical", version=first["version"])["status"], "tentative")

    def test_mixed_prose_remains_searchable_and_keeps_declared_conflicts(self):
        engine = self.engine("old-author")
        prose = ("# Exhibit archive\n\n## LanternQuartz\nUnmanaged gallery observation.\n\n"
                 "### [entry:fixture.color] North color\n- **status**: active\n- **value**: amber\n"
                 "### [entry:fixture.color] South color\n- **status**: active\n- **value**: violet")
        old = engine.write_topic(TOPIC, prose, expected_hash=engine.read(TOPIC)["sha256"], why="prior observation")
        original = engine.digest()["conflicts"]
        self.assertEqual([row["id"] for row in original], ["fixture.color"])
        result = self.add("SiblingOpaque")
        self.assertTrue(engine.read(TOPIC)["text"].startswith(prose))
        self.assertEqual(engine.read(TOPIC, view="historical", version=old["version"])["text"], prose)
        self.assertEqual(engine.search("LanternQuartz", scope="prose")[0]["path"], TOPIC)
        self.assertEqual(engine.search("SiblingOpaque", scope="prose"), [])
        self.assertEqual(engine.search("SiblingOpaque", scope="entries")[0]["ref"], result["targets"][0]["id"])
        self.assertEqual(engine.digest()["conflicts"], original)
        shared = Engine(self.store, Actor("worker", "assistant", "museum"))
        self.assertEqual(shared.search("LanternQuartz"), [])
        with self.assertRaises(AccessDenied):
            shared.read(TOPIC)

    def test_agreement_status_contract_in_both_compile_paths_and_raw_read(self):
        owner = Engine(self.store, Actor("owner", "owner", "museum"))
        path = "L3-认知与关系/共同约定.md"
        states = {"superseded": "RetiredTerms", "retracted": "RetractedTerms",
                  "uncertain": "UncertainTerms", "active": "CurrentTerms"}
        text = "# Agreements\n\nUnstructuredTerms\n" + "".join(
            f"\n### [entry:fixture.agreement] {state}\n- **status**: {state}\n{body}\n"
            for state, body in states.items())
        proposal = owner.propose(base_version=self.store.head_id(), reason="synthetic agreement states",
                                 changes=[{"path": path, "text": text}])
        owner.apply(proposal["proposal_id"], confirmation=proposal["proposal_id"])
        engine = self.engine()
        manifest, snap = self.store.current()
        packet = engine.compile_turn(lineage=manifest["lineage"], bound_version=snap.version, local_date="2030-02-03")
        self.assertTrue(packet["binding_ok"])
        for prefix in (engine.compile()["static_prefix"], packet["layer_a"]):
            for active in ("UnstructuredTerms", states["active"]):
                self.assertIn(active, prefix)
            for state in states.keys() - {"active"}:
                self.assertNotIn(states[state], prefix)
        self.assertEqual(engine.read(path=path)["text"], text)
        explicit = engine.compile(explicit_paths=(path,))
        blocks = json.loads(explicit["dynamic_context"])["blocks"]
        self.assertEqual(len(blocks), 3)
        self.assertEqual({row["state"] for row in blocks}, {"historical", "uncertain"})
        for row in blocks:
            self.assertEqual(row["authority"], "historical_context")
        for state in states.keys() - {"active"}:
            self.assertIn(states[state], explicit["dynamic_context"])

    def test_answered_revision_requires_its_own_reasoned_answer_and_can_reopen_or_close(self):
        base = self.add("Which lamp?", "The blue lamp, in gallery A.")
        q, a = base["targets"]
        for key, details in (("tag-only", {}), ("dependency-only", {"dependencies": [a]}),
                ("support-only", {"links": [{"kind": "support", "target": a, "reason": "not an answer"}]}),
                ("self-answer", {"links": [{"kind": "answer", "target": q, "reason": "circular"}]})):
            with self.subTest(key=key), self.assertRaises(LogosError):
                self.commit(key, [self.edit(q, "settled", status="answered", **details)])
            self.assertEqual(self.store.head_id(), base["version"])
        link = {"kind": "answer", "target": a, "reason": "identifies the lamp within gallery A"}
        answered = self.commit("answered", [self.edit(q, "Answered for gallery A.", status="answered", links=[link])])
        latest, = answered["targets"]
        evidence = self.resolve(q)
        self.assertEqual((evidence["status"], evidence["links"][0]["target"]), ("answered", a))
        relation, = self.store.snapshot().cognition["links"].values()
        self.assertEqual((relation["source"], relation["target"], relation["reason"]), (latest, a, link["reason"]))
        with self.assertRaises(LogosError):
            self.commit("carry-answer", [self.edit(latest, "Further changes without fresh answer.")])
        reopened = self.commit("reopen", [self.edit(latest, "Other gallery still unknown.", status="open")])
        closed = self.commit("abandon", [self.edit(reopened["targets"][0], "No longer pursuing.", status="closed")])
        self.assertEqual(self.resolve(q, view="historical")["status"], "closed")
        historic = self.resolve(q, view="historical", version=answered["version"])
        self.assertEqual((historic["status"], historic["links"][0]["target"]), ("answered", a))
        self.assertEqual(self.resolve(a, view="historical", version=answered["version"])["text"],
                         "The blue lamp, in gallery A.")
        self.assertEqual(self.resolve(q, view="historical", version=reopened["version"])["status"], "open")
        self.assertEqual(self.engine().lookup("abandon"), closed)

    def test_pre_r1_answer_label_remains_physical_history_and_can_be_corrected(self):
        # Materialize the old candidate's documented bytes only inside this temporary
        # fixture. Verify the same manifest as an attempted new R1 publication first.
        from copy import deepcopy
        from logos.changes import operation_address
        from logos.cognition import wrap_entry
        from logos.models import Actor, IntegrityError, utc_now
        from logos.store import Store, canonical_json, digest

        store = self.store
        actor = Actor("primary", "curator", "museum", "A", "old-event", host_verified=True)
        request = {"path": TOPIC, "text": "Earlier standalone label.", "reason": "legacy", "status": "answered"}
        with store.lock(exclusive=True):
            parent, snap = store.current()
            op = operation_address(parent, snap, actor, "old-answer")
            id_ = digest(canonical_json({"operation": op, "index": 0}))
            pin = {"id": id_, "rev": 1}
            root = deepcopy(snap.cognition)
            at = utc_now()
            root["entries"][id_] = {"path": TOPIC, "rev": 1, "status": "answered", "change": "create",
                                    "body_sha256": digest(request["text"].encode()), "reason": "legacy",
                                    "at": at, "materials": [], "dependencies": []}
            root["operations"][op] = {"parent": snap.version, "principal": actor.principal_id, "at": at,
                "payload_sha256": digest(canonical_json({"op": "commit_change", "changes": [request]})),
                "targets": [pin]}
            asset = store.put_document(TOPIC, wrap_entry(id_, request["text"]) + "\n", source=actor.source())
            manifest = {**parent, "cognition": store._put_cognition(root), "parent": snap.version,
                        "assets": {**parent["assets"], TOPIC: asset.to_dict()}, "revision": {
                            "op": "commit_change", "operation": op, "at": at,
                            "actor": {"role": actor.role, "principal_id": actor.principal_id, "source": actor.source()}}}
            old = store.stage_manifest(manifest)
            with self.assertRaisesRegex(IntegrityError, "fixed answer relation"):
                store.publish(old)
            self.assertEqual(store.head_id(), snap.version)
            # Historical input fixture as written by the previous publisher.
            store.head.write_text(old + "\n", encoding="ascii")
        self.assertEqual(self.store.head_id(), old)
        self.assertEqual(self.resolve(pin)["status"], "answered")
        prior = self.engine().lookup("old-answer")
        self.assertEqual((prior["version"], prior["targets"]), (old, [pin]))
        self.commit("correct", [self.edit(pin, "The evidence is missing; open again.", status="open")])
        self.assertEqual(self.resolve(pin)["status"], "open")
        self.assertEqual(self.resolve(pin, view="historical", version=old)["text"], request["text"])
        self.assertEqual(self.engine().lookup("old-answer"), prior)
        self.assertEqual(digest(store.version_path(old).read_bytes()), old)
        self.assertEqual(store.load(old)[1].cognition["entries"][id_]["status"], "answered")
