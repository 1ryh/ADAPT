"""Unit tests of the registry snapshot diff engine with synthetic snapshots (no registry access).

Run: .\\.venv\\Scripts\\python.exe -m unittest tests.hostmon_a.test_reg_diff -v
"""

from __future__ import annotations

import hashlib
import unittest

from tests.hostmon_a._fixtures import MARKER, assert_json_safe, make_ctx, temp_dir

from adapt.plugins.dynamic import _reg_snapshot as rs
from adapt.plugins.dynamic.registry_monitor import RegistryMonitor

ROOT = r"HKCU\Software\ADAPTTest_hostmon_a"
FT_1700000000 = rs.EPOCH_AS_FILETIME + 1_700_000_000 * 10_000_000


def node(name, lwt=1, values=None, children=None, partial=False):
    kids = None if children is None else {c.name.lower(): c for c in children}
    return rs.KeyNode(name, lwt, None if values is None else tuple(values), kids, partial)


def snap(roots: dict, label: str = "") -> rs.Snapshot:
    s = rs.Snapshot(label)
    s.roots = dict(roots)
    return s


def actions(events):
    return [(e["action"], e["key"], e["value_name"]) for e in events]


class DiffValuesTest(unittest.TestCase):
    def test_value_set_modified_deleted(self):
        before = node("ADAPTTest_hostmon_a", 10, [("A", 1, "x"), ("B", 4, 1), ("C", 3, "00ff")], [])
        after = node("ADAPTTest_hostmon_a", 20, [("a", 1, "y"), ("B", 4, 1), ("D", 4, 7)], [])
        res = rs.diff_snapshots(snap({ROOT: before}), snap({ROOT: after}))
        self.assertFalse(res.truncated)
        by = {(e["action"], e["value_name"]): e for e in res.events}
        self.assertEqual(len(res.events), 3, actions(res.events))
        mod = by[("value_modified", "a")]
        self.assertEqual((mod["data"], mod["old_data"], mod["type"], mod["lwt"]), ("y", "x", 1, 20))
        new = by[("value_set", "D")]
        self.assertEqual((new["data"], new["old_data"], new["type"]), (7, "", 4))
        gone = by[("value_deleted", "C")]
        self.assertEqual((gone["data"], gone["old_data"], gone["type"]), ("", "00ff", 3))
        self.assertTrue(all(e["key"] == ROOT for e in res.events))

    def test_type_change_is_modification(self):
        before = node("k", 1, [("V", 1, "1")], [])
        after = node("k", 2, [("V", 4, 1)], [])
        res = rs.diff_snapshots(snap({ROOT: before}), snap({ROOT: after}))
        self.assertEqual(actions(res.events), [("value_modified", ROOT, "V")])

    def test_unknown_values_produce_no_events(self):
        known = node("k", 1, [("A", 1, "x")], [])
        unknown = node("k", 2, None, [])
        self.assertEqual(rs.diff_snapshots(snap({ROOT: unknown}), snap({ROOT: known})).events, [])
        self.assertEqual(rs.diff_snapshots(snap({ROOT: known}), snap({ROOT: unknown})).events, [])

    def test_identical_trees_and_shared_nodes(self):
        shared = node("Shared", 5, [("S", 1, "s")], [node("Leaf", 5, [], [])])
        before = node("k", 1, [("A", 1, "x")], [shared])
        after = node("k", 2, [("A", 1, "x")], [shared])
        self.assertEqual(rs.diff_snapshots(snap({ROOT: before}), snap({ROOT: after})).events, [])
        same = snap({ROOT: before})
        self.assertEqual(rs.diff_snapshots(same, same).events, [])


class DiffKeysTest(unittest.TestCase):
    def test_key_created_recursive_with_values(self):
        sub = node("Sub", 7, [("Deep", 7, ["a", "b"])], [])
        new_b = node("b_new", 6, [("V2", 1, "two")], [sub])
        new_a = node("A_new", 5, [], [])
        before = node("k", 1, [], [])
        after = node("k", 9, [], [new_b, new_a])
        res = rs.diff_snapshots(snap({ROOT: before}), snap({ROOT: after}))
        self.assertEqual(actions(res.events), [
            ("key_created", ROOT + r"\b_new", ""),
            ("value_set", ROOT + r"\b_new", "V2"),
            ("key_created", ROOT + r"\b_new\Sub", ""),
            ("value_set", ROOT + r"\b_new\Sub", "Deep"),
            ("key_created", ROOT + r"\A_new", ""),
        ])
        created = res.events[0]
        self.assertEqual(created["lwt"], 6)  # the new key's own LastWriteTime

    def test_created_keys_sorted_within_a_new_subtree(self):
        new = node("New", 3, [], [node("zeta", 3, [], []), node("Alpha", 3, [], [])])
        res = rs.diff_snapshots(snap({ROOT: node("k", 1, [], [])}), snap({ROOT: node("k", 2, [], [new])}))
        self.assertEqual([e["key"] for e in res.events],
                         [ROOT + r"\New", ROOT + r"\New\Alpha", ROOT + r"\New\zeta"])

    def test_key_deleted_recursive_uses_parent_lwt(self):
        old = node("Old", 3, [("X", 1, "x")], [node("Inner", 3, [], [])])
        before = node("k", 1, [], [old])
        after = node("k", 42, [], [])
        res = rs.diff_snapshots(snap({ROOT: before}), snap({ROOT: after}))
        self.assertEqual(actions(res.events), [("key_deleted", ROOT + r"\Old", ""),
                                               ("key_deleted", ROOT + r"\Old\Inner", "")])
        self.assertTrue(all(e["lwt"] == 42 for e in res.events))

    def test_nested_change_below_unchanged_parent(self):
        before = node("k", 1, [], [node("Mid", 1, [], [node("Leaf", 1, [("v", 1, "1")], [])])])
        after = node("k", 1, [], [node("Mid", 1, [], [node("Leaf", 2, [("v", 1, "2")], [])])])
        res = rs.diff_snapshots(snap({ROOT: before}), snap({ROOT: after}))
        self.assertEqual(actions(res.events), [("value_modified", ROOT + r"\Mid\Leaf", "v")])

    def test_case_insensitive_key_names(self):
        before = node("k", 1, [], [node("Software", 1, [], [])])
        after = node("k", 2, [], [node("SOFTWARE", 1, [], [])])
        self.assertEqual(rs.diff_snapshots(snap({ROOT: before}), snap({ROOT: after})).events, [])

    def test_unknown_children_produce_no_key_events(self):
        unknown = node("k", 1, [], None)
        known = node("k", 2, [], [node("X", 2, [], [])])
        self.assertEqual(rs.diff_snapshots(snap({ROOT: unknown}), snap({ROOT: known})).events, [])
        self.assertEqual(rs.diff_snapshots(snap({ROOT: known}), snap({ROOT: unknown})).events, [])

    def test_partial_enumeration_rules(self):
        # before was cut short -> a sub-key missing from it may simply not have been reached
        before = node("k", 1, [], [node("A", 1, [], [])], partial=True)
        after = node("k", 2, [], [node("A", 1, [], []), node("B", 2, [], [])])
        self.assertEqual(rs.diff_snapshots(snap({ROOT: before}), snap({ROOT: after})).events, [])
        # after was cut short -> missing sub-keys are not deletions
        before = node("k", 1, [], [node("A", 1, [], []), node("B", 1, [], [])])
        after = node("k", 2, [], [node("A", 1, [], [])], partial=True)
        self.assertEqual(rs.diff_snapshots(snap({ROOT: before}), snap({ROOT: after})).events, [])

    def test_root_created_and_deleted(self):
        tree = node("ADAPTTest_hostmon_a", 4, [("v", 1, "x")], [])
        created = rs.diff_snapshots(snap({ROOT: None}), snap({ROOT: tree}))
        self.assertEqual(actions(created.events), [("key_created", ROOT, ""), ("value_set", ROOT, "v")])
        deleted = rs.diff_snapshots(snap({ROOT: tree}), snap({ROOT: None}))
        self.assertEqual(actions(deleted.events), [("key_deleted", ROOT, "")])
        # a root present only in the before snapshot is still compared
        only_before = rs.diff_snapshots(snap({ROOT: tree}), snap({}))
        self.assertEqual(actions(only_before.events), [("key_deleted", ROOT, "")])

    def test_limit_truncates(self):
        kids = [node(f"K{i:03d}", 2, [], []) for i in range(50)]
        res = rs.diff_snapshots(snap({ROOT: node("k", 1, [], [])}), snap({ROOT: node("k", 2, [], kids)}), limit=10)
        self.assertTrue(res.truncated)
        self.assertEqual(len(res.events), 10)
        untouched = rs.diff_snapshots(snap({ROOT: node("k", 1, [], [])}), snap({ROOT: node("k", 2, [], kids)}))
        self.assertFalse(untouched.truncated)
        self.assertEqual(len(untouched.events), 50)


class CombineTest(unittest.TestCase):
    def test_union_first_occurrence_wins(self):
        a = [{"action": "value_set", "key": "HKCU\\X", "value_name": "V", "data": "final"}]
        b = [{"action": "value_modified", "key": "hkcu\\x", "value_name": "v", "data": "alive"},
             {"action": "key_created", "key": "HKCU\\X", "value_name": ""},
             {"action": "key_deleted", "key": "HKCU\\X", "value_name": ""}]
        out = rs.union_events(a, b)
        self.assertEqual([(e["action"], e.get("data")) for e in out],
                         [("value_set", "final"), ("key_created", None), ("key_deleted", None)])
        self.assertEqual(rs.action_class("value_modified"), "set")
        self.assertEqual(rs.action_class("key_deleted"), "key_deleted")

    def test_transient_key_seen_only_while_alive(self):
        before = node("k", 1, [], [])
        alive = node("k", 2, [("Run", 1, "x")], [node("Tmp", 2, [("T", 1, "t")], [])])
        final = node("k", 3, [("Run", 1, "x")], [])
        events, truncated, counts = rs.combine_diffs(snap({ROOT: before}), snap({ROOT: alive}),
                                                     snap({ROOT: final}))
        self.assertFalse(truncated)
        self.assertEqual(counts, {"before_vs_final": 1, "before_vs_alive": 3, "alive_vs_final_deletions": 1})
        self.assertEqual(actions(events), [
            ("value_set", ROOT, "Run"),
            ("key_created", ROOT + r"\Tmp", ""),
            ("value_set", ROOT + r"\Tmp", "T"),
            ("key_deleted", ROOT + r"\Tmp", ""),
        ])

    def test_final_state_wins_on_conflict(self):
        before = node("k", 1, [("V", 1, "orig")], [])
        alive = node("k", 2, [("V", 1, "alive")], [])
        final = node("k", 3, [("V", 1, "final")], [])
        events, _, _ = rs.combine_diffs(snap({ROOT: before}), snap({ROOT: alive}), snap({ROOT: final}))
        self.assertEqual([(e["action"], e["data"], e["old_data"]) for e in events],
                         [("value_modified", "final", "orig")])

    def test_transient_value_gets_deletion(self):
        before = node("k", 1, [], [])
        alive = node("k", 2, [("Tmp", 1, "x")], [])
        final = node("k", 3, [], [])
        events, _, counts = rs.combine_diffs(snap({ROOT: before}), snap({ROOT: alive}), snap({ROOT: final}))
        self.assertEqual(actions(events), [("value_set", ROOT, "Tmp"), ("value_deleted", ROOT, "Tmp")])
        self.assertEqual(counts["before_vs_final"], 0)

    def test_missing_after_snapshots(self):
        before = snap({ROOT: node("k", 1, [], [])})
        after = snap({ROOT: node("k", 2, [("V", 1, "x")], [])})
        events, _, counts = rs.combine_diffs(before, None, after)
        self.assertEqual((len(events), counts), (1, {"before_vs_final": 1}))
        events, _, counts = rs.combine_diffs(before, after, None)
        self.assertEqual((len(events), counts), (1, {"before_vs_alive": 1}))
        self.assertEqual(rs.combine_diffs(before, None, None), ([], False, {}))


class HelpersTest(unittest.TestCase):
    def test_format_value(self):
        self.assertEqual(rs.format_value(4, 1), 1)
        self.assertEqual(rs.format_value(11, 2 ** 40), 2 ** 40)
        self.assertEqual(rs.format_value(4, True), 1)
        self.assertEqual(rs.format_value(1, None), "")
        self.assertEqual(rs.format_value(1, "plain"), "plain")
        self.assertEqual(rs.format_value(3, b"\x01\x02\xff"), "0102ff")
        self.assertEqual(rs.format_value(5, b"\x00\x00\x01\x00"), 256)  # REG_DWORD_BIG_ENDIAN
        self.assertEqual(rs.format_value(7, ["a", "b", "c"]), "a\nb\nc")
        raw = bytes(range(100))
        text = rs.format_value(3, raw, max_binary=64)
        self.assertTrue(text.startswith(raw[:64].hex() + "... (100 bytes, sha1:"))
        self.assertIn(hashlib.sha1(raw).hexdigest()[:16], text)
        long_text = rs.format_value(1, "x" * 2000, max_text=1024)
        self.assertTrue(long_text.startswith("x" * 1024 + "... (2000 chars, sha1:"))
        # changes beyond the cap are still visible through the digest
        self.assertNotEqual(rs.format_value(3, raw + b"\x00", 64), rs.format_value(3, raw + b"\x01", 64))

    def test_type_name(self):
        self.assertEqual(rs.type_name(1), "REG_SZ")
        self.assertEqual(rs.type_name(11), "REG_QWORD")
        self.assertEqual(rs.type_name(99), "REG_TYPE_99")

    def test_parse_root(self):
        self.assertEqual(rs.parse_root(r"HKEY_CURRENT_USER\Software"), (r"HKCU\Software", "HKEY_CURRENT_USER",
                                                                         "Software"))
        self.assertEqual(rs.parse_root("hklm/SOFTWARE/Microsoft/"),
                         (r"HKLM\SOFTWARE\Microsoft", "HKEY_LOCAL_MACHINE", r"SOFTWARE\Microsoft"))
        self.assertEqual(rs.parse_root("HKCU"), ("HKCU", "HKEY_CURRENT_USER", ""))
        self.assertEqual(rs.parse_root(r"HKU\.DEFAULT")[0], r"HKU\.DEFAULT")
        self.assertIsNone(rs.parse_root(r"HKXX\Foo"))
        self.assertIsNone(rs.parse_root(""))

    def test_compile_patterns(self):
        pat = rs.compile_patterns([r"\\Run$", "[unbalanced", "", None])
        self.assertIsNotNone(pat.search(r"HKCU\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\RUN"))
        self.assertIsNotNone(pat.search("abc[UNBALANCED"))  # invalid pattern used literally
        self.assertIsNone(pat.search(r"HKCU\Software\RunOnce"))
        self.assertIsNone(rs.compile_patterns([]))
        self.assertIsNone(rs.compile_patterns(["", None]))

    def test_filetime_to_epoch(self):
        self.assertEqual(rs.filetime_to_epoch(rs.EPOCH_AS_FILETIME + 10_000_000), 1.0)
        self.assertEqual(rs.filetime_to_epoch(FT_1700000000), 1_700_000_000.0)
        self.assertEqual(rs.filetime_to_epoch(0), 0.0)
        self.assertEqual(rs.filetime_to_epoch(5), 0.0)

    def test_clean_text(self):
        self.assertEqual(rs.clean_text("a\x00b"), "a\\0b")
        self.assertEqual(rs.clean_text("ok"), "ok")
        self.assertEqual(rs.clean_text(""), "")
        cleaned = rs.clean_text("x\ud800y")
        cleaned.encode("utf-8")  # must not raise
        self.assertTrue(cleaned.startswith("x") and cleaned.endswith("y"))

    def test_keynode_count_and_known(self):
        tree = node("r", 1, [], [node("a", 1, [], [node("b", 1, [], [])]), node("c", 1, None, None)])
        self.assertEqual(tree.count(), 4)
        self.assertTrue(tree.known)
        self.assertFalse(rs.KeyNode("x").known)


class ToEventTest(unittest.TestCase):
    def setUp(self):
        self.tmp = temp_dir(self)
        self.ctx = make_ctx(self.tmp)
        self.wl = self.ctx.whitelist

    def test_run_value_event(self):
        ev = {"action": "value_set", "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
              "value_name": MARKER, "data": r"C:\Windows\System32\notepad.exe", "old_data": "", "type": 1,
              "lwt": FT_1700000000}
        rev = RegistryMonitor._to_event(ev, "", self.wl)
        self.assertEqual(rev.action, "value_set")
        self.assertEqual(rev.key, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run")
        self.assertEqual(rev.value_name, MARKER)
        self.assertEqual(rev.data, r"C:\Windows\System32\notepad.exe")
        self.assertEqual(rev.data_type, "REG_SZ")
        self.assertEqual(rev.source, "snapshot")
        self.assertFalse(rev.attributed)
        self.assertFalse(rev.noise)
        self.assertTrue(rev.timestamp.startswith("2023-11-1"), rev.timestamp)

    def test_sid_normalisation_and_int_data(self):
        sid = "S-1-5-21-1111-2222-3333-1001"
        ev = {"action": "value_modified", "key": rf"HKU\{sid}\Software\{MARKER}", "value_name": "Count",
              "data": 2, "old_data": 1, "type": 4, "lwt": 0}
        rev = RegistryMonitor._to_event(ev, sid, self.wl)
        self.assertEqual(rev.key, rf"HKCU\Software\{MARKER}")
        self.assertEqual((rev.data, rev.old_data, rev.data_type, rev.timestamp), ("2", "1", "REG_DWORD", ""))

    def test_key_event_without_type(self):
        ev = {"action": "key_created", "key": rf"HKCU\Software\{MARKER}\Sub", "value_name": "", "data": "",
              "old_data": "", "type": None, "lwt": FT_1700000000}
        rev = RegistryMonitor._to_event(ev, "", self.wl)
        self.assertEqual((rev.action, rev.value_name, rev.data_type), ("key_created", "", ""))

    def test_noise_flag_from_whitelist(self):
        ev = {"action": "value_set",
              "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count",
              "value_name": "x", "data": "00", "old_data": "", "type": 3, "lwt": 0}
        self.assertTrue(RegistryMonitor._to_event(ev, "", self.wl).noise)

    def test_events_are_json_safe(self):
        ev = {"action": "value_set", "key": rf"HKCU\Software\{MARKER}", "value_name": "bad\ud800name",
              "data": "nul\x00inside", "old_data": "", "type": 1, "lwt": 0}
        rev = RegistryMonitor._to_event(ev, "", self.wl)
        assert_json_safe(self, {"name": rev.value_name, "data": rev.data})
        self.assertIn("\\0", rev.data)


if __name__ == "__main__":
    unittest.main()
