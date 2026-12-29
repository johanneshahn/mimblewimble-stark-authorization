import hashlib
import json
import unittest
from pathlib import Path


PATH = Path(__file__).with_name("cutthrough-v1.json")
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


class CutThroughVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(PATH.read_text())

    def test_pinned_source_and_canonical_validation(self):
        self.assertEqual(self.data["source"]["epic_core_commit"],
                         "9eebde56ec2a8dfa3a5ab0ccfb474a543ae85344")
        for name in ("t1", "t2", "aggregate"):
            tx = self.data[name]
            encoded = bytes.fromhex(tx["bytes_hex"])
            self.assertTrue(tx["epic_validated"])
            self.assertEqual(tx["canonical_reserialization_hex"], tx["bytes_hex"])
            self.assertEqual(tx["sha256_hex"], hashlib.sha256(encoded).hexdigest())

    def test_intermediate_is_spent_and_cut(self):
        t1, t2, agg = (self.data[k] for k in ("t1", "t2", "aggregate"))
        bob = t1["outputs"][0]
        self.assertEqual(t2["inputs"], [bob["record"]])
        self.assertEqual(bob["owner"], "bob")
        self.assertNotIn(bob["record"], agg["inputs"])
        self.assertNotIn(bob["record"], [o["record"] for o in agg["outputs"]])
        self.assertEqual(agg["inputs"], t1["inputs"])
        self.assertEqual([o["record"] for o in agg["outputs"]],
                         [o["record"] for o in t2["outputs"]])

    def test_kernels_and_offsets_survive_aggregation(self):
        t1, t2, agg = (self.data[k] for k in ("t1", "t2", "aggregate"))
        self.assertEqual(agg["kernels_hex"], sorted(t1["kernels_hex"] + t2["kernels_hex"]))
        expected = (int(t1["offset_hex"], 16) + int(t2["offset_hex"], 16)) % ORDER
        self.assertEqual(int(agg["offset_hex"], 16), expected)

    def test_every_protected_record_has_commitment_and_anchor(self):
        records = self.data["protected_records"]
        self.assertEqual(set(records), {"alice", "bob", "charlie"})
        for record in records.values():
            self.assertEqual(len(bytes.fromhex(record["commitment_hex"])), 33)
            self.assertEqual(len(bytes.fromhex(record["anchor_p_hex"])), 64)
            self.assertEqual(record["record"],
                             record["features_hex"] + record["commitment_hex"] + record["anchor_p_hex"])


if __name__ == "__main__":
    unittest.main()
