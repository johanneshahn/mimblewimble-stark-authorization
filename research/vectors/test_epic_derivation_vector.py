import hashlib
import json
import unittest
from pathlib import Path


VECTOR_PATH = Path(__file__).with_name("epic-derivation-v1.json")
DOMAIN_TAG = b"MWID:EPIC-CHALLENGE-RESPONSE:v1\x00"


class EpicDerivationVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vector = json.loads(VECTOR_PATH.read_text())

    def test_records_pinned_epic_sources(self):
        self.assertEqual(
            self.vector["source"]["epic_core_commit"],
            "9eebde56ec2a8dfa3a5ab0ccfb474a543ae85344",
        )
        self.assertEqual(
            self.vector["source"]["secp_rust_commit"],
            "1131a20920576413cd949e012a160561080324c1",
        )
        self.assertEqual(
            self.vector["source"]["secp_c_commit"],
            "69adeea7667cfe99bbeb381a683ecf20bc448108",
        )

    def test_identifier_is_the_exact_private_17_byte_witness(self):
        visibility = self.vector["visibility"]
        self.assertEqual(visibility["identifier"], "private_witness")
        self.assertNotIn("identifier", visibility["public_statement_fields"])
        for case in self.vector["cases"]:
            self.assertNotIn("public_index_hex", case)
            identifier = bytes.fromhex(case["identifier_witness_hex"])
            self.assertEqual(len(identifier), 17)
            self.assertLessEqual(identifier[0], 4)
            self.assertEqual(case["depth"], identifier[0])
            components = [
                int.from_bytes(identifier[1 + 4 * n : 5 + 4 * n], "big")
                for n in range(4)
            ]
            self.assertEqual(case["path_components"], components)

    def test_anchor_hash_uses_the_canonical_secret_and_identifier_bytes(self):
        self.assertEqual(bytes.fromhex(self.vector["domain_tag_hex"]), DOMAIN_TAG)
        for case in self.vector["cases"]:
            root_secret = bytes.fromhex(case["root_secret_hex"])
            chain_code = bytes.fromhex(case["root_chain_code_hex"])
            identifier = bytes.fromhex(case["identifier_witness_hex"])
            expected = hashlib.sha512(DOMAIN_TAG + root_secret + chain_code + identifier).hexdigest()
            self.assertEqual(case["anchor_p_hex"], expected)

    def test_vectors_cover_both_epic_switch_types(self):
        self.assertEqual(
            {case["switch_type"] for case in self.vector["cases"]},
            {"Regular", "None"},
        )
        for case in self.vector["cases"]:
            self.assertEqual(len(bytes.fromhex(case["blind_hex"])), 32)
            self.assertEqual(len(bytes.fromhex(case["commitment_hex"])), 33)
            self.assertGreaterEqual(case["amount"], 0)
            self.assertLessEqual(case["amount"], 2**64 - 1)
            self.assertIn(case["switch_type"], {"Regular", "None"})


if __name__ == "__main__":
    unittest.main()
