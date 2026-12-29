#!/usr/bin/env python3
"""Independent golden-vector generator for the credential-split chain.

Computes `auth_secret` / `h_auth` and all four v2/v3 journal layouts using
`hashlib`, `hmac` and `struct` only -- no Rust code, no shared builders --
against the frozen cut-through fixtures. The Rust conformance tests read the
frozen expected values from the emitted JSON; this script is never imported
by them.

Regenerate (from the repository root):

    python3 research/vectors/generate_split_golden.py

Note on image IDs: a Python script cannot compute RISC Zero guest image IDs,
so the golden journals use synthetic image constants derived as
SHA-256("MWID:EPIC:SPLIT-GOLDEN:" + label). They are frozen layout ground
truth only; real guest image IDs enter at host level.
"""

import hashlib
import hmac
import json
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))

AUTH_DOMAIN = b"MWID:EPIC:AUTHSECRET:v1\0"
TAG_AUTHCRED = b"MWID:EPIC:AUTHCRED:v1\0"
TAG_AUTHINPUT_V2 = b"MWID:EPIC:AUTHINPUT:v2\0"
TAG_AUTHTX_V2 = b"MWID:EPIC:AUTHTX:v2\0"
TAG_CUTTHROUGH_V3 = b"MWID:EPIC:CUTTHROUGH:v3\0"

# Research chain identifier used by the host fixtures (cutthrough.rs CHAIN).
CHAIN = bytes([0x42]) * 32

CRED_VERSION = 1
LEAF_VERSION = 2
TX_VERSION = 2
ROOT_VERSION = 3


def golden_image(label: str) -> bytes:
    return hashlib.sha256(b"MWID:EPIC:SPLIT-GOLDEN:" + label.encode()).digest()


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def derive(root: bytes, c: bytes, p: bytes):
    auth_secret = hmac.new(root, AUTH_DOMAIN + c + p, hashlib.sha512).digest()
    h_auth = hashlib.sha512(auth_secret).digest()
    return auth_secret, h_auth


def credential_journal(features: int, c: bytes, p: bytes, h_auth: bytes) -> bytes:
    assert len(c) == 33 and len(p) == 64 and len(h_auth) == 64
    return (
        TAG_AUTHCRED
        + CHAIN
        + struct.pack(">Q", CRED_VERSION)
        + bytes([features])
        + c
        + p
        + h_auth
    )


def leaf_journal_v2(effect: bytes, c: bytes, p: bytes, cred_image: bytes) -> bytes:
    assert len(effect) == 32 and len(c) == 33 and len(p) == 64
    return (
        TAG_AUTHINPUT_V2
        + CHAIN
        + struct.pack(">Q", LEAF_VERSION)
        + effect
        + c
        + p
        + cred_image
    )


def claims_digest_v2(claims):
    # v2 leaf layout offsets: C at 95..128, P at 128..192.
    def key(claim):
        assert len(claim) == 224
        return (claim[95:128], claim[128:192])

    h = hashlib.sha256()
    for claim in sorted(claims, key=key):
        h.update(claim)
    return h.digest()


def tx_journal_v2(
    effect: bytes, leaf_image: bytes, cred_image: bytes, claims
) -> bytes:
    assert len(effect) == 32
    return (
        TAG_AUTHTX_V2
        + CHAIN
        + struct.pack(">Q", TX_VERSION)
        + effect
        + leaf_image
        + cred_image
        + claims_digest_v2(claims)
    )


def anchor_set_digest(records):
    h = hashlib.sha256()
    seen = set()
    for r in sorted(records):
        if r in seen:
            continue
        seen.add(r)
        h.update(r)
    return h.digest()


def root_journal_v3(
    leaf_image: bytes,
    tx_image: bytes,
    cred_image: bytes,
    agg_digest: bytes,
    anchors_digest: bytes,
) -> bytes:
    assert len(leaf_image) == len(tx_image) == len(cred_image) == 32
    return (
        TAG_CUTTHROUGH_V3
        + CHAIN
        + struct.pack(">Q", ROOT_VERSION)
        + leaf_image
        + tx_image
        + cred_image
        + agg_digest
        + anchors_digest
    )


def main():
    fx_path = os.path.join(HERE, "cutthrough-v1.json")
    wit_path = os.path.join(HERE, "cutthrough-witnesses-v1.json")
    with open(fx_path) as f:
        fx = json.load(f)
    with open(wit_path) as f:
        wit = json.load(f)

    witnesses = {w["name"]: w for w in wit["witnesses"]}
    records = fx["protected_records"]

    leaf_image = golden_image("LEAF")
    tx_image = golden_image("TX")
    cred_image = golden_image("CRED")

    out = {
        "format": "mwid-credential-split-golden-v1",
        "source": {
            "generator": "research/vectors/generate_split_golden.py",
            "regenerate": "python3 research/vectors/generate_split_golden.py",
            "fixtures": {
                "cutthrough-v1.json": sha256_file(fx_path),
                "cutthrough-witnesses-v1.json": sha256_file(wit_path),
            },
            "epic_core_commit": wit["source"]["epic_core_commit"],
            "note": (
                "leaf/tx/cred image IDs are synthetic golden constants "
                "(SHA-256 of label strings); Python cannot compute RISC Zero "
                "guest image IDs. Golden journals are layout/derivation ground "
                "truth only."
            ),
        },
        "constants": {
            "AUTH_DOMAIN_hex": AUTH_DOMAIN.hex(),
            "AUTH_CREDENTIAL_tag_hex": TAG_AUTHCRED.hex(),
            "AUTH_INPUT_V2_tag_hex": TAG_AUTHINPUT_V2.hex(),
            "AUTH_TX_V2_tag_hex": TAG_AUTHTX_V2.hex(),
            "CUTTHROUGH_V3_tag_hex": TAG_CUTTHROUGH_V3.hex(),
            "AUTH_CREDENTIAL_LEN": 224,
            "AUTH_INPUT_V2_LEN": 224,
            "AUTH_TX_V2_LEN": 188,
            "CUTTHROUGH_V3_LEN": 224,
            "chain_id_hex": CHAIN.hex(),
        },
        "images": {
            "leaf": leaf_image.hex(),
            "tx": tx_image.hex(),
            "cred": cred_image.hex(),
        },
        "wallets": {},
        "leaf_journals": {},
        "claims_digest": {},
        "tx_journals": {},
    }

    # Per-wallet credential derivation + credential journal.
    for name in ("alice", "bob", "charlie"):
        w = witnesses[name]
        rec = records[name]
        # The fixture record must be exactly features || C || P.
        record = bytes.fromhex(rec["record"])
        c = bytes.fromhex(rec["commitment_hex"])
        p = bytes.fromhex(rec["anchor_p_hex"])
        features = int(rec["features_hex"], 16)
        assert record == bytes([features]) + c + p, f"{name}: record layout"
        root = bytes.fromhex(w["root_secret_hex"])
        auth_secret, h_auth = derive(root, c, p)
        out["wallets"][name] = {
            "auth_secret_hex": auth_secret.hex(),
            "h_auth_hex": h_auth.hex(),
            "credential_journal_hex": credential_journal(features, c, p, h_auth).hex(),
        }

    # Leaf journals: alice/T1 and bob/T2 (effect digests from frozen fixture).
    e1 = bytes.fromhex(fx["t1"]["sha256_hex"])
    e2 = bytes.fromhex(fx["t2"]["sha256_hex"])
    alice_c = bytes.fromhex(records["alice"]["commitment_hex"])
    alice_p = bytes.fromhex(records["alice"]["anchor_p_hex"])
    bob_c = bytes.fromhex(records["bob"]["commitment_hex"])
    bob_p = bytes.fromhex(records["bob"]["anchor_p_hex"])

    leaf_alice_t1 = leaf_journal_v2(e1, alice_c, alice_p, cred_image)
    leaf_bob_t2 = leaf_journal_v2(e2, bob_c, bob_p, cred_image)
    out["leaf_journals"]["alice_t1_hex"] = leaf_alice_t1.hex()
    out["leaf_journals"]["bob_t2_hex"] = leaf_bob_t2.hex()

    # Transaction journals: t1 claimed by alice's leaf, t2 by bob's leaf.
    out["claims_digest"]["t1_hex"] = claims_digest_v2([leaf_alice_t1]).hex()
    out["claims_digest"]["t2_hex"] = claims_digest_v2([leaf_bob_t2]).hex()
    out["tx_journals"]["t1_hex"] = tx_journal_v2(e1, leaf_image, cred_image, [leaf_alice_t1]).hex()
    out["tx_journals"]["t2_hex"] = tx_journal_v2(e2, leaf_image, cred_image, [leaf_bob_t2]).hex()

    # Root journal over the full authenticated anchor set.
    agg = bytes.fromhex(fx["aggregate"]["sha256_hex"])
    anchors = [bytes.fromhex(r["record"]) for r in records.values()]
    out["aggregate_digest_hex"] = agg.hex()
    out["anchor_set_digest_hex"] = anchor_set_digest(anchors).hex()
    out["root_journal_hex"] = root_journal_v3(
        leaf_image, tx_image, cred_image, agg, anchor_set_digest(anchors)
    ).hex()

    dest = os.path.join(HERE, "credential-split-golden-v1.json")
    with open(dest, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"wrote {dest}")


if __name__ == "__main__":
    main()
