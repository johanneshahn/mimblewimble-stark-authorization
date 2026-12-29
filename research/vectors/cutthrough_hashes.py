"""Freeze Epic's canonical BLAKE2B-256 hashes for the cut-through fixtures.

Usage: python3 cutthrough_hashes.py <pinned-epic-core-checkout>

The checkout must be at the pinned epic_core_commit recorded in
cutthrough-v1.json, and research/vectors/mwid_hashoracle.rs must have been
copied byte-identically into <checkout>/core/examples/. The oracle re-parses
each fixture transaction through pinned Epic serialization and reports the
hashes Epic uses for ordering/cut-through plus BLAKE2b self-test vectors.
Refuses to overwrite an existing cutthrough-hashes.json that differs.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve()
fixture = json.loads((here / 'cutthrough-v1.json').read_text())
pin = fixture['source']['epic_core_commit']
if subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip() != pin:
    sys.exit('wrong Epic revision')
oracle = (here / 'mwid_hashoracle.rs').read_bytes()
if oracle != (root / 'core/examples/mwid_hashoracle.rs').read_bytes():
    sys.exit('copy mwid_hashoracle.rs into core/examples/ first')

def run(bytes_hex):
    result = subprocess.check_output(
        ['cargo', 'run', '--locked', '--offline', '--quiet',
         '-p', 'epic_core', '--example', 'mwid_hashoracle'],
        cwd=root, input=bytes_hex, text=True)
    return json.loads(result)

out = {
    'format': 'mwid-cutthrough-hashes-v1',
    'source': {
        'epic_core_commit': pin,
        'fixture': 'cutthrough-v1.json',
        'fixture_sha256': hashlib.sha256((here / 'cutthrough-v1.json').read_bytes()).hexdigest(),
        'oracle': 'mwid_hashoracle.rs',
    },
}
selftest = None
names = ('t1', 't2', 'aggregate')
for name in names:
    tx = fixture[name]
    raw = bytes.fromhex(tx['bytes_hex'])
    if hashlib.sha256(raw).hexdigest() != tx['sha256_hex']:
        sys.exit(f'{name}: fixture sha256 mismatch')
    res = run(tx['bytes_hex'])
    if res['bytes_hex'] != tx['bytes_hex'] or res['reserialized_hex'] != tx['bytes_hex']:
        sys.exit(f'{name}: oracle round-trip mismatch')
    if selftest is not None and res['selftest'] != selftest:
        sys.exit('oracle selftest drifted between transactions')
    selftest = res['selftest']
    out[name] = {
        'inputs': res['inputs'],
        'outputs': res['outputs'],
        'kernels': res['kernels'],
    }
out['blake2b_selftest'] = selftest

contents = json.dumps(out, sort_keys=True, indent=2) + '\n'
path = here / 'cutthrough-hashes.json'
if path.exists() and path.read_text() != contents:
    sys.exit('cutthrough-hashes.json differs; refusing to overwrite')
path.write_text(contents)
print(f'cutthrough-hashes.json: {len(names)} transactions frozen')
