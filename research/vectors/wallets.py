"""Reproduce the synthetic wallet fixtures via the pinned Epic example only."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve()
pin = json.loads((here / 'epic-derivation-v1.json').read_text())['source']['epic_core_commit']
if subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip() != pin:
    sys.exit('wrong Epic revision')
if (here / 'mwid_vector.rs').read_bytes() != (root / 'keychain/examples/mwid_vector.rs').read_bytes():
    sys.exit('copy mwid_vector.rs into the isolated example directory first')
seeds = (here / 'wallets-seeds.json').read_text()
result = subprocess.check_output(
    ['cargo','run','--locked','--offline','--quiet','-p','epic_keychain','--example','mwid_vector','--','--wallets'],
    cwd=root, input=seeds, text=True)
cases = sorted(map(json.loads, result.splitlines()), key=lambda c: c['commitment_hex'])
if len(cases) != len(json.loads(seeds)) or len({c['root_secret_hex'] for c in cases}) != len(cases):
    sys.exit('missing or duplicate wallet')
public = []
for case in cases:
    item = {key: case[key] for key in ('commitment_hex','anchor_p_hex')}
    item['context_hex'] = hashlib.sha256(b'MWID:SYNTHETIC-SPEND:v1\0' + bytes.fromhex(item['commitment_hex'])).hexdigest()
    public.append(item)
for name, data in [('wallets.json', cases), ('wallets-public.json', public)]:
    path = here / name
    contents = json.dumps(data, sort_keys=True, indent=2) + '\n'
    if path.exists() and path.read_text() != contents:
        sys.exit(f'{name} differs; refusing to overwrite')
    if not path.exists():
        path.write_text(contents)
    print(f'{name}: {len(data)} cases')
