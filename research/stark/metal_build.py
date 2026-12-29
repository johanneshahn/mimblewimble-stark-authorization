"""macOS workaround: type three ambiguous integer literals in a local source copy."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import urllib.request

base = Path(__file__).resolve().parent
manifest = base / 'host/Cargo.toml'
dest = base / 'host/target/metal-source/risc0-sys-1.5.1'
if not dest.exists():
    # Fetch separately so Cargo never resolves a different host lockfile on first run.
    cache = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo')) / 'registry/cache'
    source = next(cache.glob('*/risc0-sys-1.5.1.crate'), None)
    if source:
        data = source.read_bytes()
    else:
        with urllib.request.urlopen('https://static.crates.io/crates/risc0-sys/risc0-sys-1.5.1.crate', timeout=60) as response:
            data = response.read()
    if hashlib.sha256(data).hexdigest() != '5adc13370a09ba9432afcbe69719975eb52029bf2e4b45242b7a7fceffd1f0f4':
        raise SystemExit('unexpected risc0-sys archive')
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(dest.parent, filter='data')
shader = dest / 'kernels/zkp/metal/poseidon2.metal'
text = shader.read_text()
updated = text
for lhs in ['cells[0]', 'tmp_sums[i]', 'cells[i]']:
    updated = updated.replace(f'{lhs} = 0;', f'{lhs} = Fp(0u);')
    if updated.count(f'{lhs} = Fp(0u);') != 1:
        raise SystemExit('unexpected Metal shader source')
if updated != text:
    shader.write_text(updated)
sys.exit(subprocess.call(['cargo', '--config', f'patch.crates-io.risc0-sys.path="{dest}"',
                          sys.argv[1], '--manifest-path', str(manifest), *sys.argv[2:]]))
