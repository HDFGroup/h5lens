"""Compare the format printers with the native HDF5 chunk inventory."""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import h5py


def exercise(directory, kind, count, indices):
    path = directory / f'{kind}.h5'
    with h5py.File(path, 'w', libver='latest') as f:
        ds = f.create_dataset('data', (count,), maxshape=(None if kind == 'ea' else count,),
                              chunks=(1,), dtype='i4', compression='gzip')
        for i in indices:
            ds[i] = i
        f.flush()
        chunks = [ds.id.get_chunk_info(n) for n in range(ds.id.get_num_chunks())]
        expected = [(c.chunk_offset[0], c.byte_offset, c.size) for c in chunks]
    data = path.read_bytes()
    signature = kind.upper().encode() + b'HD'
    assert data.count(signature) == 1
    script = directory / 'walk.pk'
    script.write_text(f'''load "common.pk"; load "{kind[0]}array.pk";
set_global_sizeof_offsets(8UB); set_global_sizeof_lengths(8UB);
var ios = open("{path.name}"); print_{kind}({data.index(signature)}#B);
''')
    out = subprocess.check_output([sys.argv[1], '--quiet', '-L', str(script)], cwd=directory, text=True)
    holes = re.findall(r'^--- page (\d+) uninitialized, skipped', out, re.M)
    assert list(map(int, holes)) == (list(range(8)) if kind == 'fa' else [0]), holes
    pages = re.findall(rf'^--- {kind}_dblk_page (\d+) ---', out, re.M)
    assert pages == (['8'] if kind == 'fa' else ['1']), pages
    page_text = out.split(f'{kind}_dblk_page {{\n')[1]
    rows = re.findall(r'elements\[(\d+)\]: addr=(\d+) chunk_size_raw=(.*?) filter_mask=', page_text)
    assert len(rows) == (3 if kind == 'fa' else 1024), len(rows)
    # The EA data-block offset is relative to the end of the index block's
    # inline elements. Use both printed fields rather than the written index.
    base = 0 if kind == 'fa' else (int(re.findall(r'block_off=(\d+)', out)[-1])
                                  + int(re.search(r'idx_blk_elmts=(\d+)', out)[1]))
    actual = []
    for slot, addr, size in rows:
        if int(addr) == (1 << 64) - 1:
            continue  # An initialized page can contain absent chunks.
        if kind == 'fa':  # Fixed-array printer displays the little-endian byte array.
            size = int.from_bytes(bytes(int(x, 0) for x in re.findall(r'(0x[\da-fA-F]+|\d+)(?:UB)?', size)), 'little')
        actual.append((base + 1024 * int(pages[0]) + int(slot), int(addr), int(size)))
    assert sorted(actual) == sorted(expected), (actual, expected)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp), 'fa', 8195, [8192, 8194])
        exercise(Path(tmp), 'ea', 151052, [151050, 151051])
