"""Compare the format printers with the native HDF5 chunk inventory."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import h5py


PAGE = 1024
UNDEF = (1 << 64) - 1
H5POLICY = Path(__file__).resolve().parents[2] / 'h5policy' / 'tools' / 'h5policy'


def run_policy(poke, path, extra_args=(), expect_rc=0, expect_decision='accept',
               expect_bad_checksum_offsets=None):
    # The wrapper starts whichever poke is first on PATH, so put the one under test first.
    env = dict(os.environ, PATH=str(Path(poke).resolve().parent) + os.pathsep + os.environ.get('PATH', ''))
    # Multi-page EA files exceed the default 20 s untrusted-strict walk deadline
    # under GNU poke; lift only the wall-clock limit, keeping the strict profile.
    cmd = [str(H5POLICY), '--profile', 'untrusted-strict', '--max-walk-seconds', '90',
           *extra_args, str(path)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=env)
    report = json.loads(r.stdout)
    assert r.returncode == expect_rc and report['decision'] == expect_decision, \
        (r.returncode, report.get('decision'), report.get('findings'))
    if expect_bad_checksum_offsets is None:
        assert report['findings'] == [], report['findings']
    else:
        got = {f['offset'] for f in report['findings']
               if f.get('code') == 'H5_CORRUPT_BAD_CHECKSUM'}
        assert got == set(expect_bad_checksum_offsets), (got, expect_bad_checksum_offsets, report['findings'])


def corrupt_ea_live_pages(src_path, dst_path, target_pages, elmt_size=8):
    """Flip one checksum bit in each live EA page named by {block_off: page_idx}.

    Returns the exact file offsets of the corrupted pages so h5policy can be
    checked for visiting those specific pages rather than skipping them.
    """
    raw = bytearray(src_path.read_bytes())
    page_body = PAGE * elmt_size
    page_size = page_body + 4
    prefix_size = 6 + 8 + 4 + 4  # sig + ver + client + hdr_addr(8) + block_off(4) + chksum(4)
    offsets = {}
    pos = raw.find(b'EADB')
    while pos >= 0:
        block_off = int.from_bytes(raw[pos + 14:pos + 18], 'little')
        if block_off in target_pages:
            page_off = pos + prefix_size + target_pages[block_off] * page_size
            raw[page_off + page_body] ^= 1
            offsets[block_off] = page_off
        pos = raw.find(b'EADB', pos + 1)
    assert set(offsets) == set(target_pages), (offsets, target_pages)
    dst_path.write_bytes(raw)
    return list(offsets.values())


def page_rows(text, filtered):
    if filtered:
        return re.findall(r'elements\[(\d+)\]: addr=(\d+) chunk_size_raw=(.*?) filter_mask=', text)
    return [(slot, addr, '4096') for slot, addr in re.findall(r'elements\[(\d+)\]: addr=(\d+)$', text, re.M)]


def parse_ea_blocks(out, filtered):
    """Return {block_off: (skipped pages, {printed page: rows})} for every ea_dblock."""
    blocks = {}
    for sec in re.split(r'^--- ea_dblock ', out, flags=re.M)[1:]:
        off = int(re.search(r'block_off=(\d+)', sec)[1])
        assert off not in blocks, off
        skipped, printed = [], {}
        parts = re.split(r'^--- (?:ea_dblk_page (\d+)|page (\d+) uninitialized, skipped[^\n]*) ---\n',
                         sec, flags=re.M)
        # parts: head, printed-id, skipped-id, body, ...
        for n in range(1, len(parts), 3):
            if parts[n + 1] is not None:
                skipped.append(int(parts[n + 1]))
            else:
                assert int(parts[n]) not in printed
                printed[int(parts[n])] = page_rows(parts[n + 2], filtered)
        blocks[off] = (skipped, printed)
    return blocks


def build_fixture(directory, name, kind, count, indices, filtered=True):
    path = directory / f'{name}.h5'
    with h5py.File(path, 'w', libver='latest') as f:
        # 4096-byte chunks clear untrusted-strict's small-chunk heuristic;
        # shuffle keeps filtered chunk records sized without gzip's warning.
        ds = f.create_dataset('data', (count,), maxshape=(None if kind == 'ea' else count,),
                              chunks=(1,), dtype='S4096', shuffle=filtered)
        for i in indices:
            ds[i] = str(i).encode()
        f.flush()
        chunks = [ds.id.get_chunk_info(n) for n in range(ds.id.get_num_chunks())]
        expected = [(c.chunk_offset[0], c.byte_offset, c.size) for c in chunks]
    return path, expected


def check_printer(directory, poke, name, kind, path, expected, expect_blocks=None,
                  filtered=True, expect_bitmap_prefix=None):
    data = path.read_bytes()
    signature = kind.upper().encode() + b'HD'
    assert data.count(signature) == 1
    script = directory / f'{name}.pk'
    script.write_text(f'''load "common.pk"; load "{kind[0]}array.pk";
set_global_sizeof_offsets(8UB); set_global_sizeof_lengths(8UB);
var ios = open("{path.name}"); print_{kind}({data.index(signature)}#B);
''')
    out = subprocess.check_output([poke, '--quiet', '-L', str(script)], cwd=directory, text=True)
    if expect_bitmap_prefix is not None:
        m = re.search(r'page_init_flags=\[(.*?)\]', out)
        assert m, out
        got = [int(x, 0) for x in re.findall(r'(0x[\da-fA-F]+|\d+)(?:UB)?', m[1])]
        assert got[:len(expect_bitmap_prefix)] == expect_bitmap_prefix, got[:8]
    actual = []
    if kind == 'fa':
        holes = re.findall(r'^--- page (\d+) uninitialized, skipped', out, re.M)
        assert list(map(int, holes)) == list(range(8)), holes
        pages = re.findall(r'^--- fa_dblk_page (\d+) ---', out, re.M)
        assert pages == ['8'], pages
        rows = page_rows(out.split('fa_dblk_page {\n')[1], filtered)
        assert [int(slot) for slot, _, _ in rows] == list(range(3)), rows
        for slot, addr, size in rows:
            if int(addr) == UNDEF:
                continue  # An initialized page can contain absent chunks.
            # Fixed-array printer displays the little-endian byte array.
            size = int.from_bytes(bytes(int(x, 0) for x in re.findall(r'(0x[\da-fA-F]+|\d+)(?:UB)?', size)), 'little')
            actual.append((PAGE * 8 + int(slot), int(addr), size))
    else:
        blocks = parse_ea_blocks(out, filtered)
        assert {k: (v[0], sorted(v[1])) for k, v in blocks.items()} == expect_blocks, blocks
        # The EA data-block offset is relative to the end of the index block's
        # inline elements. Use both printed fields rather than the written index.
        base = int(re.search(r'idx_blk_elmts=(\d+)', out)[1])
        for off, (_, printed) in blocks.items():
            for pg, rows in printed.items():
                assert [int(slot) for slot, _, _ in rows] == list(range(PAGE)), (off, pg, len(rows))
                for slot, addr, size in rows:
                    if int(addr) != UNDEF:
                        actual.append((base + off + PAGE * pg + int(slot), int(addr), int(size)))
    assert sorted(actual) == sorted(expected), (actual, expected)


if __name__ == '__main__':
    poke = sys.argv[1]
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        cases = [
            ('fa', 'fa', 8195, [8192, 8194], None, True, None),
            # Single paged filtered EADB: index 151050 is block_off 149488 + 4 inline.
            ('ea', 'ea', 151052, [151050, 151051], {149488: ([0], [1])}, True, None),
            # Super block 13: start 131060, 2048 elements and 2 pages per block.
            # Block 1 page 1 is bit 3 (0x10, byte 0); block 4 page 0 is bit 8 (0x80, byte 1).
            ('ea_sb13', 'ea', 140000, [134132, 139252],
             {133104: ([0], [1]), 139248: ([1], [0])}, False, [0x10, 0x80]),
            # Super block 15: start 524276, 4096 elements and 4 pages per block.
            # Block 1 page 2 is bit 6 (0x02, byte 0).
            ('ea_sb15', 'ea', 531000, [530420],
             {528368: ([0, 1, 3], [2])}, False, [0x02]),
        ]
        built = []
        for name, kind, count, indices, expect_blocks, filtered, expect_bitmap in cases:
            path, expected = build_fixture(d, name, kind, count, indices, filtered)
            built.append((name, kind, path, expected, expect_blocks, filtered, expect_bitmap))
        # Prove h5policy actually visits both packed-bitmap pages of ea_sb13
        # (block 1 page 1 and block 4 page 0) rather than silently skipping them.
        sb13_path = next(p for n, _, p, *_ in built if n == 'ea_sb13')
        sb13_corrupt = d / 'ea_sb13_bad_pages.h5'
        sb13_bad_offs = corrupt_ea_live_pages(sb13_path, sb13_corrupt,
                                              {133104: 1, 139248: 0})
        with ThreadPoolExecutor(max_workers=min(2 * len(built) + 1, os.cpu_count() or 1)) as pool:
            # Submit the slower filtered EA tasks first so they overlap cleanly
            # with the faster unfiltered and FA checks.
            order = sorted(built, key=lambda b: (b[1] != 'ea', not b[5]))
            futs = []
            for name, kind, path, expected, expect_blocks, filtered, expect_bitmap in order:
                futs.append(pool.submit(check_printer, d, poke, name, kind, path, expected,
                                        expect_blocks, filtered, expect_bitmap))
                futs.append(pool.submit(run_policy, poke, path))
            futs.append(pool.submit(run_policy, poke, sb13_corrupt,
                                    ('--continue-after-rejection',), 2, 'reject_corrupt',
                                    sb13_bad_offs))
            for fut in futs:
                fut.result()
