"""Fractal heap header, indirect block and direct block checksums.

A dense-link group with enough links to need an indirect block is written by
the installed libhdf5.  The generator asserts its regime (an FHIB present and
the checksum-direct-blocks flag set), and each of the three blocks is damaged
by one byte in turn.  Also checks the non-checksummed and unavailable-block
verdicts, which must never read as "matches".
"""
import os
import re
import subprocess
import struct
import sys
import tempfile
from pathlib import Path

import h5py

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "unit_fheap_checksums.pk"
NOT_CHECKED, MATCH, MISMATCH = 0, 1, 2


def write_heap(path):
    with h5py.File(path, "w", libver="latest") as f:
        g = f.create_group("g")
        for i in range(3000):
            g["link_%05d_xxxxxxxxxxxxxxxxxxxxxxxx" % i] = h5py.SoftLink("/target/%d" % i)


def u(raw, off, n):
    return int.from_bytes(raw[off:off + n], "little")


def write_small_heap(path):
    with h5py.File(path, "w", libver="latest") as f:
        g = f.create_group("g")
        for i in range(12):
            g["l%d" % i] = h5py.SoftLink("/t")


def locate(raw, indirect=True):
    """Return the geometry of the one heap in the file, parsed independently of the pickles."""
    assert raw.count(b"FRHP") == 1
    hdr = raw.find(b"FRHP")
    filter_len, flags = u(raw, hdr + 7, 2), raw[hdr + 9]
    # regime: a checksummed heap with an indirect block, and no filters here
    assert flags & 2, "generator no longer produces checksummed direct blocks"
    assert filter_len == 0
    o = l = 8
    dt = hdr + 14 + 2 * o + 10 * l
    width, start, max_direct = u(raw, dt, 2), u(raw, dt + 2, l), u(raw, dt + 2 + l, l)
    bits = u(raw, dt + 2 + 2 * l, 2)
    root = u(raw, dt + 6 + 2 * l, o)
    nrows = u(raw, dt + 6 + 2 * l + o, 2)
    off_size = (bits + 7) // 8
    if not indirect:
        assert nrows == 0 and raw[root:root + 4] == b"FHDB", "expected a root direct block"
        return dict(hdr=hdr, iblock=0, dblock=root, nrows=0, width=width, start=start,
                    max_direct=max_direct, off_size=off_size, filter_len=filter_len,
                    flags=flags)
    assert nrows > 0 and raw[root:root + 4] == b"FHIB", "no indirect block in the heap"
    iblock = root
    dblock = u(raw, iblock + 5 + o + off_size, o)
    assert raw[dblock:dblock + 4] == b"FHDB"
    return dict(hdr=hdr, iblock=iblock, dblock=dblock, nrows=nrows, width=width,
                start=start, max_direct=max_direct, off_size=off_size,
                filter_len=filter_len, flags=flags)


def run(poke, raw, g):
    with tempfile.TemporaryDirectory() as d:
        Path(d, "heap.h5").write_bytes(raw)
        pre = (f"var heap_hdr={g['hdr']}UL; var heap_iblock={g['iblock']}UL; "
               f"var heap_dblock={g['dblock']}UL; var heap_nrows={g['nrows']}UL; "
               f"var heap_table_width={g['width']}UL; var heap_start={g['start']}UL; "
               f"var heap_max_direct={g['max_direct']}UL; var heap_off_size={g['off_size']}UL; "
               f"var heap_filter_len={g['filter_len']}UL; "
               f"var heap_dblock_size={g['start']}UL; "
               f"var heap_checksum_dblocks={1 if g['flags'] & 2 else 0}UB;")
        r = subprocess.run([poke, "--quiet", "-c", pre, "-L", str(SCRIPT)], cwd=d,
                           capture_output=True, text=True, timeout=120, check=True)
    return {k: int(v) for k, v in re.findall(r"^(\w+)=(\d+)$", r.stdout, re.M)}


def main(poke):
    with tempfile.TemporaryDirectory() as d:
        src = Path(d, "src.h5")
        write_heap(src)
        raw = src.read_bytes()
    g = locate(raw)

    clean = run(poke, raw, g)
    assert clean["status_hdr"] == clean["status_iblock"] == clean["status_dblock"] == MATCH, clean
    assert clean["map_hdr"] == clean["map_iblock"] == clean["map_dblock"] == 1, clean
    # No check ran is not a pass.
    assert clean["status_dblock_unflagged"] == NOT_CHECKED, clean
    assert clean["status_dblock_unavailable"] == NOT_CHECKED, clean
    assert clean["status_trailing_unavailable"] == NOT_CHECKED, clean
    assert clean["hdr_span"] == 14 + 16 + 80 + 8 + 16 + 8, clean
    # filter information (size L, mask 4, pipeline bytes) is inside the span
    assert clean["hdr_span_filtered"] == clean["hdr_span"] + 8 + 4 + 7, clean

    o = 8
    targets = {
        "hdr": g["hdr"] + 20,                                  # a length field inside the header
        "iblock": g["iblock"] + 5 + o + g["off_size"] + 1,     # a child address byte
        "dblock": g["dblock"] + 5 + o + g["off_size"] + 4 + 3,  # a data byte after the checksum
    }
    for name, pos in targets.items():
        bad = bytearray(raw)
        bad[pos] ^= 0x01
        got = run(poke, bytes(bad), g)
        for other in targets:
            want = MISMATCH if other == name else MATCH
            assert got[f"status_{'hdr' if other == 'hdr' else other}"] == want, (name, other, got)
            assert got[f"map_{other}"] == (0 if other == name else 1), (name, other, got)

    # A flipped byte in the dblock's own checksum field is also caught.
    bad = bytearray(raw)
    bad[g["dblock"] + 5 + o + g["off_size"]] ^= 0x80
    got = run(poke, bytes(bad), g)
    assert got["status_dblock"] == MISMATCH and got["map_dblock"] == 0, got

    # Ordinary heap: a root direct block and no indirect block.
    with tempfile.TemporaryDirectory() as d:
        src = Path(d, "small.h5")
        write_small_heap(src)
        raw = src.read_bytes()
    g = locate(raw, indirect=False)
    clean = run(poke, raw, g)
    assert clean["status_hdr"] == clean["status_dblock"] == MATCH, clean
    assert "status_iblock" not in clean, clean
    for name, pos in (("hdr", g["hdr"] + 20),
                      ("dblock", g["dblock"] + 5 + o + g["off_size"] + 4 + 3)):
        bad = bytearray(raw)
        bad[pos] ^= 0x01
        got = run(poke, bytes(bad), g)
        assert got[f"status_{name}"] == MISMATCH and got[f"map_{name}"] == 0, (name, got)
    print("PASS fheap checksums")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "poke")
