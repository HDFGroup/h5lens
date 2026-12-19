"""v2 object-header continuation framing against native libhdf5 files.

An OCHK is a 4-byte signature, the messages, then a 4-byte checksum.  Fixtures
are written by libhdf5 (through h5py); a small independent Python walk of the
same bytes supplies the expected message set, and the pickles' lookup
(msg_payload_offset_in_ohdr) and listing (oh_hdr.get_messages) are compared with
it.  The generator asserts its regime: at least two OCHK chunks.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import h5py
import numpy as np
from h5py import h5g, h5o, h5p

ATTR, CONT = 0x0C, 0x10


def u(b):
    return int.from_bytes(b, "little")


def walk(d, addr):
    """Independent walk. Returns (is_v2, crt, [(type, payload_off, crt_idx)], [(ochk_off, size)])."""
    msgs, chunks = [], []
    if d[addr:addr + 4] == b"OHDR":
        flags = d[addr + 5]
        crt = bool(flags & 4)
        cur = addr + 6 + (16 if flags & 32 else 0) + (4 if flags & 16 else 0)
        w = 1 << (flags & 3)
        todo = [(cur + w, u(d[cur:cur + w]), False)]
        pre = 6 if crt else 4
        while todo:
            off, size, framed = todo.pop(0)
            if framed:
                chunks.append((off, size))
                off, size = off + 4, size - 8
            p = off
            while p + pre <= off + size:
                t, sz = d[p], u(d[p + 1:p + 3])
                msgs.append((t, p + pre, u(d[p + 4:p + 6]) if crt else None))
                if t == CONT:
                    todo.append((u(d[p + pre:p + pre + 8]), u(d[p + pre + 8:p + pre + 16]), True))
                p += pre + sz
        return True, crt, msgs, chunks
    nchunk = u(d[addr + 8:addr + 12])
    todo = [(addr + 16, nchunk)]
    while todo:
        off, size = todo.pop(0)
        p = off
        while p + 8 <= off + size:
            t, sz = u(d[p:p + 2]), u(d[p + 2:p + 4])
            msgs.append((t, p + 8, None))
            if t == CONT:
                todo.append((u(d[p + 8:p + 16]), u(d[p + 16:p + 24])))
            p += 8 + sz
    return False, False, msgs, chunks


def make(path, crt, v2):
    kw = dict(libver="latest") if v2 else {}
    with h5py.File(path, "w", **kw) as f:
        gcpl = h5p.create(h5p.GROUP_CREATE)
        gcpl.set_obj_track_times(False)
        if v2:
            gcpl.set_attr_phase_change(255, 128)
        if crt:
            gcpl.set_attr_creation_order(h5p.CRT_ORDER_TRACKED)
        g = h5py.Group(h5g.create(f.id, b"g", gcpl=gcpl))
        for i in range(12):
            g.attrs["attr%02d" % i] = np.arange(40)
            f.create_dataset("pad%d" % i, data=np.arange(64))  # force new chunks
        addr = h5o.get_info(g.id).addr
    d = Path(path).read_bytes()
    is_v2, tracked, msgs, chunks = walk(d, addr)
    assert is_v2 == v2 and tracked == crt, (is_v2, tracked)
    if v2:
        assert len(chunks) >= 2, "regime: need at least two OCHK chunks, got %d" % len(chunks)
        assert all(d[o:o + 4] == b"OCHK" for o, _ in chunks)
    else:
        assert sum(1 for m in msgs if m[0] == CONT) >= 1, "regime: v1 needs a continuation"
    return addr, d, msgs, chunks


def phantom_witness(d, msgs, chunks):
    """(chunk, type) such that a walk that leaves the checksum inside the message
    area would read a message of that type at the checksum, and no real one has it."""
    real = {m[0] for m in msgs}
    for off, size in chunks:
        t = d[off + size - 4]
        if t not in real:
            # reachable only if the real messages end exactly at the checksum
            p, end = off + 4, off + size
            while p + 4 <= end - 4 and p + 4 + u(d[p + 1:p + 3]) <= end - 4:
                p += 4 + u(d[p + 1:p + 3])
            if p == end - 4:
                return off, t
    return None


def poke_run(poke, root, script):
    env = dict(os.environ, POKE_LOAD_PATH=str(root / "pickles"))
    with tempfile.NamedTemporaryFile("w", suffix=".pk", delete=False) as s:
        s.write(script)
    try:
        r = subprocess.run([poke, "--quiet", "-L", s.name], capture_output=True,
                           text=True, timeout=120, env=env)
    finally:
        os.unlink(s.name)
    return r.stdout + r.stderr


HEAD = 'load "common.pk"; load "ohdr_msgs.pk"; set_global_sizeof_offsets(8UB); set_global_sizeof_lengths(8UB);\nvar ios = open("%s");\n'


def listing(poke, root, path, addr):
    out = poke_run(poke, root, HEAD % path + """
try { var oh = oh_hdr @ ios : %d#B; oh.get_messages(); printf("DONE\\n"); }
catch (Exception e) { printf("REJECTED\\n"); }
""" % addr)
    return out


def lookups(poke, root, path, addr, probes):
    body = "".join('printf("LOOKUP %%u64d\\n", msg_payload_offset_in_ohdr(%d#B, %dUB, %dUH, %d) / 1#B);\n'
                   % (addr, t, i, ui) for t, i, ui in probes)
    out = poke_run(poke, root, HEAD % path + body)
    return [int(x) for x in re.findall(r"LOOKUP (\d+)", out)], out


def main(poke):
    root = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for crt in (False, True):
            path = str(td / ("v2_crt%d.h5" % crt))
            addr, d, msgs, chunks = make(path, crt, True)
            true_types = sorted(m[0] for m in msgs)
            out = listing(poke, root, path, addr)
            listed = sorted(int(x) for x in re.findall(r"msg_type=(\d+)UB", out))
            assert "DONE" in out, out[-500:]
            # get_all_messages stops one prefix early (strict <), so a trailing
            # zero-length NIL gap message may be absent; every other one must match.
            strip = lambda l: [x for x in l if x != 0]
            assert strip(listed) == strip(true_types), (crt, strip(listed), strip(true_types))
            assert "Continuation signature verified" in out
            # Lookup sees the same attribute messages as listing.
            attrs = [m for m in msgs if m[0] == ATTR]
            assert len(attrs) == 12
            if crt:
                offs, o = lookups(poke, root, path, addr,
                                  [(ATTR, m[2], 1) for m in attrs])
                assert offs == [m[1] for m in attrs], (offs, [m[1] for m in attrs], o[-300:])
            offs, o = lookups(poke, root, path, addr, [(ATTR, 0, 0)])
            assert offs == [attrs[0][1]], (offs, attrs[0][1])
            # No phantom message at the checksum bytes of an OCHK.
            # (Only without creation order: its 6-byte prefix cannot fit in the
            # 4 checksum bytes, so the old walk could not read one there.)
            if not crt:
                w = phantom_witness(d, msgs, chunks)
                assert w is not None, "regime: no checksum-aliasing witness for this fixture"
                offs, o = lookups(poke, root, path, addr, [(w[1], 0, 0)])
                assert offs == [2 ** 64 - 1], ("phantom message", offs, o[-300:])

            # Corrupted OCHK checksum: listing rejects, lookup refuses to resolve.
            for which, pos in (("OCHK", chunks[-1][0] + chunks[-1][1] - 1), ("OHDR", None)):
                bad = bytearray(d)
                if pos is None:
                    flags = d[addr + 5]
                    cur = addr + 6 + (16 if flags & 32 else 0) + (4 if flags & 16 else 0)
                    w_ = 1 << (flags & 3)
                    pos = cur + w_ + u(d[cur:cur + w_]) + 3
                bad[pos] ^= 1
                bp = str(td / ("bad_%s_crt%d.h5" % (which, crt)))
                Path(bp).write_bytes(bytes(bad))
                out = listing(poke, root, bp, addr)
                assert "REJECTED" in out and "DONE" not in out, (which, out[-300:])
                # Corrupting the last OCHK: lookup of a type in it must not resolve.
                if which == "OCHK":
                    last = [m for m in msgs if m[1] > chunks[-1][0]]
                    t = last[0][0] if last[0][0] != CONT else ATTR
                    offs, o = lookups(poke, root, bp, addr, [(ATTR, 0, 0)] if False else [(t, 0, 0)])
                    first = [m for m in msgs if m[0] == t][0][1]
                    if first > chunks[-1][0]:
                        assert offs == [2 ** 64 - 1], (offs, o[-300:])
                else:
                    offs, o = lookups(poke, root, bp, addr, [(ATTR, 0, 0)])
                    assert offs == [2 ** 64 - 1], (offs, o[-300:])

        # v1 control: continuations without framing; behaviour unchanged.
        path = str(td / "v1.h5")
        addr, d, msgs, chunks = make(path, False, False)
        out = listing(poke, root, path, addr)
        assert "DONE" in out, out[-500:]
        listed = sorted(int(x) for x in re.findall(r"msg_type=(\d+)UH", out))
        assert [x for x in listed if x] == sorted(m[0] for m in msgs if m[0]), (listed,)
        attrs = [m for m in msgs if m[0] == ATTR]
        offs, o = lookups(poke, root, path, addr, [(ATTR, 0, 0)])
        assert offs == [attrs[0][1]], (offs, attrs[0][1], o[-300:])
    print("OK")


if __name__ == "__main__":
    main(sys.argv[1])
