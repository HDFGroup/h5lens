#!/usr/bin/env python3
# Copyright (C) 2026 The HDF Group.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

"""Legacy symbol-table-entry layout when the offset and length sizes differ.

A symbol table entry is L (name offset) + O (object header address) + 4 (cache
type) + 4 (reserved) + 16 (scratch pad) bytes.  A reader that assumes L == O
uses a stride of 2*O + 24 and reads every field of every entry after the first
from the wrong place.  Real files written with (O, L) = (4, 8) and (8, 4) hold
three hard links and one soft link, so entries 1..3 sit at offsets a wrong
stride misses; the checks below fail loudly on such a reader:

  * the intact file must be accepted (a wrong stride reads garbage names);
  * a soft-link value offset patched out of range in entry 3 must be reported
    at exactly that entry's scratch pad (l + o + 8 into the entry);
  * an unknown cache type patched into entry 1 must be reported at exactly
    that entry.
"""

import json
import os
import struct
import subprocess
import sys
import tempfile

import h5py
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
H5POLICY = os.path.join(HERE, "..", "tools", "h5policy")


def make(path, o, l):
    fcpl = h5py.h5p.create(h5py.h5p.FILE_CREATE)
    fcpl.set_sizes(o, l)
    fapl = h5py.h5p.create(h5py.h5p.FILE_ACCESS)
    fapl.set_libver_bounds(h5py.h5f.LIBVER_EARLIEST, h5py.h5f.LIBVER_LATEST)
    fid = h5py.h5f.create(path.encode(), h5py.h5f.ACC_TRUNC, fcpl=fcpl, fapl=fapl)
    with h5py.File(fid) as h:
        for name in ("a", "b", "c"):
            h.create_dataset(name, data=np.arange(3, dtype="i4"))
        h["soft"] = h5py.SoftLink("/a")


def analyse(path):
    proc = subprocess.run([H5POLICY, "--profile", "untrusted-strict", "--json", path],
                          capture_output=True, text=True)
    return proc.returncode, json.loads(proc.stdout)


def main():
    failures = 0

    def check(name, cond, detail=""):
        nonlocal failures
        print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  {detail}"))
        failures += 0 if cond else 1

    with tempfile.TemporaryDirectory(prefix="h5policy-snod-") as tmp:
        for o, l in ((4, 8), (8, 4)):
            tag = f"o{o}_l{l}"
            path = os.path.join(tmp, tag + ".h5")
            make(path, o, l)
            with open(path, "rb") as fh:
                raw = bytearray(fh.read())
            check(f"{tag}: superblock widths", (raw[13], raw[14]) == (o, l))
            snod = raw.find(b"SNOD")
            check(f"{tag}: has SNOD with 4 entries",
                  snod >= 0 and int.from_bytes(raw[snod + 6:snod + 8], "little") == 4)
            if snod < 0:
                continue
            stride = l + o + 24
            soft_entry = snod + 8 + 3 * stride
            cache_at = lambda e: e + l + o
            check(f"{tag}: entry 3 is the soft link",
                  int.from_bytes(raw[cache_at(soft_entry):cache_at(soft_entry) + 4],
                                 "little") == 2)
            with h5py.File(path, "r") as h:
                check(f"{tag}: libhdf5 sees all links",
                      sorted(h.keys()) == ["a", "b", "c", "soft"])

            rc, rep = analyse(path)
            check(f"{tag}: intact file accepted",
                  rc == 0 and rep["decision"] == "accept",
                  f"rc={rc} " + json.dumps(rep["findings"])[:300])

            bad = bytearray(raw)
            lval = soft_entry + l + o + 8
            struct.pack_into("<I", bad, lval, 0x7FFF)
            p2 = os.path.join(tmp, tag + "_lval.h5")
            with open(p2, "wb") as fh:
                fh.write(bad)
            rc, rep = analyse(p2)
            hits = [f for f in rep["findings"]
                    if f["code"] == "H5_CORRUPT_HEAP_OFFSET_OUT_OF_BOUNDS"
                    and f["offset"] == lval]
            check(f"{tag}: bad soft-link target offset found at entry 3",
                  rc == 2 and rep["decision"] == "reject_corrupt"
                  and len(hits) == 1,
                  f"rc={rc} " + json.dumps(rep["findings"])[:300])

            bad = bytearray(raw)
            ent1 = snod + 8 + stride
            struct.pack_into("<I", bad, cache_at(ent1), 0x10)
            p3 = os.path.join(tmp, tag + "_cache.h5")
            with open(p3, "wb") as fh:
                fh.write(bad)
            rc, rep = analyse(p3)
            hits = [f for f in rep["findings"]
                    if f["code"] == "H5_CORRUPT_SYMBOL_TABLE_CACHE_TYPE"
                    and f["offset"] == ent1]
            check(f"{tag}: bad cache type found at entry 1",
                  rc == 2 and rep["decision"] == "reject_corrupt"
                  and len(hits) == 1,
                  f"rc={rc} " + json.dumps(rep["findings"])[:300])
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
