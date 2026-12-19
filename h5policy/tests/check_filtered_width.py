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

"""Filtered chunk-size field width, issue #120.

h5policy-gen-filtered-width writes (O, L) = (4, 8) files with libhdf5 and
asserts the regime (layout version, index type, filter, O != L).  Here every
file must be accepted, and a copy whose layout-message version byte is flipped
(v5 -> v4, v4 -> v5, object-header checksum repaired) must be rejected with
H5_CORRUPT_FILTERED_CHUNK_SIZE_WIDTH for each of the three chunk indexes: the
raw record width (8 in a v5 file, 2 in a v4 file) disagrees with the width the
flipped version implies.  The unfiltered control must stay accepted.  Needs an
h5cc for libhdf5 >= 2.0; skipped otherwise.
"""
import importlib.machinery, importlib.util, json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(HERE, "..", "tools")
CODE = "H5_CORRUPT_FILTERED_CHUNK_SIZE_WIDTH"


def load_gencorpus():
    loader = importlib.machinery.SourceFileLoader("gencorpus", os.path.join(TOOLS, "h5policy-gencorpus"))
    spec = importlib.util.spec_from_loader("gencorpus", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def analyse(path):
    p = subprocess.run([os.path.join(TOOLS, "h5policy"), "--profile", "untrusted-strict", "--json", path],
                       capture_output=True, text=True)
    return p.returncode, json.loads(p.stdout)


def flip_layout_version(raw, gc):
    i = -1
    while True:
        i = raw.find(b"OHDR", i + 1)
        assert i >= 0, "no layout message"
        if _flip_in(raw, i, gc):
            return


def _flip_in(raw, i, gc):
    flags = raw[i + 5]
    p = i + 6 + (16 if flags & 0x20 else 0) + (4 if flags & 0x10 else 0)
    szlen = 1 << (flags & 3)
    size = int.from_bytes(raw[p:p + szlen], "little"); p += szlen
    end = p + size
    while p + 4 <= end:
        t, sz = raw[p], int.from_bytes(raw[p + 1:p + 3], "little")
        p += 4 + (2 if flags & 4 else 0)
        if t == 8:
            assert raw[p] in (4, 5)
            raw[p] = 9 - raw[p]
            gc._fix_v2_ohdr_checksum(raw, i)
            return True
        p += sz
    return False


def main():
    if shutil.which("h5cc") is None:
        print("SKIP filtered width: no h5cc"); return 0
    cfg = subprocess.run(["h5cc", "-showconfig"], capture_output=True, text=True).stdout
    if "HDF5 Version: 2." not in cfg:
        print("SKIP filtered width: libhdf5 2.x required"); return 0
    gc = load_gencorpus()
    fails = 0

    def check(name, cond, detail=""):
        nonlocal fails
        print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  " + detail))
        fails += 0 if cond else 1

    with tempfile.TemporaryDirectory(prefix="h5policy-fw-") as tmp:
        r = subprocess.run([os.path.join(TOOLS, "h5policy-gen-filtered-width"), tmp],
                           capture_output=True, text=True)
        check("generator regime assertions", r.returncode == 0, r.stdout + r.stderr)
        if r.returncode:
            return 1
        sys.stdout.write(r.stdout)
        for name in sorted(os.listdir(tmp)):
            path = os.path.join(tmp, name)
            rc, rep = analyse(path)
            check(f"{name}: accepted", rc == 0 and rep["decision"] == "accept",
                  json.dumps(rep["findings"])[:300])
            if "unfiltered" in name:
                continue
            raw = bytearray(open(path, "rb").read())
            flip_layout_version(raw, gc)
            bad = os.path.join(tmp, "flipped_" + name)
            open(bad, "wb").write(raw)
            rc, rep = analyse(bad)
            hits = [f for f in rep["findings"] if f["code"] == CODE]
            check(f"{name}: wrong layout version rejected with {CODE}",
                  rc == 2 and len(hits) == 1, f"rc={rc} " + json.dumps(rep["findings"])[:300])
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
