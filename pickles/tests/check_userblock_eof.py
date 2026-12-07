#!/usr/bin/env python3
"""Check end-of-file and root addresses when an HDF5 user block moves."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

import h5py

PICKLES = Path(__file__).resolve().parents[1]
TAIL = b"\xa5" * 37
PROBE = r"""
load "common.pk";
load "superblock.pk";
var ios = open("%(path)s");
var at = locate_superblock(ios);
var sb = superblock @ ios : at#B;
var raw = sb.super.%(alt)s;
var undef = [255UB, 255UB, 255UB, 255UB, 255UB, 255UB, 255UB, 255UB];
var root = bytes_to_off(raw);
printf("at %%u64d\n", at);
printf("eof %%u64d\n", global_hdf5_declared_eof);
printf("root %%u64d\n", root / 1#B);
printf("sig %%u8d %%u8d %%u8d %%u8d\n", byte @ ios : root,
       byte @ ios : root + 1#B, byte @ ios : root + 2#B, byte @ ios : root + 3#B);
printf("undef_required %%i32d\n", hdf5_addr_in_declared_eof(undef, 0));
printf("undef_optional %%i32d\n", hdf5_addr_in_declared_eof(undef, 1));
"""


def make(path, libver, ub):
    kw = {"userblock_size": ub} if ub else {}
    with h5py.File(path, "w", libver=libver, **kw) as f:
        f.create_group("g")
    with h5py.File(path, "r") as f:
        addr = h5py.h5o.get_info(f["/"].id).addr
    return path.read_bytes(), addr


def run(poke, path, alt):
    script = path.with_suffix(".pk")
    script.write_text(PROBE % {"path": path, "alt": alt})
    r = subprocess.run([poke, "--quiet", "-L", str(script)], capture_output=True,
                       text=True, timeout=60, env=dict(os.environ, POKE_LOAD_PATH=str(PICKLES)))
    out = {}
    for line in r.stdout.splitlines():
        k, *v = line.split()
        out[k] = [int(x) for x in v]
    return out, r


def main(poke):
    bad = 0
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        for libver in ("earliest", "latest"):
            plain, a_plain = make(d / "p.h5", libver, 0)
            created, a_created = make(d / "c.h5", libver, 512)
            modern = libver == "latest"
            versions = (2, 3) if modern else (0, 1)
            if plain[8] not in versions or created[512 + 8] not in versions:
                raise AssertionError(f"{libver}: fixture is not in the expected superblock family")
            alt = "v2_v3.root_obj_addr_raw" if modern else "v0_v1.root_stab_ent.ohdr_addr_raw"
            junk = bytes(range(256)) * 2
            # name: (image, located offset, expected root address, payload end)
            cases = {
                "ordinary": (plain, 0, a_plain, len(plain)),
                "created": (created, 512, a_created, len(created)),
                "prefixed": (junk + plain, 512, a_plain, 512 + len(plain)),
                "removed": (created[512:], 0, a_created, len(created) - 512),
            }
            for name, (img, at, addr, end) in cases.items():
                p = d / f"{libver}_{name}.h5"
                p.write_bytes(img + TAIL)
                out, r = run(poke, p, alt)
                got = (out.get("at"), out.get("eof"), out.get("root"))
                want = ([at], [end], [at + addr])
                sig = out.get("sig", [])
                ver = bytes(sig) == b"OHDR" if modern else sig[:1] == [1]
                ok = (r.returncode == 0 and got == want and ver and out.get("undef_required") == [0]
                      and out.get("undef_optional") == [1])
                print(("PASS" if ok else "FAIL"), libver, name, got, "want", want, sig)
                if not ok:
                    bad += 1
                    print(r.stdout[-300:], r.stderr[-300:])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
