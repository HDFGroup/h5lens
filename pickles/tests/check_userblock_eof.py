#!/usr/bin/env python3
"""Check end-of-file and root addresses when an HDF5 user block moves.

Two layers are exercised on the same h5py-built images: the shared pickles are
probed directly, then the real h5policy command is run on the files.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import h5py

PICKLES = Path(__file__).resolve().parents[1]
H5POLICY = PICKLES.parent / "h5policy" / "tools" / "h5policy"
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


def run_policy(poke, path):
    # The wrapper starts whichever poke is first on PATH, so put the one under test first.
    env = dict(os.environ, PATH=str(Path(poke).resolve().parent) + os.pathsep + os.environ.get("PATH", ""))
    r = subprocess.run([str(H5POLICY), "--profile", "untrusted-strict", str(path)],
                       capture_output=True, text=True, timeout=90, env=env)
    try:
        report = json.loads(r.stdout)
    except json.JSONDecodeError:
        report = None
    return r, report


def libhdf5_opens(path):
    try:
        with h5py.File(path, "r") as f:
            return "g" in f
    except OSError:
        return False


def policy_cases(plain, created):
    """name: (image, decision, exit code, required finding codes, declared EOA, trailing bytes)."""
    junk = bytes(range(256)) * 2
    filled = junk + created[512:]
    n_plain, n_created = len(plain), len(created)
    mid = 512 + (n_created - 512) // 2
    cases = {
        # Normal files: the stored EOF is the file length, with and without a user block.
        "ordinary": (plain, "accept", 0, (), n_plain, 0),
        "created": (created, "accept", 0, (), n_created, 0),
        "created_filled": (filled, "accept", 0, (), n_created, 0),
        # Bytes after the stored EOF are not part of the address space and are not an error.
        "trailing_ordinary": (plain + TAIL, "accept", 0, (), n_plain, len(TAIL)),
        "trailing_created": (created + TAIL, "accept", 0, (), n_created, len(TAIL)),
        # The superblock moved relative to its stored base address.
        "prefix_added": (junk + plain, "accept", 0, (), n_plain + 512, 0),
        "prefix_removed": (created[512:] + TAIL, "accept", 0, (), n_created - 512, len(TAIL)),
        "truncated_relocated": (junk + plain[:-1], "reject_corrupt", 2, ("H5_CORRUPT_OFFSET_OUT_OF_FILE",), n_plain + 512, 0),
        # The file really is shorter than its stored EOF.
        "truncated_ordinary": (plain[:-40], "reject_corrupt", 2, ("H5_CORRUPT_OFFSET_OUT_OF_FILE",), n_plain, 0),
        "truncated_created": (created[:-40], "reject_corrupt", 2, ("H5_CORRUPT_OFFSET_OUT_OF_FILE",), n_created, 0),
        "truncated_by_one": (created[:-1], "reject_corrupt", 2, ("H5_CORRUPT_OFFSET_OUT_OF_FILE",), n_created, 0),
        "truncated_midway": (created[:mid], "reject_corrupt", 2, ("H5_CORRUPT_OFFSET_OUT_OF_FILE",), n_created, 0),
    }
    # The legacy superblock has no checksum. Change only its stored EOF
    # to the stored base, leaving no positive extent to relocate.
    if created[512 + 8] == 0:
        width = created[512 + 13]
        base = 512 + 24
        eof = base + 2 * width
        invalid = bytearray(created)
        invalid[eof:eof + width] = created[base:base + width]
        cases["invalid_extent"] = (invalid, "reject_corrupt", 2,
                                   ("H5_CORRUPT_OFFSET_OUT_OF_FILE",), None, None)
    return cases


def check_policy(poke, d, libver, plain, created):
    bad = 0
    for name, (img, decision, code, required, eoa, trailing) in policy_cases(plain, created).items():
        p = d / f"policy_{libver}_{name}.h5"
        p.write_bytes(img)
        r, report = run_policy(poke, p)
        problems = []
        if report is None:
            problems.append(f"no JSON report (exit {r.returncode}): {r.stderr[-200:]!r}")
        else:
            geometry = report.get("geometry", {})
            codes = [f.get("code") for f in report.get("findings", [])]
            if report.get("decision") != decision or r.returncode != code:
                problems.append(f"decision {report.get('decision')} exit {r.returncode}, want {decision} {code}")
            if geometry.get("physical_bytes") != len(img):
                problems.append(f"physical_bytes {geometry.get('physical_bytes')} != {len(img)}")
            if eoa is None and geometry.get("effective_ceiling") != 0:
                problems.append("invalid extent must leave a zero walk ceiling")
            if "declared_eoa" not in geometry or geometry["declared_eoa"] != eoa:
                problems.append(f"declared_eoa {geometry.get('declared_eoa')} != {eoa}")
            if "trailing_bytes" not in geometry or geometry["trailing_bytes"] != trailing:
                problems.append(f"trailing_bytes {geometry.get('trailing_bytes')} != {trailing}")
            if decision == "accept" and codes:
                problems.append(f"unexpected findings {codes}")
            missing = [c for c in required if c not in codes]
            if missing:
                problems.append(f"missing findings {missing}, got {codes}")
        if name.startswith(("truncated",)) and libhdf5_opens(p):
            problems.append("libhdf5 opened a file the policy treats as truncated")
        if decision == "accept" and not libhdf5_opens(p):
            problems.append("libhdf5 could not open a normal file")
        print("FAIL" if problems else "PASS", libver, "policy", name, "; ".join(problems))
        bad += bool(problems)
    return bad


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
            bad += check_policy(poke, d, libver, plain, created)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
