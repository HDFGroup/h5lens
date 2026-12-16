"""Replay selected metadata extents from gen_bt2_geometry.c, not a whole HDF5 file.

The bytes, including the checksums, are from the native writer. Keep them at
native offsets so that traversing a decoded child address exercises the mapper.
No private HDF5 build is needed to run the regression.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

# (file offset, bytes through the checksum). The leaf records are consecutive
# native uint64 keys; spell the ranges out rather than repeating zeroes.
def leaf(keys, checksum):
    return b"BTLF\0\0" + b"".join(k.to_bytes(8, "little") for k in keys) + bytes.fromhex(checksum)


extents = {
    195: bytes.fromhex("42544844000010080000080001000a04f90800000000000001002000000000000000be9b542e"),
    2297: bytes.fromhex("4254494e00000c00000000000000e9000000000000000c000911000000000000130027d79ea8"),
    233: leaf(range(12), "feb6e759"),
    4361: leaf(range(13, 32), "7bb50c85"),
    6425: bytes.fromhex("42544844000080000000080003004114bf210000000000000100aa00000000000000fca25d21"),
    8639: bytes.fromhex("4254494e00004f00000000000000bf1b000000000000014f003f22000000000000025a00450a12ab"),
    7103: bytes.fromhex("4254494e00002700000000000000bf1900000000000003273f1c00000000000003270b0d68da"),
    6591: bytes.fromhex("4254494e0000090000000000000013000000000000001d000000000000003f19000000000000093f1a00000000000009bf1a000000000000093f1b000000000000095a57fd07"),
    6463: leaf(range(9), "758d5640"),
    9791: bytes.fromhex("42544844000080000000080000004114ffffffffffffffff000000000000000000004a7a6c52"),
}

if __name__ == "__main__":
    script = Path(__file__).resolve().with_name("unit_bt2_geometry.pk")
    with tempfile.TemporaryDirectory() as directory:
        with (Path(directory) / "nodes.bin").open("wb") as out:
            for address, data in extents.items():
                out.seek(address)
                out.write(data)
        subprocess.run([sys.argv[1], "--quiet", "-L", str(script)], cwd=directory, check=True)
