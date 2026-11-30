#!/usr/bin/env python3
import struct, math
from pathlib import Path

SAMPLE = Path("ra2bench/gamemd.exe")

def rd_double(va):
    b = SAMPLE.read_bytes()[va - 0x7e1000 + 0x3e1000:va - 0x7e1000 + 0x3e1000 + 8]
    return struct.unpack("<d", b)[0]

C = {va: rd_double(va) for va in [
    0x7e1708, 0x7e1710, 0x7e1718, 0x7e1720, 0x7e1728,
    0x7e1730, 0x7e1738, 0x7e1740, 0x7e1768, 0x7e1770,
    0x7e17a0, 0x7e1798,
]}
assert C[0x7e1708] == 2.0
assert C[0x7e1710] == 256.0
assert C[0x7e1718] == 1.0
assert C[0x7e1720] == 45.0
assert C[0x7e1728] == 60.0
assert C[0x7e1730] == 90.0
assert C[0x7e1738] == 0.5
assert C[0x7e1740] == 0.00390625
assert C[0x7e1768] == 60.0
assert C[0x7e1770] == 0.017453292519943295
assert C[0x7e17a0] == 0.017453292519943295
assert C[0x7e1798] == 60.0

hyp = math.sqrt(C[0x7e1708] * C[0x7e1710] ** 2)
step = hyp / C[0x7e1798]
inv = C[0x7e1718] / step
rad45 = C[0x7e1770] * C[0x7e1720]
rad60 = C[0x7e1770] * C[0x7e1728]
rad90 = C[0x7e1770] * C[0x7e1730]

assert hyp == 362.03867196751236
assert step == 6.033977866125206
assert inv == 0.16572815184059705
assert rad45 == math.pi / 4 == 0.7853981633974483
assert rad60 == math.pi / 3 == 1.0471975511965976
assert rad90 == math.pi / 2 == 1.5707963267948966
assert struct.pack("<d", rad90).hex() == struct.pack("<d", math.pi / 2).hex() == "182d4454fb21f93f"
assert struct.pack("<d", rad45).hex() == struct.pack("<d", math.pi / 4).hex() == "182d4454fb21e93f"
assert struct.pack("<d", rad60).hex() == struct.pack("<d", math.pi / 3).hex() == "65732d3852c1f03f"

for name, value in {
    "0x87f550": hyp, "0x87f5a0": step, "0x87f588": inv,
    "0x87f580": rad45, "0x87f558": rad60, "0x87e8b0": rad90,
    "0x87f5c0": hyp, "0x87f648": step, "0x87f630": inv,
    "0x87f628": rad45, "0x87f5c8": rad60,
}.items():
    print(name, repr(value), struct.pack("<d", value).hex())
