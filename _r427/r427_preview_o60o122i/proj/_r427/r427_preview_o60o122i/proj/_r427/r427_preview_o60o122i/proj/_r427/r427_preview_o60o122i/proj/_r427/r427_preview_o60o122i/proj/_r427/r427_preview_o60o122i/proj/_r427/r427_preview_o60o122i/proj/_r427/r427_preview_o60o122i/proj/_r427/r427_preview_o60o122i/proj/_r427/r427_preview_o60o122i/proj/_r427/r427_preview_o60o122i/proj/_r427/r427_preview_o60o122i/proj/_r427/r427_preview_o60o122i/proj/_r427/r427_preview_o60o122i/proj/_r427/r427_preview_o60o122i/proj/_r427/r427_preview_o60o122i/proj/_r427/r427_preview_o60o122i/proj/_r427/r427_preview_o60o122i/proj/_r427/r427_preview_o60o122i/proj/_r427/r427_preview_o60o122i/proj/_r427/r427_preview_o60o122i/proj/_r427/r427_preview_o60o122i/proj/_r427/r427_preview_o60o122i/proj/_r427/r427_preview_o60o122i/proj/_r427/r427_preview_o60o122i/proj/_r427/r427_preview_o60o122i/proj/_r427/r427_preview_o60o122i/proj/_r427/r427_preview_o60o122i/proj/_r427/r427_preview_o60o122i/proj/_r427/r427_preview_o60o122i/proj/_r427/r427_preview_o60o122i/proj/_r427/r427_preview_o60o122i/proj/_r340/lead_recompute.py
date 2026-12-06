from pathlib import Path
import hashlib, struct, re

root = Path("/home/t628/projects/ra2-campaign-forge")
tsv = root / "_r281_lead/insn.tsv"
data = (root / "ra2bench/gamemd.exe").read_bytes()

print("R340 LEAD RECOMPUTE")
print("TSV_SHA", hashlib.sha256(tsv.read_bytes()).hexdigest())
print("PE_SHA", hashlib.sha256(data).hexdigest())

targets = [0x7cd80f, 0x7cd83f, 0x7cd868, 0x7cf79c, 0x7d02be]
addrhits = {t: 0 for t in targets}
texthits = {t: 0 for t in targets}
branch = {0x7cf79c: 0, 0x7d02be: 0}
directcall = {0x7cd80f: 0, 0x7cd868: 0}
lines = bad = 0
with tsv.open("r", encoding="utf-8", errors="replace") as f:
    for ln, line in enumerate(f, 1):
        lines = ln
        p = line.rstrip("\n").split("\t")
        if len(p) < 3:
            bad += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            bad += 1
            continue
        if a in addrhits:
            addrhits[a] += 1
        txt = "\t".join(p[2:]).lower()
        for t in targets:
            if f"{t:x}" in txt:
                texthits[t] += 1
        if len(p) >= 4:
            nums = [int(x, 16) for x in re.findall(r"0x[0-9a-f]+", p[3].lower())]
            for t in branch:
                if t in nums:
                    branch[t] += 1
            if p[2] == "call" and p[1].startswith("e8") and len(p[1]) == 10:
                rel = int(p[1][2:], 16)
                if rel >= 0x80000000:
                    rel -= 0x100000000
                dest = (a + 5 + rel) & 0xffffffff
                if dest in directcall:
                    directcall[dest] += 1

print("LINES", lines, "BAD", bad)
print("ADDR_COL_HITS", {hex(k): v for k, v in addrhits.items()})
print("TEXT_OPERAND_HITS", {hex(k): v for k, v in texthits.items()})
print("TARGET_BRANCH_HITS", {hex(k): v for k, v in branch.items()})
print("DIRECT_E8_CALL_HITS", {hex(k): v for k, v in directcall.items()})
for t in targets:
    print("PE_LE32", hex(t), data.count(struct.pack("<I", t)))

def fo(va):
    return va - 0x400000

anchors = {
    0x7cd80e: "c3558bec",
    0x7cf799: "7501",
    0x7d02bd: "c3",
    0x7cf6c2: "ff1598127e00",
    0x7cf6ca: "a39c8bb700",
    0x401000: "5356578bf1ba00400000e8f16000008d",
}
for va, want in anchors.items():
    got = data[fo(va):fo(va) + len(want) // 2].hex()
    print("BYTES", hex(va), got)
    assert got == want, (hex(va), got, want)

assert lines == 1392706 and bad == 0
assert addrhits[0x7cd80f] == 1 and addrhits[0x7cd83f] == 1 and addrhits[0x7cd868] == 1
assert addrhits[0x7cf79c] == 1 and addrhits[0x7d02be] == 1
assert texthits[0x7cf79c] >= 1 and texthits[0x7d02be] == 0
assert branch[0x7cf79c] == 1 and branch[0x7d02be] == 0
assert directcall[0x7cd80f] == 0 and directcall[0x7cd868] == 0
for t in targets:
    assert data.count(struct.pack("<I", t)) == 0

peoff = struct.unpack_from("<I", data, 0x3c)[0]
imagebase = struct.unpack_from("<I", data, peoff + 24 + 28)[0]
aep = struct.unpack_from("<I", data, peoff + 24 + 16)[0]
print("PE_HEADER", hex(peoff), hex(imagebase), hex(aep), hex(imagebase + aep))
assert imagebase + aep == 0x7cd80f
assert data.count(struct.pack("<I", aep)) == 1
assert data[fo(imagebase + aep):fo(imagebase + aep) + 4].hex() == "558bec6a"
print("ALL_LEAD_ASSERTIONS_PASS")
