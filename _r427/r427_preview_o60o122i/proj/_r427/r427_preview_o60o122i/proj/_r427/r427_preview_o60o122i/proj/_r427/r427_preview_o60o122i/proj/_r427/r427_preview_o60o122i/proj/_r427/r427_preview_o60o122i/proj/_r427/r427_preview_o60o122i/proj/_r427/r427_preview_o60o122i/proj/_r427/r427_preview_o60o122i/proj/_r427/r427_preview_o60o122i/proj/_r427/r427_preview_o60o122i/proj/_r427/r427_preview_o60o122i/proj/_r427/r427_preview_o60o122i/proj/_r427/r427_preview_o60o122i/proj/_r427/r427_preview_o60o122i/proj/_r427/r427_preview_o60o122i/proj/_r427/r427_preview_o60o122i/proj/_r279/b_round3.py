#!/usr/bin/env python3
# R279-B round 3: jump table decode via PE raw bytes, control-flow order,
# caller of loader 0x52d9a0, slot5 tail behavior, and gate2 writer function IDs.
import pefile, hashlib, re, struct

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
INSN = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"

# --- Resolve RVA->file offset ---
pe = pefile.PE(EXE, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
print("=== PE ===")
print("ImageBase=0x%x" % IMAGE_BASE)

def va_to_off(va):
    rva = va - IMAGE_BASE
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    raise ValueError("no section for 0x%x rva=0x%x" % (va, rva))

# --- Jump table at VA 0x52eb58, 19 entries (esi max 0x12 => idx 0..18) ---
JT_VA = 0x52eb58
off = va_to_off(JT_VA)
raw = pe.__data__[off:off + 19*4]
entries = list(struct.unpack("<19I", raw))
print("\n=== JUMP TABLE @0x%x off=0x%x sha256=%s ===" % (JT_VA, off, hashlib.sha256(raw).hexdigest()))
for i, e in enumerate(entries):
    print("idx=%2d case_esi=%2d -> 0x%08x%s" % (i, i-1, e, " <== BIT1_SET BRANCH" if e == 0x52dce8 else ""))

# --- Stream insn.tsv once: collect needed windows & all direct calls to loader/gate2 funcs ---
WINDOWS = [
    (0x473c50, 0x473e60, "SLOT5_FULL", 400),
    (0x48cc00, 0x48d010, "LOADER_CALLER_48cd_48cf", 700),
    (0x52f620, 0x52f660, "G2_SETZERO_FUNC", 60),
    (0x5a91c0, 0x5a9210, "G2_SETONE_FUNC_PROLOG", 80),
    (0x52e960, 0x52e990, "BIT0_CLEAR_FULL", 48),
    (0x52f9d8, 0x52f9fa, "BIT2_SET_FULL", 32),
]
data = {t: [] for _, _, t, _ in WINDOWS}
CALL_TARGETS = {0x52d9a0: [], 0x52f620: [], 0x5a91c0: []}  # loader, gate2 funcs (may differ)
# Also collect direct calls with operand referencing any address in 0x52f6xx/0x5a91xx/0x5a92xx
broad = re.compile(r'call\s+0x(52f6[0-9a-f]{2}|5a9[12][0-9a-f]{2})', re.I)
broad_hits = []
total = 0
with open(INSN, "rb") as fh:
    for rawl in fh:
        total += 1
        p = rawl.decode("utf-8", "replace").rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        for lo, hi, t, cap in WINDOWS:
            if lo <= a < hi and len(data[t]) < cap:
                data[t].append("\t".join(p))
        if p[2] == "call":
            m = re.match(r'^\s*0x([0-9a-fA-F]+)', p[3])
            if m:
                t = int(m.group(1), 16)
                if t in CALL_TARGETS:
                    CALL_TARGETS[t].append("\t".join(p))
            if broad.search("\t".join(p)):
                broad_hits.append("\t".join(p))
print("INSN lines=%d sha256=%s" % (total, hashlib.sha256(open(INSN,'rb').read()).hexdigest()))

for lo, hi, t, cap in WINDOWS:
    print("\n=== %s [0x%x,0x%x) n=%d cap=%d ===" % (t, lo, hi, len(data[t]), cap))
    for l in data[t]:
        print(l)

for t, ls in sorted(CALL_TARGETS.items()):
    print("\n=== DIRECT CALL -> 0x%x n=%d ===" % (t, len(ls)))
    for l in ls:
        print(l)
print("\n=== BROAD GATE2 CALL HITS n=%d ===" % len(broad_hits))
for l in broad_hits:
    print(l)

# Controls
pos = any(e == 0x52dce8 for e in entries)
print("POS_CONTROL %s (jump table contains 0x52dce8)" % ("PASS" if pos else "FAIL"))
neg = all(e != 0xdeadbeef for e in entries)
print("NEG_CONTROL %s (no 0xdeadbeef table entry)" % ("PASS" if neg else "FAIL"))
