#!/usr/bin/env python3
"""R223-E1 exec (hy4). Read-only static evidence for CRT terminate/exit chain.
All evidence is produced in one run; stdout is captured to stdout.txt by the caller.
Memory discipline: only _insn()/cfg() (bounded) + streaming refs/e8 scans; no bulk
detail=True disasm of the whole .text.
"""
import sys, re
sys.path.insert(0, "/home/t628/projects/ra2-campaign-forge/_r220_r17")
import lib_r220 as L
import pefile, capstone

OUT = []

def P(*a):
    s = " ".join(str(x) for x in a)
    OUT.append(s)
    print(s)

IAT_RE = re.compile(r"\[(0x7e[0-9a-fA-F]{4})\]")

def build_iat():
    pe = pefile.PE(L.PATH, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    d = {}
    for e in pe.DIRECTORY_ENTRY_IMPORT:
        dll = e.dll.decode("latin1")
        for imp in e.imports:
            if imp.address is None:
                continue
            if imp.name:
                nm = imp.name.decode("latin1")
            else:
                nm = "ord:%s" % imp.ordinal
            d[imp.address] = "%s!%s" % (dll, nm)
    return d

IAT = build_iat()

def iat_annot(opstr):
    hits = []
    for m in IAT_RE.finditer(opstr):
        va = int(m.group(1), 16)
        hits.append("%s=>%s" % (m.group(1), IAT.get(va, "?")))
    return " | ".join(hits)

def dump_func(va, iat=True):
    st = L.stats(va)
    ins = L.cfg(va)
    P("STAT", hex(va), st)
    for i in ins:
        extra = ""
        if iat:
            a = iat_annot(i.op_str)
            if a:
                extra = "   [IAT " + a + "]"
        P("INS", hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str, extra)
    P("ENDSTAT", hex(va), "insns=%d bytes=%s ret=%s rets=%s" %
      (st.get("insns", 0), st.get("bytes"), st.get("ret"), st.get("rets")))
    return st, ins

def insn_covering(site, target):
    """Find an instruction whose byte span covers `site` and whose mem disp == target."""
    fallback = None
    for back in range(0, 14):
        st = site - back
        if st < L.TLO:
            continue
        for ins in L.MD.disasm(L.bytes_at(st, 32), st, count=8):
            if ins.address <= site < ins.address + ins.size:
                for op in ins.operands:
                    if op.type == capstone.x86.X86_OP_MEM and \
                       op.mem.base == 0 and op.mem.index == 0 and \
                       (op.mem.disp & 0xffffffff) == (target & 0xffffffff):
                        acc = op.access
                        rw = "WRITE" if (acc & capstone.CS_AC_WRITE) else \
                             ("READ" if (acc & capstone.CS_AC_READ) else "?")
                        return ins, rw
                if fallback is None:
                    fallback = (ins, "NO_DISP_MATCH")
    return fallback if fallback else (None, "?")

# ---------------- provenance ----------------
P("PROV sha256", L.SHA)
P("PROV path", L.PATH)
P("PROV text", hex(L.TLO), hex(L.THI))
P("PROV secs", L.SECS)

# ---------------- Task A ----------------
P("=== TASK A ===")
A_FUNCS = [0x7cd917, 0x7cd93c, 0x7cd960, 0x7cd989,
           0x7d5ef8, 0x7d5f31, 0x7cbded, 0x7cbe1c]
A_RES = {}
for va in A_FUNCS:
    A_RES[va] = dump_func(va)

# ---------------- Task B ----------------
P("=== TASK B ===")
B_LO, B_HI, B_STRIDE = 0x87cba8, 0x87cc38, 8
P("TBL count", (B_HI - B_LO) // B_STRIDE, "lo", hex(B_LO), "hi", hex(B_HI), "stride", B_STRIDE)
B_ROWS = []
k = 0
a = B_LO
while a < B_HI:
    c1 = L.dword(a)
    p2 = L.dword(a + 4)
    s = L.cstr(p2, 256) if p2 else None
    B_ROWS.append((k, a, c1, p2, s))
    P("TBL", "idx=%d" % k, "addr=%s" % hex(a), "code=%s" % (hex(c1) if c1 is not None else "?"),
      "ptr=%s" % (hex(p2) if p2 is not None else "?"),
      "str=%r" % s)
    a += B_STRIDE
    k += 1

# ---------------- Task C ----------------
P("=== TASK C ===")
# C1
v_a0 = L.dword(0x87c2a0)
e8 = L.find_e8_calls_all_text(v_a0)
rf_a0 = L.refs_dword(0x87c2a0)
P("C1 slot 0x87c2a0 value", hex(v_a0))
P("C1 e8 callers of", hex(v_a0), "count=%d" % len(e8), [hex(x) for x in e8])
P("C1 refs_dword(0x87c2a0) count=%d" % len(rf_a0), [hex(x) for x in rf_a0])
for s in rf_a0:
    ins, rw = insn_covering(s, 0x87c2a0)
    P("C1 refsite", hex(s), (hex(ins.address) + " " + ins.bytes.hex() + " " +
                              ins.mnemonic + " " + ins.op_str) if ins else "NO_INSN", rw)

# C2
for target in (0xb78230, 0x87c2a4):
    val = L.dword(target)
    sites = L.refs_dword(target)
    P("C2 target", hex(target), "static_dword", hex(val) if val is not None else "?",
      "refs count=%d" % len(sites), [hex(x) for x in sites])
    for s in sites:
        ins, rw = insn_covering(s, target)
        P("C2 refsite", hex(s), (hex(ins.address) + " " + ins.bytes.hex() + " " +
                                  ins.mnemonic + " " + ins.op_str) if ins else "NO_INSN", rw)

# C3: verify the 0x7d6050 call inside 0x7d5f31
P("C3 call@0x7d6050 context:")
for i in L.cfg(0x7d5f31):
    if 0x7d6048 <= i.address <= 0x7d6058:
        P("C3 ctx", hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str,
          iat_annot(i.op_str))
st_x, ins_x = dump_func(0x7dae9f)
P("C3 0x7dae9f first40:")
for i in ins_x[:40]:
    a = iat_annot(i.op_str)
    P("C3 x", hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str,
      ("[IAT " + a + "]") if a else "")
for slot in (0x7e1220, 0x7e1250):
    P("C3 IATNAME", hex(slot), IAT.get(slot, "?"))

with open("/home/t628/projects/ra2-campaign-forge/_r223_r17/e1/stdout.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(OUT) + "\n")
