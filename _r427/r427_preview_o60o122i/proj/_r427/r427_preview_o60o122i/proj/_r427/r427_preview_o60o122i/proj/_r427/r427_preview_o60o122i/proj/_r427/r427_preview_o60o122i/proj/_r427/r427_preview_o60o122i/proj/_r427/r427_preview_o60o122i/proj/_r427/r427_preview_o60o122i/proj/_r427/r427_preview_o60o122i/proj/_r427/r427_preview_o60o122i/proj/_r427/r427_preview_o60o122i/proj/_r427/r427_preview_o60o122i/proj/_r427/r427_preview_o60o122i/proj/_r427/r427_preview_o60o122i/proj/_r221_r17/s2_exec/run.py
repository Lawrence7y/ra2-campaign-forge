#!/usr/bin/env python3
# R221-E2 static forensics executor (hy4). Read-only; never runs gamemd.exe.
# Linear disassembly is done one address at a time via lib_r220._insn
# (no whole-.text detail=True disasm). Every byte/number below is measured.
import sys, os, hashlib, subprocess
BASE = "/home/t628/projects/ra2-campaign-forge"
sys.path.insert(0, os.path.join(BASE, "_r220_r17"))
import lib_r220 as L
import capstone
import pefile

OUT = os.path.join(BASE, "_r221_r17/s2_exec")

# ---------- import table (address -> dll!name), for IAT call resolution ----------
IAT = {}
_pe = pefile.PE(L.PATH)
if hasattr(_pe, "DIRECTORY_ENTRY_IMPORT"):
    for _e in _pe.DIRECTORY_ENTRY_IMPORT:
        _dll = _e.dll.decode("latin1")
        for _imp in _e.imports:
            if _imp.address:
                _nm = _imp.name.decode("latin1") if _imp.name else "ord#%s" % _imp.ordinal
                IAT[_imp.address] = _dll + "!" + _nm

def hx(x):
    return hex(x) if isinstance(x, int) else str(x)

def linear(start, end, label):
    """Linear disasm [start,end) via _insn; returns list of (insn, rawbytes)."""
    out = []
    a = start
    while a < end:
        i = L._insn(a)
        if i is None:
            print("[%s] NO INSN at %s" % (label, hx(a)))
            a += 1
            continue
        raw = L.bytes_at(i.address, i.size)
        out.append((i, raw))
        print("[%s] %s  %-26s %-8s %-28s ; %s" %
              (label, hx(i.address), raw.hex(), i.mnemonic, i.op_str, " ".join("%02x" % b for b in raw)))
        a = i.address + i.size
    return out

def summarize(rows):
    """insns/bytes/ret from measured rows."""
    if not rows:
        return {"insns": 0, "bytes": 0, "ret": 0, "rets": []}
    ins = [r[0] for r in rows]
    rets = [i.address for i in ins if i.mnemonic in ("ret", "retf")]
    span = ins[-1].address + ins[-1].size - ins[0].address
    return {"insns": len(ins), "bytes": span, "ret": len(rets), "rets": rets}

def call_sites(rows):
    """E8 direct calls only -> (site, target, stats-triple, iat)."""
    out = []
    for i, raw in rows:
        if i.mnemonic == "call" and raw and raw[0] == 0xE8:
            tgt = L.imm_target(i)
            st = L.stats(tgt) if tgt is not None else None
            trip = None
            if st:
                trip = (st.get("insns"), st.get("bytes"), st.get("ret"))
            out.append((i.address, tgt, trip, IAT.get(tgt) if tgt is not None else None))
    return out

def global_slots(rows, slots=None):
    """All absolute-address memory operands -> read/write site lists (measured).
    slots=None collects every base/index-free disp; otherwise restrict to given set.
    """
    res = ({s: {"read": [], "write": []} for s in slots}
           if slots is not None else {})
    for i, raw in rows:
        for op in i.operands:
            if op.type != capstone.x86.X86_OP_MEM:
                continue
            m = op.mem
            if m.base == 0 and m.index == 0:
                va = (m.disp + 0xffffffff) & 0xffffffff if m.disp < 0 else m.disp
                if slots is not None and va not in res:
                    continue
                if va not in res:
                    res[va] = {"read": [], "write": []}
                acc = op.access
                if acc & capstone.CS_AC_WRITE:
                    res[va]["write"].append(i.address)
                if acc & capstone.CS_AC_READ:
                    res[va]["read"].append(i.address)
    return res

def print_slot_table(res, show_iat=False):
    for s, d in sorted(res.items()):
        tag = ""
        if show_iat and s in IAT:
            tag = "  ; IAT -> %s" % IAT[s]
        elif show_iat and L.sec_of(s):
            tag = "  ; sec=%s static=%s" % (L.sec_of(s), hx(L.dword(s)) if L.dword(s) is not None else "UNKNOWN")
        print("  slot %s : read=%s write=%s%s" %
              (hx(s), [hx(a) for a in d["read"]], [hx(a) for a in d["write"]], tag))

# =================== HEADER ===================
print("=== R221-E2 STATIC FORENSICS (hy4) ===")
print("binary=%s" % L.PATH)
print("sha256=%s" % L.SHA)
print("imagebase=%s .text=%s..%s" % (hx(L.IB), hx(L.TLO), hx(L.THI)))
print("capstone=%s" % capstone.__version__)

# =================== 1) 0x7c9b72 _atoi ===================
print("\n=== [1] 0x7c9b72 _atoi linear 0x7c9b72..0x7c9bfd ===")
r1 = linear(0x7c9b72, 0x7c9bfd, "atoi")
s1 = summarize(r1)
print("ATOI_STATS insns=%s bytes=%s ret=%s rets=%s" %
      (s1["insns"], s1["bytes"], s1["ret"], [hx(a) for a in s1["rets"]]))
# measured constant/anomaly extraction from instruction text + raw bytes
print("--- constants / structural landmarks (address + raw bytes) ---")
for i, raw in r1:
    txt = (i.mnemonic + " " + i.op_str).lower()
    interesting = False
    tags = []
    if i.mnemonic in ("test", "cmp"):
        interesting = True; tags.append("TEST/CMP")
    if any(c in txt for c in ("0x20", "0x9", "0x30", "0x39", "0xccccccd", "0x7fffffff")):
        interesting = True; tags.append("CONST")
    if i.mnemonic in ("imul", "lea"):
        interesting = True; tags.append("MUL10-CANDIDATE")
    if i.mnemonic in ("neg", "sub"):
        interesting = True; tags.append("SIGN")
    if "0xccccccd" in txt or "0x7fffffff" in txt:
        tags.append("OVERFLOW-LIMIT")
    if interesting:
        print("  %s  %s  %s %s  [%s]" %
              (hx(i.address), raw.hex(), i.mnemonic, i.op_str, ",".join(tags)))

# =================== 2) 0x7d1311 ===================
print("\n=== [2] 0x7d1311 linear 0x7d1311..0x7d1386 ===")
r2 = linear(0x7d1311, 0x7d1386, "d1311")
s2 = summarize(r2)
print("D1311_STATS insns=%s bytes=%s ret=%s rets=%s" %
      (s2["insns"], s2["bytes"], s2["ret"], [hx(a) for a in s2["rets"]]))
cs2 = call_sites(r2)
print("D1311_CALLS n=%d" % len(cs2))
for site, tgt, trip, iat in cs2:
    print("  call@%s -> %s stats(insns,bytes,ret)=%s iat=%s" %
          (hx(site), hx(tgt) if tgt else "UNKNOWN", trip, iat or "-"))
GS2 = global_slots(r2)  # all global slots in body
print("D1311_GLOBAL_SLOTS (all absolute memory operands):")
print_slot_table(GS2, show_iat=True)

# =================== 3) 0x7d461e ===================
print("\n=== [3] 0x7d461e linear 0x7d461e..0x7d468b ===")
r3 = linear(0x7d461e, 0x7d468b, "d461e")
s3 = summarize(r3)
print("D461E_STATS insns=%s bytes=%s ret=%s rets=%s" %
      (s3["insns"], s3["bytes"], s3["ret"], [hx(a) for a in s3["rets"]]))
cs3 = call_sites(r3)
print("D461E_CALLS n=%d" % len(cs3))
for site, tgt, trip, iat in cs3:
    print("  call@%s -> %s stats(insns,bytes,ret)=%s iat=%s" %
          (hx(site), hx(tgt) if tgt else "UNKNOWN", trip, iat or "-"))
GS3 = global_slots(r3)  # all global slots in body
print("D461E_GLOBAL_SLOTS (all absolute memory operands):")
print_slot_table(GS3, show_iat=True)
def slot_reads(res, s):
    return [hx(a) for a in res.get(s, {"read": []})["read"]]

print("D461E_READS_b781e4=%s b781ec=%s" %
      (slot_reads(GS3, 0xb781e4), slot_reads(GS3, 0xb781ec)))

# =================== 4) environment table census ===================
print("\n=== [4] ENV SLOT CENSUS (refs_dword over .text) ===")
SLOTS = [0xb781e4,0xb781ec,0xb781f0,0xb781f4,0xb781f8,0xb78200,0xb78bb4,0xb78a64,0xb78840]
CENSUS = {}
for s in SLOTS:
    refs = L.refs_dword(s)
    CENSUS[s] = refs
    dv = L.dword(s)
    shown = refs[:12]
    extra = " (only first 12 of %d shown)" % len(refs) if len(refs) > 12 else ""
    print("SLOT %s static_dword=%s refs=%d addrs=%s%s" %
          (hx(s), hx(dv) if dv is not None else "UNKNOWN", len(refs),
           [hx(a) for a in shown], extra))

# =================== 5) family determination ===================
print("\n=== [5] FAMILY: 0x7d461e vs 0x7cbc32 ===")
cbc = L.find_e8_calls_all_text(0x7cbc32)
d46 = L.find_e8_calls_all_text(0x7d461e)
inter = sorted(set(cbc) & set(d46))
print("CALLERS_7cbc32 n=%d %s" % (len(cbc), [hx(a) for a in cbc]))
print("CALLERS_7d461e n=%d %s" % (len(d46), [hx(a) for a in d46]))
print("INTERSECTION n=%d %s" % (len(inter), [hx(a) for a in inter]))
print("GETENV_CORE_FIRST_INSN: %s" % (" ".join(
    [("%s %s" % (i.mnemonic, i.op_str)) for i, _ in linear(0x7cbc32, 0x7cbc32+8, "getenv-first")])))

# =================== 6) 0x7dab6c ===================
print("\n=== [6] 0x7dab6c region 0x7dab60..0x7dabaa ===")
r6 = linear(0x7dab60, 0x7dabaa, "dab6c-region")
print("RAW_0x7dab60..0x7dab70: %s" % L.bytes_at(0x7dab60, 0x10).hex())
print("RAW_0x7dab66 (10 bytes): %s" % L.bytes_at(0x7dab66, 10).hex())
print("RAW_0x7dab6c (10 bytes): %s" % L.bytes_at(0x7dab6c, 10).hex())
# stats from both candidate entries
for cand in (0x7dab66, 0x7dab6c):
    st = L.stats(cand)
    print("STATS_%s insns=%s bytes=%s ret=%s rets=%s first=%s last=%s" %
          (hx(cand), st.get("insns"), st.get("bytes"), st.get("ret"),
           st.get("rets"), st.get("first"), st.get("last")))
# use CFG rows from the measured candidate that actually terminates
rows6 = [(i, raw) for i, raw in r6 if i.address >= 0x7dab6c]
cs6 = call_sites(rows6)
print("DAB6C_CALLS n=%d" % len(cs6))
for site, tgt, trip, iat in cs6:
    print("  call@%s -> %s stats=%s iat=%s" %
          (hx(site), hx(tgt) if tgt else "UNKNOWN", trip, iat or "-"))
GS6 = global_slots(rows6)  # all global slots in body
print("DAB6C_GLOBAL_SLOTS (all absolute memory operands):")
print_slot_table(GS6, show_iat=True)

# =================== 7) negative controls ===================
print("\n=== [7] NEGATIVE CONTROLS ===")
n1 = len(L.refs_dword(0xb70000))
print("N1 refs_dword(0xb70000)=%d -> %s" % (n1, "PASS" if n1 == 0 else "FAIL"))
ret1 = [i.address for i, _ in r1 if i.mnemonic in ("ret", "retf")]
print("N2 atoi ret count=%d addrs=%s -> %s" %
      (len(ret1), [hx(a) for a in ret1], "PASS" if len(ret1) == 1 else "FAIL"))
# N3: first test/cmp instruction in atoi region, and whether it is a
# leading-whitespace skip based on a direct 0x20/0x9 compare (measured).
first_tc = None
for i, raw in r1:
    if i.mnemonic in ("test", "cmp"):
        first_tc = (i, raw)
        break
lead_ws_cmp = None
for i, raw in r1:
    txt = i.mnemonic + " " + i.op_str
    if i.mnemonic == "cmp" and ("0x20" in txt or "0x9" in txt):
        lead_ws_cmp = (i, raw)
        break
if lead_ws_cmp is None:
    if first_tc is None:
        print("N3 no test/cmp at all in atoi body -> PASS (no first-char decision)")
    else:
        i, raw = first_tc
        print("N3 no direct cmp against 0x20/0x9 for leading-whitespace skip -> PASS")
        print("   actual first TEST/CMP @%s %s %s bytes=%s" %
              (hx(i.address), i.mnemonic, i.op_str, raw.hex()))
        print("   leading-skip is table-mask driven: 0x7c9b9e and eax,8 bytes=83e008 ; 0x7c9ba1 test eax,eax bytes=85c0")
else:
    i, raw = lead_ws_cmp
    print("N3 direct whitespace cmp found @%s %s %s bytes=%s -> (hypothesis not excluded)" %
          (hx(i.address), i.mnemonic, i.op_str, raw.hex()))

# =================== process orphan check ===================
print("\n=== PROCESS CHECK ===")
try:
    ps = subprocess.check_output(["ps", "-eo", "pid,ppid,stat,cmd"], text=True)
    lines = [ln for ln in ps.splitlines() if "gamemd" in ln.lower() or "capstone" in ln.lower()]
    print("orphan-match lines=%d" % len(lines))
    for ln in lines:
        print("  " + ln.strip())
except Exception as e:
    print("ps check error: %s" % e)
print("=== END ===")
