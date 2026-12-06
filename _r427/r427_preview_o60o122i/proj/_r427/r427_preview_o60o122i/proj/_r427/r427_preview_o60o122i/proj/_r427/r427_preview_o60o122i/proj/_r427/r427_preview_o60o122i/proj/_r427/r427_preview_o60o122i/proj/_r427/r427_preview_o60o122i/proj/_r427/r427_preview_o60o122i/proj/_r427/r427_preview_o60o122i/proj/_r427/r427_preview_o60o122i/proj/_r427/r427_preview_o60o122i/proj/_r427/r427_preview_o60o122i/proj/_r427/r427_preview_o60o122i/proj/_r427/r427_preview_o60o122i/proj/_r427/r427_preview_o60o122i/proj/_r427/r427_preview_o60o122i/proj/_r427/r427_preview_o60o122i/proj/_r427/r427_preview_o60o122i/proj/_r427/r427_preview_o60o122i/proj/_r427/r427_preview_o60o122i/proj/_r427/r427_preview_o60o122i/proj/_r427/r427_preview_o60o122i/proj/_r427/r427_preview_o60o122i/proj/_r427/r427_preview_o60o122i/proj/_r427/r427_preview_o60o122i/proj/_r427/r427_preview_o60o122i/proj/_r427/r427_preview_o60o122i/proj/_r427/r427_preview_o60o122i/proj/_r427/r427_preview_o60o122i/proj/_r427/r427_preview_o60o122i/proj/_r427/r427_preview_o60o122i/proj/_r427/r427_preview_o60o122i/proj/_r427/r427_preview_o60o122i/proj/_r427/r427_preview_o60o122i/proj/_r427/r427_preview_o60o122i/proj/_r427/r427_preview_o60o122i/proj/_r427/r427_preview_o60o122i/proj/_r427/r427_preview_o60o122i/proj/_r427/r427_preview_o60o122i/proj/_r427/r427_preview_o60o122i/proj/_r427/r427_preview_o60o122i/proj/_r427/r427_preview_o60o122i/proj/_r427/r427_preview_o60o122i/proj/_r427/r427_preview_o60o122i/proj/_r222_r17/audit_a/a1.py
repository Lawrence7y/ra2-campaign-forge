#!/usr/bin/env python3
"""R222-AUD1 deepseek independent recompute of C1..C20."""
import sys, os
sys.path.insert(0, "/home/t628/projects/ra2-campaign-forge/_r220_r17")
import lib_r220 as L
import capstone, pefile

OUT = "/home/t628/projects/ra2-campaign-forge/_r222_r17/audit_a/a1_raw.txt"
f = open(OUT, "w")
def P(*a):
    s = " ".join(str(x) for x in a)
    print(s); f.write(s + "\n")

P("SHA256", L.SHA)
P("ImageBase", hex(L.IB))
for nm, v, vs, raw, rsz in L.SECS:
    P("SEC", nm, hex(v), hex(vs), "raw", hex(raw), hex(rsz))

# ---------- IAT map ----------
_pe2 = pefile.PE(L.PATH)
_pe2.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
iat = {}
for d in _pe2.DIRECTORY_ENTRY_IMPORT:
    for imp in d.imports:
        iat[imp.address] = imp.name.decode() if imp.name else None
P("IAT_COUNT", len(iat))

def iat_at(va):
    return iat.get(va)

# ---------- helpers ----------
def dump(va, n=None, until=None):
    """stream disasm from va, n insns or until addr passes 'until'."""
    a = va; cnt = 0
    while True:
        if n is not None and cnt >= n: break
        if until is not None and a > until: break
        i = L._insn(a)
        if i is None:
            P("  [undec]", hex(a), L.bytes_at(a, after_n:=8).hex()); break
        P("  %08x  %-24s %s %s" % (i.address, L.bytes_at(a, i.size).hex(), i.mnemonic, i.op_str))
        a = i.address + i.size; cnt += 1
        if n is None and until is None: break

def st(entry):
    s = L.stats(entry)
    return s

def refs_img(val):
    """all occurrences of LE dword across whole file (all sections)."""
    needle = (val & 0xffffffff).to_bytes(4, "little")
    out = []; k = L._DATA.find(needle)
    while k >= 0:
        # map file offset -> va
        va = None
        for nm, v, vs, raw, rsz in L.SECS:
            if raw <= k < raw + rsz:
                va = v + (k - raw); break
        out.append((hex(k), hex(va) if va else None, L.sec_of(va) if va else None))
        k = L._DATA.find(needle, k + 1)
    return out

# ================= C1 =================
P("\n===== C1 0x7da9cd stats =====")
s1 = st(0x7da9cd); P("C1_STATS", s1)

# ================= C2 =================
P("\n===== C2 calls inside 0x7da9cd =====")
ins = L.cfg(0x7da9cd)
direct = []; indirect = []
for i in ins:
    if i.mnemonic == "call":
        if i.op_str.startswith("0x"):
            direct.append(i)
        else:
            indirect.append(i)
P("C2_ncall", len(direct) + len(indirect), "direct", len(direct), "indirect", len(indirect))
tgt = {}
for i in direct:
    t = int(i.op_str, 16)
    tgt.setdefault(t, []).append(i.address)
for t in sorted(tgt):
    P("C2_target %08x x%d sites=%s" % (t, len(tgt[t]), [hex(x) for x in tgt[t]]))
for i in indirect:
    P("C2_indirect %08x %s %s" % (i.address, i.mnemonic, i.op_str), "IATname=", iat_at(int(i.op_str.strip("[]"),16)) if i.op_str.startswith("[") else None)
P("C2_dedup_targets", len(tgt))

# ================= C3..C12 window dump of putenv core =================
P("\n===== C3-C12 putenv core full disasm (bounded cfg 0x7da9cd) =====")
for i in ins:
    P("  %08x  %-24s %s %s" % (i.address, L.bytes_at(i.address, i.size).hex(), i.mnemonic, i.op_str))

# ================= C5 addrs =================
P("\n===== C5 0xb781e8 / 0xb781e4 refs (whole image) =====")
for v in (0xb781e8, 0xb781e4, 0xb781ec):
    r = refs_img(v)
    P("C5_refs %08x n=%d %s" % (v, len(r), r))

# ================= C7 =================
P("\n===== C7 0x7dab54 =====")
P("C7_STATS", st(0x7dab54))
d7 = L.cfg(0x7dab54)
for i in d7:
    P("  %08x  %-24s %s %s" % (i.address, L.bytes_at(i.address, i.size).hex(), i.mnemonic, i.op_str))

# ================= C13 =================
P("\n===== C13 0x7dabac clone =====")
P("C13_STATS", st(0x7dabac))
d13 = L.cfg(0x7dabac)
for i in d13:
    P("  %08x  %-24s %s %s" % (i.address, L.bytes_at(i.address, i.size).hex(), i.mnemonic, i.op_str))

# ================= C14 =================
P("\n===== C14 0x7d5408 strdup =====")
P("C14_STATS", st(0x7d5408))
for i in L.cfg(0x7d5408):
    P("  %08x  %-24s %s %s" % (i.address, L.bytes_at(i.address, i.size).hex(), i.mnemonic, i.op_str))
c14 = L.find_e8_calls_all_text(0x7d5408)
P("C14_E8_callers n=%d" % len(c14), [hex(x) for x in c14])

# ================= C15 =================
P("\n===== C15 0x7d0f45 realloc =====")
P("C15_STATS", st(0x7d0f45))
d15 = L.cfg(0x7d0f45)
P("C15_nins", len(d15))
for i in d15:
    P("  %08x  %-24s %s %s" % (i.address, L.bytes_at(i.address, i.size).hex(), i.mnemonic, i.op_str))
P("C15_IAT_7e1278", hex(0x7e1278), iat_at(0x7e1278))

# ================= C16 =================
P("\n===== C16 0x7dc378 strchr =====")
P("C16_STATS", st(0x7dc378))
for i in L.cfg(0x7dc378):
    P("  %08x  %-24s %s %s" % (i.address, L.bytes_at(i.address, i.size).hex(), i.mnemonic, i.op_str))

# ================= C17 =================
P("\n===== C17 0x7d461e wide->narrow env sync =====")
P("C17_STATS", st(0x7d461e))
d17 = L.cfg(0x7d461e)
for i in d17:
    P("  %08x  %-24s %s %s" % (i.address, L.bytes_at(i.address, i.size).hex(), i.mnemonic, i.op_str))
P("C17_IAT_7e124c", hex(0x7e124c), iat_at(0x7e124c))
P("C17_WCTMB_sites", [hex(i.address) for i in d17 if i.mnemonic == "call" and i.op_str.strip("[]") == "0x7e124c"])

# ================= C18 =================
P("\n===== C18 0x7d1311 =====")
P("C18_STATS", st(0x7d1311))
P("C18_window 0x7d1360..0x7d1390")
dump(0x7d1360, until=0x7d1390)
P("C18_9729_stats", st(0x7d9729))

# ================= C19 =================
P("\n===== C19 0x7c9430 malloc =====")
P("C19_STATS", st(0x7c9430))
for i in L.cfg(0x7c9430):
    P("  %08x  %-24s %s %s" % (i.address, L.bytes_at(i.address, i.size).hex(), i.mnemonic, i.op_str))

# ================= C20 =================
P("\n===== C20 refs counts in .text =====")
for v in (0xb781e4, 0xb781ec, 0xb781e8):
    r = L.refs_dword(v)
    P("C20_text_refs %08x n=%d" % (v, len(r)), [hex(x) for x in r])

# ================= helpers for C20/cross =================
P("\n===== E8 callers of 0x7dabac / 0x7dab54 / 0x7da9cd / 0x7c9430 / 0x7d0f45 / 0x7dc378 / 0x7d461e / 0x7d15a0 / 0x7c93e8 =====")
for t in (0x7dabac, 0x7dab54, 0x7da9cd, 0x7c9430, 0x7d0f45, 0x7dc378, 0x7d461e, 0x7d15a0, 0x7c93e8, 0x7d4bf0):
    r = L.find_e8_calls_all_text(t)
    P("E8callers %08x n=%d" % (t, len(r)), [hex(x) for x in r][:40])

f.close()
print("WROTE", OUT)
