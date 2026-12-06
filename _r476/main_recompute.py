#!/usr/bin/env python3
# R476 main-session independent recompute (rule D).
# Independently measures KERNEL32 GetLastError (0x7E1200) and SetLastError (0x7E12B4)
# IAT slots, bare anchors, controls, and later cross-checks both card outputs.
import os, sys, hashlib, struct, re
from collections import Counter

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r476"
os.makedirs(OUT, exist_ok=True)
LOG = os.path.join(OUT, "main_recompute.txt")
_f = open(LOG, "w", encoding="utf-8")
class Tee:
    def __init__(self, *ss): self.ss = ss
    def write(self, s):
        for x in self.ss: x.write(s)
    def flush(self):
        for x in self.ss: x.flush()
sys.stdout = Tee(sys.stdout, _f)

PASS = FAIL = 0
def chk(label, got, expect):
    global PASS, FAIL
    ok = got == expect
    if ok: PASS += 1
    else: FAIL += 1
    print("%s %-58s got=%r expect=%r" % ("PASS" if ok else "FAIL", label, got, expect))
def hx(x): return hex(x)

raw = open(EXE, "rb").read()
print("== EXE IDENTITY ==")
chk("len", len(raw), 4825360)
chk("sha256", hashlib.sha256(raw).hexdigest(), "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476")
elf = struct.unpack_from("<I", raw, 0x3C)[0]
coff = elf + 4
machine, nsec = struct.unpack_from("<HH", raw, coff)
optsize = struct.unpack_from("<H", raw, coff + 16)[0]
opt = coff + 20
magic = struct.unpack_from("<H", raw, opt)[0]
imagebase = struct.unpack_from("<I", raw, opt + 28)[0]
chk("ImageBase", imagebase, 0x400000)
import_rva = struct.unpack_from("<I", raw, opt + 96 + 8)[0]
print("PE machine=%s nsec=%d magic=%s import_rva=%s" % (hx(machine), nsec, hx(magic), hx(import_rva)))
secs = []
sp = opt + optsize
for i in range(nsec):
    nm = raw[sp:sp+8].rstrip(b"\0").decode("latin-1")
    vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", raw, sp + 8)
    secs.append((nm, vsize, vaddr, rawsize, rawptr))
    sp += 40
for nm, vsize, vaddr, rawsize, rawptr in secs:
    print("SECT %-8s VA=%s RVA=%s raw=%s size=%s" % (nm, hx(imagebase+vaddr), hx(vaddr), hx(rawptr), hx(rawsize)))
def rva2off(rva):
    for nm, vsize, vaddr, rawsize, rawptr in secs:
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            return rawptr + (rva - vaddr)
    return None

print("\n== IMPORT TABLE (manual) ==")
imp_off = rva2off(import_rva)
found = {}
off = imp_off
while True:
    oft, ts, fc, name_rva, ft = struct.unpack_from("<IIIII", raw, off)
    if oft == 0 and name_rva == 0 and ft == 0:
        break
    if name_rva == 0:
        off += 20
        continue
    dll_off = rva2off(name_rva)
    dll = raw[dll_off:dll_off+100].split(b"\0")[0].decode("latin-1")
    print("  DESCRIPTOR dll=%r oft=%s ft=%s nr=%s nroff=%s first=%r" % (dll, hx(oft), hx(ft), hx(name_rva), hx(dll_off) if dll_off else None, raw[dll_off:dll_off+16]))
    if dll.lower() == "kernel32.dll":
        chk("KERNEL32 FirstThunk RVA", ft, 0x3E10D0)
        lut = oft if oft else ft
        idx = 0
        while True:
            ent = struct.unpack_from("<I", raw, rva2off(lut) + 4*idx)[0]
            if ent == 0: break
            if ent & 0x80000000:
                nm = "ord%d" % (ent & 0xFFFF); hint = None
            else:
                hint = struct.unpack_from("<H", raw, rva2off(ent))[0]
                nm = raw[rva2off(ent)+2:rva2off(ent)+200].split(b"\0")[0].decode("latin-1")
            if nm in ("GetLastError", "SetLastError"):
                va = imagebase + ft + 4*idx
                found[nm] = (idx, hint, va)
                print("  %s idx=%d hint=%s slotVA=%s" % (nm, idx, hx(hint) if hint is not None else "ord", hx(va)))
            idx += 1
    off += 20
chk("GetLastError idx", found.get("GetLastError", (None,))[0], 76)
chk("GetLastError hint", found.get("GetLastError", (None,None))[1], 0x11A)
chk("GetLastError slotVA", found.get("GetLastError", (None,None,None))[2], 0x7E1200)
chk("SetLastError idx", found.get("SetLastError", (None,))[0], 121)
chk("SetLastError hint", found.get("SetLastError", (None,None))[1], 0x271)
chk("SetLastError slotVA", found.get("SetLastError", (None,None,None))[2], 0x7E12B4)

print("\n== PEFILE CROSSCHECK ==")
try:
    import pefile
    pe = pefile.PE(data=raw, fast_load=False)
    pf = {}
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        if d.dll.lower() == b"kernel32.dll":
            for i, imp in enumerate(d.imports):
                if imp.name and imp.name.decode() in ("GetLastError", "SetLastError"):
                    pf[imp.name.decode()] = (i, imp.hint, imagebase + d.struct.FirstThunk + 4*i)
    for nm in ("GetLastError", "SetLastError"):
        chk("pefile " + nm, pf.get(nm), found.get(nm))
except Exception as e:
    print("pefile unavailable:", e)

print("\n== BARE ANCHORS + CONTROLS ==")
def scan(anchor):
    hits = []
    pos = 0
    while True:
        i = raw.find(anchor, pos)
        if i < 0: break
        hits.append(i)
        pos = i + 1
    return hits
anchors = {
    "GetLastError": bytes.fromhex("ff1500127e00"),
    "SetLastError": bytes.fromhex("ff15b4127e00"),
    "HeapFree_pos": bytes.fromhex("ff157c127e00"),
    "GLE_wrong_be": bytes.fromhex("ff150012be00"),
    "SLE_wrong_be": bytes.fromhex("ff15b412be00"),
}
for k, a in anchors.items():
    hits = scan(a)
    print("  %-16s anchor=%s hits=%d VA=%s" % (k, a.hex(), len(hits), [hx(imagebase+h) for h in hits]))
    if k in ("GetLastError", "SetLastError"):
        chk(k + " anchor present", len(hits) > 0, True)
    if k == "HeapFree_pos":
        chk("HeapFree positive control", len(hits), 4)
    if k.endswith("wrong_be"):
        chk(k + " wrong-BE zero", len(hits), 0)
for k in ("GetLastError", "SetLastError"):
    a = anchors[k]
    # off-by-one controls: anchor starting at +1 and +2 relative to every hit
    hits = scan(a)
    sh1 = sum(1 for h in hits if a[1:] == raw[h+1:h+len(a)])
    sh2 = sum(1 for h in hits if a[2:] == raw[h+2:h+len(a)])
    lb = bytes(a[:-1]) + b"\x01"
    db = b"\xde\xad\xbe\xef"
    print("  %s controls shift1=%d shift2=%d lastbyte01=%d deadbeef=%d" %
          (k, sh1, sh2, len(scan(lb)), len(scan(db))))

print("\n== CROSSCHECK AGAINST CARD OUTPUTS ==")
for tag, nm in (("A", "GetLastError"), ("B", "SetLastError")):
    ev = os.path.join(OUT, "card%s_evidence.txt" % tag)
    sm = os.path.join(OUT, "card%s_summary.md" % tag)
    chk("card%s evidence exists" % tag, os.path.exists(ev), True)
    chk("card%s summary exists" % tag, os.path.exists(sm), True)
    if os.path.exists(ev):
        txt = open(ev, encoding="utf-8", errors="replace").read()
        slot = hx(found[nm][2])
        chk("card%s cites slot %s" % (tag, slot), slot in txt, True)
        chk("card%s cites anchor" % tag, anchors[nm].hex() in txt.lower().replace("0x", ""), True)

print("\n== SUMMARY (pre-card) ==")
print("PASS=%d FAIL=%d TOTAL=%d" % (PASS, FAIL, PASS+FAIL))

# ------------------------------------------------------------------ appended site classification
_f.flush()
print("\n== SITE CLASSIFICATION (independent) ==")
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
def section_of_va(va):
    rva = va - imagebase
    for nm, vsize, vaddr, rawsize, rawptr in secs:
        if vaddr <= rva < vaddr + max(vsize, rawsize): return nm
    return "?"
def classify(nm, anchor):
    hits = scan(anchor)
    rows = []
    for i in hits:
        va = imagebase + i
        sec = section_of_va(va)
        # decode starting exactly at anchor; require call dword ptr [slot]
        ins = list(md.disasm(raw[i:i+6], va, count=1))
        iscall = bool(ins and ins[0].mnemonic == "call" and hex(found[nm][2]) in ins[0].op_str)
        # EAX first writeback within next 0x40 bytes: scan for mov reg,eax / test eax etc.
        win = raw[i+6:i+0x86]
        wb = []
        for d in md.disasm(win, va+6):
            if d.mnemonic in ("mov", "movzx", "lea") and ", eax" in d.op_str:
                wb.append((hex(d.address), d.mnemonic, d.op_str))
                break
            if d.mnemonic in ("test", "cmp") and d.op_str.startswith("eax"):
                wb.append((hex(d.address), d.mnemonic, d.op_str))
                break
        rows.append(dict(va=hex(va), sec=sec, call=iscall, wb=wb))
    return rows
for nm in ("GetLastError","SetLastError"):
    rows = classify(nm, anchors[nm])
    print("  %s sites=%d valid_call=%d sections=%s" %
          (nm, len(rows), sum(r["call"] for r in rows), dict(Counter(r["sec"] for r in rows))))
    print("  %s first_writeback_sample=%s" % (nm, rows[:6]))
    chk(nm+" all sites decode as call", all(r["call"] for r in rows), True)
# reprint final summary after append
print("\n== FINAL SUMMARY (with site classification) ==")
print("PASS=%d FAIL=%d TOTAL=%d" % (PASS, FAIL, PASS+FAIL))

# ---------------------------------------------------------------- appended rule-D card crosschecks
_f.flush()
print("\n== RULE-D CARD CROSSCHECK ==")
import struct as _st
text_off = 0x1000; text_size = 0x3E0000
# card A exact byte-scan E8
_e8a = 0
for _pos in range(0, text_size, 0x10000):
    _end = min(_pos + 0x10000, text_size)
    _buf = raw[text_off+_pos:text_off+_end]
    _i = 0
    while _i < len(_buf) - 4:
        if _buf[_i] == 0xE8:
            _e8a += 1; _i += 5
        else:
            _i += 1
# card B exact disasm_lite sliding E8
_e8b = 0; _iters = 0; _off = text_off; _tend = text_off + text_size; _tb = 0x401000
while _off < _tend:
    _iters += 1
    if _iters > 200000: break
    _chunk = raw[_off:min(_off+65536,_tend)]
    _got = list(md.disasm_lite(_chunk, _tb+(_off-text_off)))
    if not _got:
        _off += 1; continue
    for _a,_sz,_mn,_ops in _got:
        if _mn == 'call' and raw[text_off+(_a-_tb)] == 0xE8:
            _e8b += 1
    _la,_lsz = _got[-1][0], _got[-1][1]
    _off = text_off + (_la-_tb) + _lsz
chk("E8 cardA byte-scan reproduces", _e8a, 77929)
chk("E8 cardB disasm_lite reproduces", _e8b, 68253)
chk("E8 cardB scan iters", _iters, 177)
# exact controls as in cards
_ctrl = {
  'GLE_w1':'ff1501127e00','GLE_w2':'ff1502127e00','GLE_lb':'ff1500127e01',
  'SLE_w1':'ff15b5127e00','SLE_w2':'ff15b6127e00','SLE_lb':'ff15b4127e01',
  'deadbeef':'deadbeef','heapfree':'ff157c127e00'}
for k,v in _ctrl.items():
    c = raw.count(bytes.fromhex(v))
    chk("control "+k+" count", c, 4 if k=='heapfree' else 0)
# card claim strings
for tag,nm,verdict,anchor in (
    ('A','GetLastError','H2','ff1500127e00'),
    ('B','SetLastError','H3','ff15b4127e00')):
    sm = open(os.path.join(OUT,'card%s_summary.md'%tag),encoding='utf-8').read()
    ev = open(os.path.join(OUT,'card%s_evidence.txt'%tag),encoding='utf-8',errors='replace').read()
    chk("card%s summary verdict %s"%(tag,verdict), verdict in sm, True)
    chk("card%s evidence anchor"%tag, anchor in ev.lower().replace('0x',''), True)
    chk("card%s evidence slot"%tag, hx(found[nm][2]) in ev, True)
    chk("card%s evidence hit count"%tag,
        ("71" if tag=='A' else "1") in sm, True)
print("\n== FINAL TOTAL ==")
print("PASS=%d FAIL=%d TOTAL=%d" % (PASS, FAIL, PASS+FAIL))
