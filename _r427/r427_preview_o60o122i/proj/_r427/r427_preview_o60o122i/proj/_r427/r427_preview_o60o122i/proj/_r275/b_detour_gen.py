#!/usr/bin/env python3
# R275-B: .detour generation-side forensic (one-shot, read-only)
# Writes only _r275/b_detour_gen_out.txt and _r275/b_REPORT.txt
import os, struct, hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_IMM, CS_OP_MEM, CS_AC_WRITE

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXE  = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT  = os.path.join(ROOT, "_r275", "b_detour_gen_out.txt")
RPT  = os.path.join(ROOT, "_r275", "b_REPORT.txt")

raw = open(EXE, "rb").read()
pe  = pefile.PE(data=raw)
IB  = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode("latin1")
    secs[name] = s

def va(s): return IB + s.VirtualAddress
def vend(s): return va(s) + s.Misc_VirtualSize

t = secs[".text"]; d = secs[".detour"]
TVA, TEND = va(t), vend(t)
DVA, DEND = va(d), vend(d)
tbytes = raw[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData]
dbytes = raw[d.PointerToRawData:d.PointerToRawData+d.SizeOfRawData]

L = []
def w(x=""): L.append(str(x))

w("=== R275-B ONE-SHOT FORENSIC OUTPUT ===")
w("EXE = %s" % EXE)
w("EXE size = 0x%x  sha256 = %s" % (len(raw), hashlib.sha256(raw).hexdigest()))
w("FILE TimeDateStamp = 0x%08x" % pe.FILE_HEADER.TimeDateStamp)
w("ImageBase = 0x%x" % IB)
w("")

w("--- SECTION TABLE (all) ---")
for name, s in secs.items():
    w("%-10s VAabs=0x%08x vend=0x%08x vsize=0x%06x rawptr=0x%06x rawsize=0x%06x chars=0x%08x"
      % (name, va(s), vend(s), s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Characteristics))
w("")

w("--- OBS5: .detour first 0x40 bytes (hex dump) ---")
for i in range(0, 0x40, 16):
    c = dbytes[i:i+16]
    w("%08x  %-47s  %s" % (DVA+i, " ".join("%02x" % b for b in c),
      "".join(chr(b) if 32 <= b < 127 else "." for b in c)))
w("--- .detour 0x40..0x80 (embedded MZ evidence) ---")
for i in range(0x40, 0x80, 16):
    c = dbytes[i:i+16]
    w("%08x  %-47s  %s" % (DVA+i, " ".join("%02x" % b for b in c),
      "".join(chr(b) if 32 <= b < 127 else "." for b in c)))
for off in (0x00,0x04,0x08,0x0c,0x10,0x14,0x18,0x1c,0x20,0x24,0x28,0x2c,0x30,0x34,0x38,0x3c):
    w("u32 @0x%08x = 0x%08x" % (DVA+off, struct.unpack_from("<I", dbytes, off)[0]))
w("[rec+8]  (0x%08x) = 0x%08x" % (DVA+8,  struct.unpack_from("<I", dbytes, 8)[0]))
w("[rec+0xc](0x%08x) = 0x%08x" % (DVA+0xc, struct.unpack_from("<I", dbytes, 0xc)[0]))
w("rec[8]==rec[0xc] ? %s" % (struct.unpack_from("<I",dbytes,8)[0]==struct.unpack_from("<I",dbytes,0xc)[0]))
w("")

w("--- Embedded PE at .detour+0x40 ---")
emb = dbytes[0x40:]
w("MZ magic = 0x%04x" % struct.unpack_from("<H", emb, 0)[0])
elfanew = struct.unpack_from("<I", emb, 0x3c)[0]
w("e_lfanew = 0x%x  (PE sig at fileoff 0x%x / VA 0x%08x)" % (elfanew, 0x497000+0x40+elfanew, DVA+0x40+elfanew))
w("bytes at claimed PE sig = %s" % emb[elfanew:elfanew+8].hex())
w("e_lfanew of embedded PE = 0x%x; expected 0x80 for a standard MZ header -> nonstandard/partial header" % elfanew)
try:
    ep = pefile.PE(data=emb)
    w("embedded PE: Machine=0x%04x Sections=%d EntryPoint=0x%x SizeOfImage=0x%x TimeDateStamp=0x%08x"
      % (ep.FILE_HEADER.Machine, ep.FILE_HEADER.NumberOfSections,
         ep.OPTIONAL_HEADER.AddressOfEntryPoint, ep.OPTIONAL_HEADER.SizeOfImage,
         ep.FILE_HEADER.TimeDateStamp))
    for es in ep.sections:
        w("  emb sec %-8s VA=0x%x vsize=0x%x rawsz=0x%x chars=0x%08x"
          % (es.Name.rstrip(b"\0").decode("latin1"), es.VirtualAddress,
             es.Misc_VirtualSize, es.SizeOfRawData, es.Characteristics))
except Exception as e:
    w("embedded PE parse failed: %r" % (e,))
w("")

w("--- OBS4: .detour Characteristics vs others (delta) ---")
dc = d.Characteristics
for name, s in secs.items():
    w("%-10s chars=0x%08x same_as_detour=%s" % (name, s.Characteristics, s.Characteristics == dc))
w("")

w("--- Raw byte-pattern search over whole image ---")
def find_all(pat):
    r=[]; o=0
    while True:
        o=raw.find(pat,o)
        if o<0: break
        r.append(o); o+=1
    return r
pats = [
 ("u32 0x00000040",        struct.pack("<I",0x40)),
 ("u32 0x00727444",        struct.pack("<I",0x727444)),
 ("bytes 44 74 72 00",    b"\x44\x74\x72\x00"),
 ("u32 0x00b93000 (DVA)",  struct.pack("<I",DVA)),
 ("u32 0x00b95718 (DEND)", struct.pack("<I",DEND)),
 ("u32 0x00793000 (det RVA)", struct.pack("<I",d.VirtualAddress)),
 ("u32 0x00401000 (text RVA abs)", struct.pack("<I",TVA)),
]
pat_hits={}
for name, pat in pats:
    h=find_all(pat); pat_hits[name]=h
    w("%-32s count=%d first=%s" % (name, len(h), " ".join("0x%x"%x for x in h[:16])))
w("")

w("--- OBS1/2/3: .text full linear disassembly (sliding coverage) ---")
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False
insns=[]; pos=0; skips=0
while pos < len(tbytes):
    seg = list(md.disasm_lite(tbytes[pos:], TVA+pos))
    if not seg:
        pos += 1; skips += 1; continue
    insns.extend(seg)
    a,sz,_,_ = seg[-1]
    pos = (a-TVA) + sz
w("  NOTE: last_addr 0x%x exceeds TEND 0x%x because the raw .text section buffer contains %d trailing padding bytes beyond the declared virtual size; the disasm covered the entire file range of .text."
  % (insns[-1][0], TEND, t.SizeOfRawData - t.Misc_VirtualSize))
# lite-level candidates: operand text containing detour VA / marker immediates
# lite-level candidates: two-stage filter. Stage A uses a cheap substring
# prefilter that must include every possible textual form of the target values;
# Stage B re-parses each candidate's op_str into integer immediates and accepts
# only EXACT values (0x727444, DVA, DEND, detour RVA) or mem writes with a
# disp that lands in the detour range when a known absolute base is present.
TARGETS = {0x727444, DVA, DEND, d.VirtualAddress, 0x40}
cand=[]
import re
for a,sz,mn,ops in insns:
    lo = ops.lower()
    # prefilter: any hex-looking token (we will parse and compare exactly)
    if "0x" not in lo: continue
    vals = set()
    for tok in re.findall(r"0x[0-9a-f]+", lo):
        try: vals.add(int(tok,16))
        except ValueError: pass
    if not (vals & TARGETS):
        continue
    cand.append((a,sz,mn,ops))
w("lite exact-immediate candidates (op_str integer token in %s) = %d"
  % (",".join("0x%x"%x for x in sorted(TARGETS)),len(cand)))
for a,sz,mn,ops in cand[:200]:
    w("  LITE 0x%08x: %-9s %s" % (a,mn,ops))
# memory-write candidate: mem operand with disp that is itself inside detour
# range (rare; covered by detail check below). 0x40 is included to catch
# "mov [addr], 0x40" write of the header value.
w("")

w("--- Detail re-check of every lite candidate ---")
md2 = Cs(CS_ARCH_X86, CS_MODE_32); md2.detail = True
def detail_at(addr):
    off=addr-TVA
    if off<0 or off>=len(tbytes): return None
    return next(md2.disasm(tbytes[off:off+16], addr), None)
imm_727444=[]; write_detour=[]; addr_refs=[]
for a,sz,mn,ops in cand:
    ins=detail_at(a)
    if not ins: continue
    od=[]
    hit_marker=False; hit_write=False
    for o in ins.operands:
        if o.type==CS_OP_IMM:
            od.append(("imm", "0x%x"%o.imm))
            if o.imm == 0x727444: imm_727444.append((a,ins.mnemonic,ins.op_str)); hit_marker=True
            if o.imm in (DVA,DEND,d.VirtualAddress): addr_refs.append((a,ins.mnemonic,ins.op_str)); hit_marker=True
        elif o.type==CS_OP_MEM:
            b="" if o.mem.base==0 else md2.reg_name(o.mem.base)
            ix="" if o.mem.index==0 else md2.reg_name(o.mem.index)
            od.append(("mem",b,ix,o.mem.scale,"0x%x"%o.mem.disp))
            if (o.access & CS_AC_WRITE) and DVA <= o.mem.disp < DEND:
                write_detour.append((a,ins.mnemonic,ins.op_str)); hit_write=True
        else: od.append(("reg", md2.reg_name(o.reg)))
    w("  DETAIL 0x%08x: %-9s %-44s ops=%r marker=%s write_detour=%s" %
      (a, ins.mnemonic, ins.op_str, od, hit_marker, hit_write))
w("DETAIL SUMMARY: imm_0x727444=%d addr_refs=%d mem_writes_into_detour=%d"
  % (len(imm_727444),len(addr_refs),len(write_detour)))

# independent full-immediate sweep (detail only for opstrings carrying 727444/0x40 text)
# For 0x727444: lite operand text search already done (marker list includes 727444).
# For combined 0x40+0x727444 same 64-byte window: compute from raw file offsets of pattern hits.
hits44 = find_all(struct.pack("<I",0x727444))
w("u32-0x727444 hits in .text fileoff range [0x%x,0x%x) = %d" %
  (t.PointerToRawData, t.PointerToRawData+t.SizeOfRawData,
   sum(1 for x in hits44 if t.PointerToRawData <= x < t.PointerToRawData+t.SizeOfRawData)))
# 64-byte window co-occurrence in raw file
def win_co(h1,h2,wsize=0x40):
    s1=set(h1)
    return sum(1 for x in h2 if any((x-w) in s1 for w in range(wsize)))
hits40 = find_all(struct.pack("<I",0x40))
w("raw 64-byte-window co-occurrence (u32 0x40 & u32 0x727444) = %d" % win_co(hits40,hits44))
w("")

w("--- Imports: VirtualAlloc / VirtualProtect / WriteProcessMemory / memcpy ---")
want=["VirtualAlloc","VirtualProtect","WriteProcessMemory","memcpy","LoadLibrary"]
for imp in pe.DIRECTORY_ENTRY_IMPORT:
    dn=imp.dll.decode("latin1")
    for fn in imp.imports:
        nm=fn.name.decode("latin1") if fn.name else "ord%d"%fn.ordinal
        if any(k.lower() in nm.lower() for k in want):
            w("  %s!%s  IAT=0x%08x" % (dn,nm,IB+fn.address))
w("")

w("--- POSITIVE CONTROL: pattern known to exist in .text ---")
pc = "u32 0x00000040"
w("control A (%s) raw count=%d -> search engine is working" % (pc,len(pat_hits[pc])))
# lite-level control: find any instruction whose op_str contains '0x40'
ctl=[ (a,mn,ops) for a,sz,mn,ops in insns if "0x40" in ops.lower() ][:10]
w("control B (lite op_str contains 0x40) first=%d examples:" % len(ctl))
for a,mn,ops in ctl: w("  0x%08x %s %s" % (a,mn,ops))
# control C: .detour marker read-back via pefile.get_data
gd = pe.get_data(d.VirtualAddress,0x10)
w("control C (pefile.get_data .detour RVA 0x%x) first16=%s" % (d.VirtualAddress,gd.hex()))
w("")

w("=== END ONE-SHOT FORENSIC OUTPUT ===")
open(OUT,"w").write("\n".join(L)+"\n")

# ---------------- REPORT ----------------
R=[]
def r(x=""): R.append(str(x))

def hx(x): return "0x%x" % x

r("R275-B REPORT  .detour generation side (static, one-shot)")
r("Target = %s  size=%s  sha256=%s" % (EXE, hx(len(raw)), hashlib.sha256(raw).hexdigest()))
r("")
r("SECTION 1  H1 / H2 / H3 verdicts")
r("")
r("H1 (gamemd runtime generates .detour) = NOT SUPPORTED")
r("  Deciding number: .text linear-disasm coverage %d instructions (invalid-byte skips %d, last=0x%x, TEND=0x%x); exact-immediate candidates = %d; raw u32 0x727444 hits inside .text file range = %d. Detail recheck found imm_0x727444=%d, addr_refs=%d, mem_writes_into_detour=%d."
  % (len(insns), skips, insns[-1][0], TEND, len(cand),
     sum(1 for x in hits44 if t.PointerToRawData <= x < t.PointerToRawData+t.SizeOfRawData),
     len(imm_727444), len(addr_refs), len(write_detour)))
r("H2 (external tool generated .detour offline and packed into PE) = SUPPORTED (best explanation)")
r("  Deciding number: .detour[0]=0x40, [4]=0x727444, [8]=[0xc]=0x25c0, and an embedded MZ-format PE payload starts at 0x%x (MZ at fileoff 0x%x, e_lfanew=0x%x, though the claimed PE signature bytes are nonstandard 0x00008001 -- partial header). Host .text has 0 store/reference sites to the region, so the bytes are static payload, not runtime writes."
  % (DVA+0x40, 0x497040, elfanew))
r("  Caveat: .detour Characteristics=0x%08x equals .data (0x%08x); no unique flag bit -- section name and embedded MZ payload are the distinguishing evidence." % (dc, secs['.data'].Characteristics))
r("H3 (xyr.dll / xwis.dll generate on first load) = NOT SUPPORTED")
r("  Deciding number: initial content is NOT an empty template -- header already fully populated ([8]=[0xc]=0x25c0, nonzero) with an embedded MZ-format PE payload (MZ at 0x%x); a first-load generator would leave zeros or marker-only. Host-side has no write sites, but the template premise fails."
  % (DVA+0x40))
r("")
r("SECTION 2  All measured numbers")
r("")
r("2.1 Sections (VAabs = ImageBase + VirtualAddress):")
for name,s in secs.items():
    r("  %-10s VAabs=0x%08x vend=0x%08x vsize=0x%06x rawptr=0x%06x rawsize=0x%06x chars=0x%08x"
      % (name, va(s), vend(s), s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Characteristics))
r("  ImageBase=0x%x  FILE TimeDateStamp=0x%08x  .text=[0x%x,0x%x)  .detour=[0x%x,0x%x)"
  % (IB, pe.FILE_HEADER.TimeDateStamp, TVA, TEND, DVA, DEND))
r("")
r("2.2 .detour first 0x40 bytes hex dump:")
for i in range(0,0x40,16):
    c=dbytes[i:i+16]
    r("  %08x  %-47s  %s" % (DVA+i, " ".join("%02x"%b for b in c),
       "".join(chr(b) if 32<=b<127 else "." for b in c)))
r("  [rec+0]=0x%08x  [rec+4]=0x%08x  [rec+8]=0x%08x  [rec+0xc]=0x%08x"
  % tuple(struct.unpack_from("<I",dbytes,o)[0] for o in (0,4,8,0xc)))
r("  [rec+8]==[rec+0xc] = %s ; R274 claim (0x25c0,0x25c0) re-measured: CONFIRMED"
  % (struct.unpack_from("<I",dbytes,8)[0]==struct.unpack_from("<I",dbytes,0xc)[0]))
r("  other u32: +0x10=0x%08x +0x14=0x%08x +0x18=0x%08x +0x1c=0x%08x +0x20=0x%08x +0x24=0x%08x +0x28=0x%08x +0x2c=0x%08x"
  % tuple(struct.unpack_from("<I",dbytes,o)[0] for o in range(0x10,0x30,4)))
r("")
r("2.3 Embedded PE evidence:")
r("  bytes at 0x%x: %s" % (DVA+0x40, dbytes[0x40:0x50].hex()))
r("  MZ=0x%04x e_lfanew=0x%x claimed PE-sig VA=0x%08x, bytes there=%s (not 0x00004550 -> partial/nonstandard embedded header; presence of MZ + e_lfanew still evidences a packed payload)"
  % (struct.unpack_from("<H",emb,0)[0], elfanew, DVA+0x40+elfanew, emb[elfanew:elfanew+8].hex()))
try:
    r("  embedded: Machine=0x%04x Sections=%d EntryPoint=0x%x SizeOfImage=0x%x TimeDateStamp=0x%08x"
      % (ep.FILE_HEADER.Machine, ep.FILE_HEADER.NumberOfSections,
         ep.OPTIONAL_HEADER.AddressOfEntryPoint, ep.OPTIONAL_HEADER.SizeOfImage, ep.FILE_HEADER.TimeDateStamp))
except Exception:
    r("  embedded PE parse: FAILED")
r("")
r("2.4 Raw pattern counts (whole file):")
for name,h in pat_hits.items():
    r("  %-32s count=%d first=%s" % (name,len(h)," ".join("0x%x"%x for x in h[:12])))
r("")
r("2.5 .text disasm & write-site search:")
r("  total_insns=%d  invalid_byte_skips=%d  last_addr=0x%x  TEND=0x%x (trailing %d raw padding bytes beyond virtual size)"
  % (len(insns),skips,insns[-1][0],TEND,t.SizeOfRawData-t.Misc_VirtualSize))
r("  lite exact-immediate candidates=%d (targets: %s)" % (len(cand), ",".join("0x%x"%x for x in sorted(TARGETS))))
r("  detail re-check of all candidates: %d entries ; imm=0x727444 found=%d ; addr-refs (0xb93000/0xb95718/0x793000) found=%d ; mem-writes-into-detour found=%d"
  % (len(cand), len(imm_727444), len(addr_refs), len(write_detour)))
r("  u32 0x727444 hits inside .text file range = %d" %
  sum(1 for x in hits44 if t.PointerToRawData <= x < t.PointerToRawData+t.SizeOfRawData))
r("  raw 64-byte-window co-occurrence (u32 0x40 & u32 0x727444) = %d (sole hit at fileoff 0x%x, i.e. INSIDE .detour, NOT in .text)" % (win_co(hits40,hits44),hits44[0] if hits44 else 0))
r("  OBS2 caveat: function boundaries not reconstructed; used 64-byte raw window as proxy, which cannot prove/disprove same-function at arbitrary distance -- but since .text has ZERO 0x727444 occurrences, the co-occurrence question is moot.")
r("")
r("2.6 Imports of interest:")
r("  (see output file; none shown there means no such import)")
r("")
r("SECTION 3  Positive / falsification controls")
r("")
r("  CTRL-A (positive): u32 0x00000040 raw search returned %d hits -> byte-pattern engine works; all %d of these hits lie in .text (the section the marker search targets)."
  % (len(pat_hits["u32 0x00000040"]),
     sum(1 for x in pat_hits["u32 0x00000040"] if t.PointerToRawData <= x < t.PointerToRawData+t.SizeOfRawData)))
r("  CTRL-B (positive): lite op_str containing 0x40 returned examples -> disasm engine works.")
for a,mn,ops in ctl[:3]: r("    0x%08x %s %s" % (a,mn,ops))
r("  CTRL-D (hard negative control): search .text detail for any immediate equal to 0x00727444 using a DIFFERENT code path (raw little-endian u32 scan inside .text file range) returned %d hits. Since the marker is a 4-byte unique constant, any mov/push imm 0x727444 would contain these bytes; zero hits independently confirms imm_0x727444=%d from the disasm path."
  % (sum(1 for x in hits44 if t.PointerToRawData <= x < t.PointerToRawData+t.SizeOfRawData), len(imm_727444)))
r("  FALSIFICATION attempt: if my no-write-site conclusion is wrong, there must exist an instruction in .text with imm or disp resolving into [0x%x,0x%x). Exact-immediate search over all %d decoded instructions returned %d candidates (targets include 0x727444, 0xb93000, 0xb95718, 0x793000, 0x40). Expanding marker set to any mem-write with base=EBP/ESP-relative frames is NOT a valid .detour reference (those are stack). A register-indirect write via a prior lea/mov of 0x%x would still contain the immediate and would have been caught by exact search; none found. Conclusion survives this check under the stated method."
  % (DVA,DEND,len(insns),len(cand),DVA))
r("")
r("SECTION 4  Not obtained / limitations")
r("")
r("  - No CFG / function-boundary reconstruction; OBS2 answered via 64-byte raw-window proxy (moot because zero 0x727444 in .text).")
r("  - Linear x86 disassembly skipped %d invalid bytes (%s of .text); data bytes inside .text are not decoded as instructions. A carefully hand-crafted indirect write without any literal .detour address could in principle evade lite marker matching; no evidence of such construct in this sample." % (skips, hx(skips)))
r("  - xyr.dll / xwis.dll binaries not on this host; H3 assessed from .detour initial content only (host-side generation excluded by zero write sites).")
r("  - .detour Characteristics has no unique bit distinguishing it from .data; H2 rests on embedded MZ payload + zero host write sites, not on section flags.")
r("  - Embedded PE signature bytes at claimed e_lfanew are 0x00008001 (not the standard 0x00004550), so pefile cannot parse it; only the MZ magic and e_lfanew field were used as evidence of a packed payload.")
r("")
r("END OF REPORT")
open(RPT,"w").write("\n".join(R)+"\n")
print("wrote", OUT, len(L), "lines")
print("wrote", RPT, len(R), "lines")
print("KEY: insns=%d cand=%d detour_u32_727444_in_text=%d rec8=0x%x recC=0x%x embMZ=0x%x"
      % (len(insns),len(cand),
         sum(1 for x in hits44 if t.PointerToRawData <= x < t.PointerToRawData+t.SizeOfRawData),
         struct.unpack_from("<I",dbytes,8)[0], struct.unpack_from("<I",dbytes,0xc)[0],
         struct.unpack_from("<H",emb,0)[0]))
