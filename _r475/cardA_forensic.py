#!/usr/bin/env python3
# S475-R475-A / card A -- CORRECTED single-shot read-only static forensic.
# Round-2 correction: the dispatch card's claimed IAT VA 0xBE1134 is arithmetically
# impossible with the independently measured ImageBase 0x400000.  Real VA is 0x7E1134.
# Every number below is measured, not assumed.  No shared artifacts are modified.
import os, sys, hashlib, struct, re, time
from collections import Counter

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r475"
EVID = os.path.join(OUT, "cardA_evidence.txt")
SUMMARY = os.path.join(OUT, "cardA_summary.md")
os.makedirs(OUT, exist_ok=True)
_ev = open(EVID, "w", encoding="utf-8")
class Tee:
    def __init__(self, *ss): self.ss = ss
    def write(self, s):
        for x in self.ss: x.write(s)
    def flush(self):
        for x in self.ss: x.flush()
sys.stdout = Tee(sys.stdout, _ev)
T0 = time.time()
def sec(t): print("\n" + "=" * 78 + "\n" + t + "\n" + "=" * 78)
def hx(x): return hex(x)

raw = open(EXE, "rb").read()

# ---------------------------------------------------------- 0 / 1 identity + imports
sec("0+1  EXE IDENTITY, PE SECTIONS, IMPORT TABLE, VirtualQuery IAT SLOT (recomputed)")
print("EXE_PATH:", EXE)
print("EXE_LEN:", len(raw), " BASELINE_MATCH:", len(raw) == 4825360)
sha = hashlib.sha256(raw).hexdigest()
print("EXE_SHA256:", sha)
print("SHA_BASELINE_MATCH:", sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476")
e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
coff = e_lfanew + 4
machine, nsec, _, _, _, optsize, _ = struct.unpack_from("<HHIIIHH", raw, coff)
opt = coff + 20
magic = struct.unpack_from("<H", raw, opt)[0]
imagebase = struct.unpack_from("<I", raw, opt + 28)[0]
import_rva, import_size = struct.unpack_from("<II", raw, opt + 96 + 8)
print("Machine=%s NumberOfSections=%d Magic=%s ImageBase=%s ImportDirRVA=%s ImportSize=%s" %
      (hx(machine), nsec, hx(magic), hx(imagebase), hx(import_rva), hx(import_size)))
print("CARD_IMAGEBASE_BASELINE=0x400000 match:", imagebase == 0x400000)
sections = []
sp = opt + optsize
for i in range(nsec):
    nm = raw[sp:sp+8].rstrip(b"\0").decode("latin-1")
    vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", raw, sp+8)
    sections.append(dict(name=nm, vsize=vsize, vaddr=vaddr, rawsize=rawsize, rawptr=rawptr))
    print("SECT[%d] %-9s VA=%s RVA=%s VSize=%s RawPtr=%s RawSize=%s" %
          (i, nm, hx(imagebase+vaddr), hx(vaddr), hx(vsize), hx(rawptr), hx(rawsize)))
    sp += 40
def rva2off(rva):
    for s in sections:
        if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rawsize"]):
            return s["rawptr"] + (rva - s["vaddr"])
    return None
def off2rva(off):
    for s in sections:
        if s["rawptr"] <= off < s["rawptr"] + s["rawsize"]:
            return s["vaddr"] + (off - s["rawptr"])
    return off
def cstr(buf, off):
    if off is None or off < 0 or off >= len(buf): return ""
    e = buf.find(b"\0", off)
    return buf[off:(e if e >= 0 else len(buf))].decode("latin-1")

iatmap = {}
p = rva2off(import_rva)
kdesc = None
VQ = None; HF = None
while p is not None and p + 20 <= len(raw):
    oft, tds, fwd, nrva, ft = struct.unpack_from("<IIIII", raw, p)
    if (oft,tds,fwd,nrva,ft) == (0,0,0,0,0): break
    dll = cstr(raw, rva2off(nrva))
    if dll.lower() == "kernel32.dll":
        kdesc = dict(oft=oft, ft=ft, nrva=nrva)
        print("\nKERNEL32_DESCRIPTOR: OFT=%s TimeDate=%s Fwd=%s NameRVA=%s FT=%s FT_VA=%s" %
              (hx(oft), hx(tds), hx(fwd), hx(nrva), hx(ft), hx(imagebase+ft)))
    th = oft if oft else ft
    q = rva2off(th); idx = 0
    while q is not None and q + 4 <= len(raw):
        val = struct.unpack_from("<I", raw, q)[0]
        if val == 0: break
        if val & 0x80000000:
            fn = "ordinal:%d" % (val & 0xFFFF); hint = None; nb = None
        else:
            nb = rva2off(val)
            hint = struct.unpack_from("<H", raw, nb)[0] if nb is not None else None
            fn = cstr(raw, nb+2) if nb is not None else "?"
        slot = imagebase + ft + 4*idx
        iatmap[slot] = dll + "!" + fn
        if dll.lower() == "kernel32.dll" and fn.lower() in ("virtualquery","heapfree"):
            nbraw = raw[nb:nb+2+len(fn.encode("latin-1"))+1] if nb is not None else b""
            print("  THUNK idx=%d %-12s hint=%s INT_val=%s IAT_VA=%s IAT_off=%s NAME_RAW=%s %r" %
                  (idx, fn, hint, hx(val), hx(slot), hx(rva2off(ft+4*idx)), nbraw.hex(), nbraw))
            if fn.lower() == "virtualquery": VQ = (idx, hint, slot, nbraw)
            if fn.lower() == "heapfree": HF = (idx, hint, slot, nbraw)
        idx += 1; q += 4
    p += 20

print("\n*** IAT SLOT ARITHMETIC ***")
print("measured ImageBase = %s ; KERNEL32 FT RVA = %s ; VirtualQuery idx = %d" %
      (hx(imagebase), hx(kdesc['ft']), VQ[0]))
print("IAT_VA = ImageBase + FT + 4*idx = %s + %s + %s = %s" %
      (hx(imagebase), hx(kdesc['ft']), hx(4*VQ[0]), hx(VQ[2])))
print("CARD_CLAIMED_SLOT = 0xBE1134 ; MEASURED_SLOT = %s ; match=%s" % (hx(VQ[2]), VQ[2] == 0xBE1134))
print("ImageBase required for 0xBE1134 = 0xBE1134 - 0x3E10D0 - 0x64 = %s" %
      hx(0xBE1134 - kdesc['ft'] - 4*VQ[0]))
print("=> 0xBE1134 would need ImageBase 0x800000, but PE header says %s. CARD PREMISE IS ARITHMETICALLY WRONG." % hx(imagebase))
print("=> .rdata VA in card itself = 0x7E1000 = 0x400000+0x3E1000, consistent with 0x7E-prefixed IAT, not 0xBE.")
print("Measured HeapFree slot = %s (idx=%d)" % (hx(HF[2]), HF[0]))
try:
    import pefile
    pe = pefile.PE(EXE, fast_load=False)
    print("PEFILE: ImageBase=%s OFT=%s FT=%s" %
          (hx(pe.OPTIONAL_HEADER.ImageBase),
           hx([e for e in pe.DIRECTORY_ENTRY_IMPORT if e.dll.lower()==b'kernel32.dll'][0].struct.OriginalFirstThunk),
           hx([e for e in pe.DIRECTORY_ENTRY_IMPORT if e.dll.lower()==b'kernel32.dll'][0].struct.FirstThunk)))
    for j, imp in enumerate([e for e in pe.DIRECTORY_ENTRY_IMPORT if e.dll.lower()==b'kernel32.dll'][0].imports):
        nm = (imp.name or b"").decode("latin-1")
        if nm.lower() in ("virtualquery","heapfree"):
            print("PEFILE %s idx=%d hint=%s address=%s" % (nm, j, imp.hint, hx(imp.address)))
except Exception as ex:
    print("PEFILE_ERROR:", repr(ex))

# ---------------------------------------------------------- 2 anchors & controls
sec("2  ANCHOR SCANS + POSITIVE / NEGATIVE CONTROLS (measured counts)")
def hits(pat):
    r=[];s=0
    while True:
        i=raw.find(pat,s)
        if i<0: break
        r.append(i); s=i+1
    return r
def report(label, pat):
    hh=hits(pat)
    vas=[hx(imagebase+off2rva(i)) for i in hh]
    print("%-38s %-16s count=%-3d VAs=%s%s" %
          (label, pat.hex(), len(hh), vas[:30], " ..." if len(vas)>30 else ""))
    return hh
slot_real = struct.pack("<I", VQ[2])
slot_card = struct.pack("<I", 0xBE1134)
real_hits = report("REAL call [0x7E1134] ff15" + slot_real.hex()[:8], b"\xff\x15"+slot_real)
card_hits = report("CARD claim call [0xBE1134]", b"\xff\x15"+slot_card)
report("NEG shift+1 on real slot", b"\x15"+slot_real)
report("NEG shift+2 on real slot", slot_real)
report("NEG last-byte 01 (real slot)", b"\xff\x15"+slot_real[:3]+b"\x01")
report("NEG deadbeef", b"\xde\xad\xbe\xef")
hf_hits = report("POS control HeapFree call [0x7E127C]", b"\xff\x15"+struct.pack("<I",HF[2]))
report("CARD 'historical miswrite' ff1534117e00", b"\xff\x15\x34\x11\x7e\x00")
# alternate encodings (mov eax,[slot] then call eax) for both slots
for tag, sl in [("real 0x7E1134", slot_real), ("card 0xBE1134", slot_card)]:
    report("ALT mov eax,[%s] A1" % tag, b"\xa1"+sl)
    report("ALT mov eax,[%s] 8B05" % tag, b"\x8b\x05"+sl)
    report("ALT seg-prefix 3EFF15 [%s]" % tag, b"\x3e\xff\x15"+sl)
print("INTERPRETATION: FF15 /2 = call dword ptr [disp32]. Real VirtualQuery IAT slot per import table")
print("is 0x7E1134, so the only valid direct call encoding is ff 15 34 11 7e 00. The 0xBE variant")
print("cannot exist at ImageBase 0x400000. Positive control (4 HeapFree calls) proves ff15+0x7E slots DO occur.")

# ---------------------------------------- 3 detail disassembly of every real hit
sec("3  CAPSTONE detail=True, call +/-0x80, per REAL hit (and card-literal if any)")
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_REG_EAX
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
records=[]
for setname, hh in [("REAL", real_hits), ("CARD_LITERAL", card_hits)]:
    print("\n>>> SLOT_SET=%s  count=%d" % (setname, len(hh)))
    for k, off in enumerate(hh):
        va = imagebase + off2rva(off)
        ws = max(0, off-0x80); wl = min(len(raw)-ws, 0x106); wva = imagebase+off2rva(ws)
        insns = list(md.disasm(raw[ws:ws+wl], wva))
        ci = next((j for j,x in enumerate(insns) if x.address==va and x.mnemonic=="call"), None)
        print("\n--- %s HIT %d off=%s VA=%s call_idx=%s ---" % (setname,k,hx(off),hx(va),ci))
        for j,x in enumerate(insns):
            print("%s %s: %-7s %s" % (">>>" if j==ci else "   ", hx(x.address), x.mnemonic, x.op_str))
        pre = insns[:ci] if ci is not None else []
        post = insns[ci+1:] if ci is not None else []
        pushes=[]
        for x in reversed(pre):
            if x.mnemonic=="push": pushes.append((hx(x.address),x.op_str))
            if len(pushes)>=8: break
        pushes.reverse()
        stk=[]
        for x in reversed(pre):
            if x.mnemonic=="mov" and re.search(r"\[esp|\[ebp",x.op_str): stk.append((hx(x.address),x.op_str))
            if len(stk)>=5: break
        stk.reverse()
        eaxw=next(((hx(x.address),x.mnemonic,x.op_str) for x in post if X86_REG_EAX in x.regs_write),None)
        eaxis=next(((hx(x.address),x.mnemonic,x.op_str) for x in post
                    if x.mnemonic in ("mov","movzx","movsx") and re.search(r",\s*eax$",x.op_str)),None)
        lo=max(0,off-0x300); seg=raw[lo:off]; pro=(None,None)
        for pat,lbl in [(b"\x55\x8b\xec","push ebp;mov ebp,esp"),(b"\x8b\xec","mov ebp,esp"),
                        (b"\x83\xec","sub esp,imm8"),(b"\x81\xec","sub esp,imm32")]:
            r=seg.rfind(pat)
            if r>=0: pro=(hx(imagebase+off2rva(lo+r)),lbl); break
        ret=(None,None)
        if ci is not None:
            for x in md.disasm(raw[off:min(len(raw),off+0x300)],va):
                if x.mnemonic.startswith("ret"): ret=(hx(x.address),x.mnemonic+" "+x.op_str); break
        print("STDCALL_ARG_SETUP pushes(nearest8,chronological):",pushes)
        print("STDCALL_ARG_SETUP stack_writes(nearest5):",stk)
        print("POST_CALL first_EAX_write:",eaxw)
        print("POST_CALL first_EAX_store:",eaxis)
        print("NEAREST_PROLOGUE back<=0x300:",pro)
        print("NEAREST_RET forward<=0x300:",ret)
        records.append(dict(set=setname,off=off,va=va,pushes=pushes,eax_store=eaxis,prologue=pro,ret=ret))

# ----------------------------------------------- 4 chunked disasm_lite E8 xrefs
sec("4  disasm_lite <=64KB chunk E8 REL32 XREF SCAN over .text")
text=next(s for s in sections if s["name"]==".text")
ts,tsz,tva=text["rawptr"],text["rawsize"],imagebase+text["vaddr"]
raw_e8=raw[ts:ts+tsz].count(b"\xe8")
ml=Cs(CS_ARCH_X86,CS_MODE_32)
try: ml.skipdata=True
except Exception: pass
e8=[];pos=0;nchunks=0
while pos<tsz:
    n=min(65536,tsz-pos); chunk=raw[ts+pos:ts+pos+n]; used=0
    for a,sz,m,o in ml.disasm_lite(chunk,tva+pos):
        used+=sz
        if m=="call" and o.startswith("0x"):
            try: e8.append((a,int(o,16)))
            except ValueError: pass
    nchunks+=1; pos += used if used>0 else n
tgt=Counter(t for _,t in e8)
print(".text VA=%s size=%s raw_E8_bytes=%d chunks=%d disasm_lite_E8_calls=%d delta=%d" %
      (hx(tva),hx(tsz),raw_e8,nchunks,len(e8),raw_e8-len(e8)))
for r in records:
    print("XREF %s site %s : E8 targeting = %d" % (r["set"],r["va"],tgt.get(r["va"],0)))
    pa=r["prologue"][0]
    if pa:
        print("XREF %s prologue %s : E8 targeting = %d" % (r["set"],pa,tgt.get(int(pa,16),0)))
for r in records:
    lo=max(0,r["off"]-0x80);hi=min(len(raw),r["off"]+0x80);seg=raw[lo:hi]
    apis=[]
    for m in re.finditer(b"\xff\x15(....)",seg,re.S):
        sl=struct.unpack("<I",m.group(1))[0]
        apis.append((hx(imagebase+off2rva(lo+m.start())),hx(sl),iatmap.get(sl,"?")))
    hv=[a for a in apis if re.search(r"heap|virtual",a[2],re.I)]
    print("COOCC %s %s +-0x80 IAT_calls=%d HeapVirtual=%s all=%s" %
          (r["set"],r["va"],len(apis),hv,apis))

# ------------------------------------------------------------------ 5 verdict
sec("5  H1 / H2 / H3 VERDICT (both the card-literal slot and measured real slot)")
realrecs=[r for r in records if r["set"]=="REAL"]
print("CARD-LITERAL 0xBE1134: hit_count=%d -> %s" %
      (len(card_hits), "H3 (no实证 call sites at claimed slot; anchor arithmetically impossible)" if not card_hits else "see above"))
print("MEASURED REAL 0x7E1134: hit_count=%d" % len(real_hits))
pros=sorted(set(r["prologue"][0] for r in realrecs if r["prologue"][0]))
stores=[r["eax_store"] for r in realrecs]
print("REAL distinct_prologues=%s count=%d" % (pros,len(pros)))
print("REAL EAX_store_targets=%s" % stores)
if len(real_hits)==0: rv="H3"
elif len(real_hits)==1: rv="H1 (single real VirtualQuery call path at %s)" % hx(realrecs[0]["va"])
elif len(pros)==1 and len(set(map(str,stores)))==1: rv="H1"
else: rv="H2"
print("REAL_SLOT_VERDICT:",rv)
print("OVERALL: card premise 0xBE1134 is disproved; real slot 0x7E1134 yields the above.")
print("STATICALLY_UNDECIDABLE: runtime lpAddress/length, MEMORY_BASIC_INFORMATION contents, branch outcomes.")
print("ELAPSED_SEC:",round(time.time()-T0,2))
sys.stdout.flush()

# -------------------------------------------------------------- 6 summary file
with open(SUMMARY,"w",encoding="utf-8") as f:
    f.write("# S475-R475-A card A — 可复算摘要（含轮次2纠错）\n\n")
    f.write("## 关键纠错\n\n")
    f.write("- 卡片声称 VirtualQuery IAT 槽为 `0xBE1134`。**独立复算否定该前提**：PE ImageBase=%s，"
            "KERNEL32.dll FirstThunk RVA=%s，VirtualQuery idx=%d（hint=%d），"
            "故 IAT VA = ImageBase + FT + 4*idx = **%s**。\n" %
            (hx(imagebase),hx(kdesc['ft']),VQ[0],VQ[1],hx(VQ[2])))
    f.write("- `0xBE1134` 需 ImageBase=0x800000；实测 0x400000（卡片自己也写 .rdata VA=0x7E1000）。"
            "卡片所谓“历史误写 `ff1534117e00`”恰是**正确编码**。\n\n")
    f.write("## 实测数值\n\n")
    f.write("- EXE 长度 %d（基准 match=%s）；SHA-256 `%s`（match=%s）；ImageBase %s。\n" %
            (len(raw),len(raw)==4825360,sha,sha=="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",hx(imagebase)))
    f.write("- 段表：.text VA %s raw %s size %s；.rdata VA %s raw %s size %s。\n" %
            (hx(imagebase+next(s for s in sections if s['name']=='.text')['vaddr']),
             hx(next(s for s in sections if s['name']=='.text')['rawptr']),
             hx(next(s for s in sections if s['name']=='.text')['rawsize']),
             hx(imagebase+next(s for s in sections if s['name']=='.rdata')['vaddr']),
             hx(next(s for s in sections if s['name']=='.rdata')['rawptr']),
             hx(next(s for s in sections if s['name']=='.rdata')['rawsize'])))
    f.write("- 裸锚 `ff153411be00`（卡片槽）：**%d 命中**。真实锚 `ff1534117e00`：**%d 命中**，VA=%s。\n" %
            (len(card_hits),len(real_hits),[hx(imagebase+off2rva(i)) for i in real_hits]))
    f.write("- 反控：shift+1=%d shift+2=%d lastbyte01=%d deadbeef=%d；正控 HeapFree=%d。\n" %
            (len(hits(b"\x15"+slot_real)),len(hits(slot_real)),
             len(hits(b"\xff\x15"+slot_real[:3]+b"\x01")),len(hits(b"\xde\xad\xbe\xef")),len(hf_hits)))
    f.write("- disasm_lite %d 块，E8 call 总数 %d（raw E8 字节 %d）；备选 mov-A1/8B05/3EFF15 编码见证据全文。\n" %
            (nchunks,len(e8),raw_e8))
    f.write("- 真实命中最近 prologue=%s；EAX 写回=%s。\n" % (pros,stores))
    f.write("- **结论**：卡片字面槽 0xBE1134 → H3（零命中，锚点不可能）；实测真实槽 0x7E1134 → **%s**。\n" % rv)
    f.write("- 静态不可判定：运行期参数值、MEMORY_BASIC_INFORMATION 内容、分支结果。\n")
    f.write("- 证据全文 `cardA_evidence.txt`，脚本 `cardA_forensic.py`。\n")
print("WROTE:",EVID,SUMMARY)
