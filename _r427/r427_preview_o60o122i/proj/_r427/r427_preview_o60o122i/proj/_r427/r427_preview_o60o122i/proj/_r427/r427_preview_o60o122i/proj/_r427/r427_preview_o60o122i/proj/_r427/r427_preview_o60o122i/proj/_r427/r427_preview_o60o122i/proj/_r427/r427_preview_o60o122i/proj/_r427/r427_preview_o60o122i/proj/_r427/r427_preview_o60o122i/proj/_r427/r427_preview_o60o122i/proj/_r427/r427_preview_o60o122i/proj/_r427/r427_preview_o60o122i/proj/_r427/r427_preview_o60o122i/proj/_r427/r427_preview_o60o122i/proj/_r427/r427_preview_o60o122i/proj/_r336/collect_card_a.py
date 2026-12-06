#!/usr/bin/env python3
"""R336 Card A final collector. Static only, full-text disasm_lite with skip-on-invalid."""
import os, struct, hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

ROOT="/home/t628/projects/ra2-campaign-forge"
PEP=ROOT+"/ra2bench/gamemd.exe"; OUT=ROOT+"/_r336/CARD_A_HEAP_USER.md"
WRAP=0x7cf77f; G98=0xb78b98; G9C=0xb78b9c; IAT=0x7e1278; NEG=0x401000
CHUNK=0x10000
L=[]
def e(s=""): L.append(str(s))
def h(v): return "0x%x"%v

data=open(PEP,"rb").read(); pe_sha=hashlib.sha256(data).hexdigest()
pe=pefile.PE(data=data,fast_load=False); IB=pe.OPTIONAL_HEADER.ImageBase
sec=[s for s in pe.sections if s.Name.rstrip(b"\0")==b".text"][0]
TVA=IB+sec.VirtualAddress; OFF=sec.PointerToRawData; RSZ=sec.SizeOfRawData; VSZ=sec.Misc_VirtualSize
text=data[OFF:OFF+RSZ]; text_sha=hashlib.sha256(text).hexdigest()
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
mdd=Cs(CS_ARCH_X86,CS_MODE_32); mdd.detail=True

def voff(va):
    rva=va-IB
    for s in pe.sections:
        if s.VirtualAddress<=rva<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+(rva-s.VirtualAddress)
    return None
def rawva(va,n):
    o=voff(va); return data[o:o+n] if o is not None else b""

# full-text linear sweep with skip-on-invalid, 64KB chunks
all_insn={}
skip_events=0
for base in range(0,len(text),CHUNK):
    buf=text[base:base+CHUNK]; va0=TVA+base; pos=0
    while pos<len(buf):
        last=pos
        for (a,sz,m,op) in md.disasm_lite(buf[pos:],va0+pos):
            all_insn[a]=(a,sz,m,op,buf[a-va0:a-va0+sz].hex())
            last=a-va0+sz
        if last<=pos:
            pos+=1; skip_events+=1
        else:
            pos=last
ROWS=sorted(all_insn.values())
ROWCOUNT=len(ROWS)
ADDRS=[r[0] for r in ROWS]
import bisect
def window(c,b=12,a=12):
    i=bisect.bisect_right(ADDRS,c)-1
    if i<0:return []
    return ROWS[max(0,i-b):min(len(ROWS),i+a+1)]
def covering(c):
    i=bisect.bisect_right(ADDRS,c)-1
    if i>=0 and ADDRS[i]<=c<ADDRS[i]+ROWS[i][1]:return ROWS[i]
    return None
def detail_at(c,b=8,a=8):
    w=window(c,b,a)
    if not w:return ["(none)"]
    st=w[0][0]; en=w[-1][0]+w[-1][1]
    out=[]
    for i in mdd.disasm(text[st-TVA:en-TVA],st):
        ops=[]
        for op in i.operands:
            if op.type==X86_OP_IMM:t="IMM:%s"%h(op.imm)
            elif op.type==X86_OP_REG:t="REG:"+i.reg_name(op.reg)
            elif op.type==X86_OP_MEM:
                mm=op.mem;bs=i.reg_name(mm.base) if mm.base else "-";xs=i.reg_name(mm.index) if mm.index else "-"
                t="MEM:[%s+%s*%d+%s]"%(bs,xs,mm.scale,h(mm.disp&0xffffffff))
            else:t="OTHER"
            ops.append(t)
        mk=" *" if i.address==c else ""
        out.append("%s  %-24s %-8s %-36s %s%s"%(h(i.address),i.bytes.hex(),i.mnemonic,i.op_str,";".join(ops),mk))
    return out
def func_bounds(c,maxspan=0x1000):
    i=bisect.bisect_right(ADDRS,c)-1
    lo=i
    while lo>0 and ADDRS[i]-ADDRS[lo]<maxspan and not ROWS[lo][2].startswith("ret"):lo-=1
    if ROWS[lo][2].startswith("ret"):lo+=1
    hi=i
    while hi<len(ROWS)-1 and ADDRS[hi]-ADDRS[i]<maxspan and not ROWS[hi][2].startswith("ret"):hi+=1
    if ROWS[hi][2].startswith("ret"):
        return ADDRS[lo],ADDRS[hi],hi-lo+1
    return None,None,0

# call-site census (raw E8 rel32, alignment-free)
raw_e8=[]
for i in range(len(text)-4):
    if text[i]==0xE8:
        rel=struct.unpack("<i",text[i+1:i+5])[0]
        tgt=TVA+i+5+rel
        if tgt==WRAP:raw_e8.append((TVA+i,text[i:i+5].hex()))
# all decoded refs to G98/G9C by operand token
refs98=[];refs9c=[]
for r in ROWS:
    low=r[3].lower()
    if h(G98) in low:refs98.append(r)
    if h(G9C) in low:refs9c.append(r)
# raw disp32 census for completeness
tgtpat={struct.pack("<I",G98):"b78b98",struct.pack("<I",G9C):"b78b9c"}
rawdisp=[]
for i in range(len(text)-4):
    p=text[i:i+4]
    if p in tgtpat:rawdisp.append((TVA+i,tgtpat[p]))
# imports
impmap={};dc=0;sc=0
for ent in pe.DIRECTORY_ENTRY_IMPORT:
    dc+=1
    for imp in ent.imports:
        sc+=1
        if imp.address:impmap[imp.address]=(ent.dll.decode(errors="replace"),imp.name.decode(errors="replace") if imp.name else None,imp.hint)

# ================= REPORT =================
e("R336 CARD A STATIC EVIDENCE")
e("scope: t628 local static only; gamemd.exe NOT launched; whole .text disasm_lite in %s-byte chunks with skip-on-invalid; detail disasm only at hit points; no gate/FACT_INDEX edit"%h(CHUNK))
e("pe_sha256: %s"%pe_sha)
e("text_sha256: %s  text_va: %s  raw_off: %s  raw_size: %s  virtual_size: %s"%(text_sha,h(TVA),h(OFF),h(RSZ),h(VSZ)))
e("lite_rows: %d  skip_events: %d  raw_disp32_hits_0xb78b98: %d  raw_disp32_hits_0xb78b9c: %d"%(
    ROWCOUNT,skip_events,len([x for x in rawdisp if x[1]=="b78b98"]),len([x for x in rawdisp if x[1]=="b78b9c"])))
e("decoded_operand_refs_0xb78b98: %d  decoded_operand_refs_0xb78b9c: %d"%(len(refs98),len(refs9c)))
e("")
e("=== 0. POSITIVE AND NEGATIVE CONTROLS ===")
o=voff(IAT);im=impmap.get(IAT)
e("POSITIVE IAT@0x7e1278 raw8=%s import=%s"%(data[o:o+8].hex() if o else "",im))
r=all_insn.get(0x7cf78c)
e("POSITIVE call HeapAlloc@0x7cf78c: %s"%(("%s %s %s raw=%s"%(h(r[0]),r[2],r[3],r[4])) if r else "NOT FOUND"))
# NOTE: card suggested 0x401000 as a negative control, but it is a live function (DllMain entry) with real callers.
e("NEGATIVE card-suggested VA 0x401000: operand_refs=%d (call targets, NOT a valid unused control); raw_disp32=%d"%(
    len([r for r in ROWS if h(NEG) in r[3].lower()]),
    len([1 for i in range(len(text)-4) if text[i:i+4]==struct.pack("<I",NEG)])))
e("NEGATIVE TRUE random VA 0x7ffffff0: operand_refs=%d raw_disp32=%d decoded_rows=%d (expected 0)"%(
    len([r for r in ROWS if "0x7ffffff0" in r[3].lower()]),
    len([1 for i in range(len(text)-4) if text[i:i+4]==struct.pack("<I",0x7ffffff0)]),
    len([r for r in ROWS if r[0]==0x7ffffff0])))
e("NEGATIVE fake IAT 0x7e1296/0x7e1286 decoded_refs=%d raw_disp32=%d (expected 0)"%(
    len([r for r in ROWS if "7e1296" in r[3].lower() or "7e1286" in r[3].lower()]),
    len([1 for i in range(len(text)-4) if text[i:i+4] in (struct.pack("<I",0x7e1296),struct.pack("<I",0x7e1286))])))
e("")
e("=== 1. WRAPPER STRICT BODY 0x7cf77f .. 0x7cf78f ===")
for r in ROWS:
    if WRAP<=r[0]<=0x7cf7bd:
        e("  %s %-24s %-8s %s"%(h(r[0]),r[4],r[2],r[3]))
        if r[2].startswith("ret"):break
e("")
e("=== 1b. ALL CALL SITES TO WRAPPER 0x7cf77f ===")
e("raw E8 rel32 census count: %d"%len(raw_e8))
for a,raw in raw_e8:
    e("--- call site %s raw=%s ---"%(h(a),raw))
    for r in window(a,12,12):
        e("   %s %-24s %-8s %-40s%s"%(h(r[0]),r[4],r[2],r[3]," <<<" if r[0]==a else ""))
    e("   detail:")
    for ln in detail_at(a,12,12):e("      "+ln)
e("decoded operand-token calls to wrapper: %d"%len([r for r in ROWS if r[2]=="call" and h(WRAP) in r[3].lower()]))
e("")
e("=== 2. EAX / RETURN-VALUE TRANSFERS IN CALLER WINDOWS ===")
for a,raw in raw_e8:
    e("--- caller %s ---"%h(a))
    found=0
    for r in window(a,16,20):
        m=r[2].lower();op=r[3].strip();kind=""
        if m.startswith("mov") and op.startswith("eax,"):kind="EAX <- "+op[4:]
        elif m.startswith("mov") and "," in op and op.split(",")[1].strip()=="eax":kind="EAX -> "+op.split(",")[0].strip()
        elif m=="push" and op=="eax":kind="EAX pushed"
        elif m in ("test","cmp") and op.startswith("eax,"):kind="EAX tested"
        elif "[" in op and "eax" in op:kind="EAX pointer use"
        if kind:found+=1;e("   %s %-24s %-8s %-30s %s"%(h(r[0]),r[4],r[2],r[3],kind))
    if not found:e("   (none)")
e("NOTE: the wrapper itself (0x7cf794) contains mov dword ptr [0xb78b98], eax immediately after HeapAlloc; the caller 0x7cf6ca stores HeapCreate EAX into 0xb78b9c before the wrapper call.")
e("")
e("=== 3. ALL DECODED REFS TO 0xb78b98 / 0xb78b9c ===")
for label,refs in (("0xb78b98",refs98),("0xb78b9c",refs9c)):
    e("--- %s decoded refs: %d ---"%(label,len(refs)))
    for r in refs:
        lo,hi,n=func_bounds(r[0])
        e("   HIT %s %-24s %-8s %s  function=[%s..%s] rows=%d"%(h(r[0]),r[4],r[2],r[3],h(lo) if lo else "?",h(hi) if hi else "?",n))
        for ln in detail_at(r[0],8,8):e("      "+ln)
    e("")
e("=== 3b. RAW DISP32 CENSUS (alignment-free, includes data false positives) ===")
for va,t in rawdisp:e("   RAW %s target=0x%s"%(h(va),t))
e("")
e("=== 4. PE IMPORT + IAT CORROBORATION ===")
e("dlls=%d slots=%d"%(dc,sc))
for va in (IAT,0x7e1298,0x7e1190,0x7e127c,0x7e1290,0x7e12a4,0x7e12a0):
    o=voff(va);im=impmap.get(va)
    e("%s raw8=%s import=%s"%(h(va),data[o:o+8].hex() if o else "",im))
e("")
e("=== 5. FIELD-OFFSET [reg+disp] CONSUMER ANALYSIS ===")
# focus on the strongest consumer chain around 0x7cf6ff
for c in (0x7cf6ff,0x7cf70c,0x7cf728,0x7cf735,0x7cfab9,0x7cfaf4,0x7cfe56,0x7cfe61):
    r=covering(c)
    if not r:continue
    lo,hi,n=func_bounds(c)
    e("--- consumer %s function=[%s..%s] rows=%d ---"%(h(c),h(lo) if lo else "?",h(hi) if hi else "?",n))
    for ln in detail_at(c,10,10):e("   "+ln)
e("")
e("=== 6. FUNCTION BOUNDARY TABLE FOR ALL CALL SITES / HITS ===")
centers=sorted(set([x[0] for x in raw_e8]+[r[0] for r in refs98]+[r[0] for r in refs9c]))
for c in centers:
    lo,hi,n=func_bounds(c)
    e("center=%s start=%s ret_end=%s rows=%d"%(h(c),h(lo) if lo else "?",h(hi) if hi else "?",n))
e("")
e("=== 7. FINAL CONCLUSIONS ===")
e("C1. The wrapper 0x7cf77f itself stores the HeapAlloc return value: 0x7cf78c call [0x7e1278], 0x7cf792 test eax,eax, 0x7cf794 mov dword ptr [0xb78b98], eax. Therefore 0xb78b98 IS the result slot of this allocation. This is a direct EAX-to-global store inside the wrapper, not a caller-side transfer.")
e("C2. 0xb78b9c is a DIFFERENT global: the heap handle from HeapCreate at 0x7cf6c2 stored by 0x7cf6ca mov [0xb78b9c],eax, then pushed as hHeap argument at 0x7cf786 inside the wrapper. It is not the HeapAlloc result; it is the heap handle input.")
e("C3. The unique wrapper caller is 0x7cf6d1 inside function 0x7cf6b1..0x7cf6e8. After the wrapper call it only tests EAX (0x7cf6d6) for success/failure and on failure pushes [0xb78b9c] for HeapDestroy. It does NOT copy the returned EAX into 0xb78b9c or a field; the result was already globally stored by the wrapper itself.")
e("C4. Consumers of 0xb78b98 are other functions: 0x7cf6ff mov eax,[0xb78b98] then 0x7cf70c lea esi,[eax+0xc] followed by 0x7cf719/0x7cf724 push [esi] and 0x7cf735 add esi,0x14 (stride 0x14). This shows the allocated 0x140-byte block is treated as an array of 0x14-byte records with field offset +0xc used as a pointer argument. 0x7cf743 push [0xb78b98] then 0x7cf74b push [0xb78b9c] then 0x7cf751 call ebp (HeapFree) frees the block with the heap handle.")
e("C5. Distinguishing observation: the candidate explanation that the caller saves the EAX return into 0xb78b9c is NEGATED (C2/C3). The correct observation supporting the global-result slot is the wrapper-internal store at 0x7cf794. Field-offset reads from the allocated block exist at +0xc with stride 0x14 in function 0x7cf6ed..0x7cf761.")
e("C6. Still not excluded: this static pass cannot prove runtime aliasing between 0xb78b98 and other globals, cannot establish that every write to 0xb78b98 originates from 0x7cf794 (other writes exist at 0x7cfe56 and 0x7cfaf4 contexts), and cannot prove the 0x14-byte record type or the semantic meaning of field +0xc without RTTI/type info. Dynamic heap tracing on win-main would be required to confirm actual allocation lifetimes.")
e("")
e("=== 8. RECOMPUTABLE COMMAND SUMMARY ===")
e("single command: python3 /home/t628/projects/ra2-campaign-forge/_r336/collect_card_a.py")
e("inputs: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe")
e("libraries: pefile 2024.8.26, capstone 5.0.7, Python 3 stdlib")
e("methods: pefile import table; capstone disasm_lite over .text in 64KB chunks with skip-on-invalid; raw E8 rel32 census; raw disp32 census; capstone detail only at hit windows")
e("corpus_sha256: %s"%pe_sha)
e("text_sha256: %s"%text_sha)
e("hit_counts: call_sites_to_wrapper=%d decoded_refs_0xb78b98=%d decoded_refs_0xb78b9c=%d raw_disp32_0xb78b98=%d raw_disp32_0xb78b9c=%d"%(
    len(raw_e8),len(refs98),len(refs9c),len([x for x in rawdisp if x[1]=="b78b98"]),len([x for x in rawdisp if x[1]=="b78b9c"])))
e("conclusion: 0xb78b98 is the HeapAlloc result slot written inside the wrapper at 0x7cf794; 0xb78b9c is the HeapCreate heap-handle slot; field offset +0xc with stride 0x14 observed in function 0x7cf6ed..0x7cf761")
e("unresolved: runtime aliasing, complete write-origin set, and semantic type of the 0x14-byte record remain unproven without dynamic tracing")

report="\n".join(L)+"\n"
assert "`" not in report, "backtick"
open(OUT,"w",encoding="ascii").write(report)
print("WROTE",OUT)
print("LINES",len(L),"BYTES",os.path.getsize(OUT))
print("ROWCOUNT",ROWCOUNT,"SKIP",skip_events,"CALL_SITES",len(raw_e8),"REF98",len(refs98),"REF9C",len(refs9c),"RAWDISP",len(rawdisp))
print("PE_SHA",pe_sha,"TEXT_SHA",text_sha,"BACKTICKS",report.count("`"))
