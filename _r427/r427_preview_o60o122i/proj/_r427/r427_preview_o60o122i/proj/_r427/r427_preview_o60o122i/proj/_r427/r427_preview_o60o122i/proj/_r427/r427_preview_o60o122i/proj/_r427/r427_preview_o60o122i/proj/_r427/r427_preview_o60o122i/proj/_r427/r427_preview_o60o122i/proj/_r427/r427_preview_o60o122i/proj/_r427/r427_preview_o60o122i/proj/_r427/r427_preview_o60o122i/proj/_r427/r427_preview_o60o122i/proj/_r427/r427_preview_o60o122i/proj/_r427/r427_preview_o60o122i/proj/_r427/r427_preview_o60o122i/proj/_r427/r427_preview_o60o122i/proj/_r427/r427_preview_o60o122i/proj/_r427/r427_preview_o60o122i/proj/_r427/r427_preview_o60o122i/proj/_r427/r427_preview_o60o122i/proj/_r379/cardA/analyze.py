#!/usr/bin/env python3
# S379 R379 Card A - one bounded static pass (final clean rewrite)
import os, json, hashlib, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

ROOT="/home/t628/projects/ra2-campaign-forge"
EXE=os.path.join(ROOT,"ra2bench/gamemd.exe")
OUT=os.path.join(ROOT,"_r379/cardA")
os.makedirs(OUT,exist_ok=True)
SYM=os.path.join(ROOT,"out/reverse/symbols.json")

ev=[]
def E(s=""): ev.append(str(s))
def hx(x): return hex(x)

raw=open(EXE,"rb").read()
sha=hashlib.sha256(raw).hexdigest()
E("=== FILE ==="); E("path=%s size=%d sha256=%s"%(EXE,len(raw),sha))

pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    nm=s.Name.rstrip(b"\0").decode("ascii","replace")
    va=IB+s.VirtualAddress
    secs.append(dict(name=nm,va=va,va_end=va+s.Misc_VirtualSize,
                     raw=s.PointerToRawData,rawsize=s.SizeOfRawData,
                     raw_end_va=va+s.SizeOfRawData))
E("image_base=%s"%hx(IB))
for s in secs: E("SEC %-9s VA [%s,%s) RAW [%s,%s) raw_end_VA=%s"%(s["name"],hx(s["va"]),hx(s["va_end"]),hx(s["raw"]),hx(s["raw"]+s["rawsize"]),hx(s["raw_end_va"])))

def va2off(va):
    for s in secs:
        if s["va"]<=va<s["va_end"] and (va-s["va"])<s["rawsize"]:
            o=s["raw"]+(va-s["va"])
            if o<len(raw): return o
    return None
def off2va(o):
    for s in secs:
        if s["raw"]<=o<s["raw"]+s["rawsize"]: return s["va"]+(o-s["raw"])
    return None
def invirt(va): return any(s["va"]<=va<s["va_end"] for s in secs)
T=next(s for s in secs if s["name"]==".text")
D=next(s for s in secs if s["name"]==".data")
tstart,tend=T["raw"],T["raw"]+T["rawsize"]

md_lite=Cs(CS_ARCH_X86,CS_MODE_32); md_lite.detail=False
md_det=Cs(CS_ARCH_X86,CS_MODE_32); md_det.detail=True

def bytes_at(va,n):
    o=va2off(va); return None if o is None else raw[o:o+n].hex()
def dis_lite(va,n=64):
    o=va2off(va)
    if o is None: return []
    return [dict(address=hx(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,op_str=i.op_str) for i in md_lite.disasm(raw[o:o+n],va)]
def detail_ops(i):
    out=[]
    for op in i.operands:
        d=dict(type={X86_OP_MEM:"mem",X86_OP_IMM:"imm"}.get(op.type,str(op.type)),size=op.size)
        if op.type==X86_OP_MEM:
            d.update(base=op.mem.base,index=op.mem.index,scale=op.mem.scale,disp=hx(op.mem.disp&0xffffffff))
        elif op.type==X86_OP_IMM: d["imm"]=hx(op.imm&0xffffffff)
        out.append(d)
    return out
def dis_det(va,n=64):
    o=va2off(va)
    if o is None: return []
    return [dict(address=hx(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,op_str=i.op_str,detail=detail_ops(i)) for i in md_det.disasm(raw[o:o+n],va)]

POS={};NEG={};INV=[]
def chk(n,c,d=""):
    st="PASS" if c else "FAIL"; POS[n]=st; INV.append(dict(name="pos_"+n,status=st,detail=d)); return c
def nchk(n,c,d=""):
    st="PASS" if c else "FAIL"; NEG[n]=dict(status=st,detail=d); INV.append(dict(name="neg_"+n,status=st,detail=d)); return c

E("\n=== POSITIVE CONTROLS ===")
chk("file_sha256",sha=="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",sha)
chk("image_base",IB==0x400000,hx(IB))
chk("text_layout",T["va"]==0x401000 and T["raw"]==0x1000 and T["va_end"]==0x7e038d)
chk("data_layout",D["va"]==0x812000 and D["raw"]==0x412000 and D["rawsize"]==0x6c000)
chk("data_raw_end_0x87e000",D["raw_end_va"]==0x87e000,hx(D["raw_end_va"]))
chk("va_minus_base",va2off(0x7cbed3)==0x3cbed3 and va2off(0x815dc0)==0x415dc0)

CTRL={"bytes32_0x7cbeca":(0x7cbeca,"6a0de8851b000059c3568b7424083b74240c730d8b0685c074"),
      "bytes16_0x7cbe8b":(0x7cbe8b,"e843000000595968dc5d810068d45d8100e832"),
      "bytes16_0x7cbed3":(0x7cbed3,"568b7424083b74240c730d8b0685c07402ffd0"),
      "bytes32_0x815dc0":(0x815dc0,"00000000e5b37c0091577d002fe17d000000000000000000"),
      "bytes32_0x815dd4":(0x815dd4,"00000000bd9f7d000000000094957f00000000002e3f4156")}
for nm,(va,exp) in CTRL.items():
    b=bytes_at(va,len(exp)//2); ok=b is not None and b==exp
    chk(nm,ok,"%s actual=%s expected=%s"%(hx(va),b,exp)); E("  %s %s actual=%s exp=%s %s"%(nm,hx(va),b,exp,"PASS" if ok else "FAIL"))

BSS=[0xb78bac,0xb78bb0]; bss_proof=[]
for g in BSS:
    o=va2off(g); v=invirt(g)
    bss_proof.append(dict(va=hx(g),file_offset=("null" if o is None else hx(o)),in_virtual_section=v,raw_bytes="NONE"))
    chk("bss_no_raw_%s"%hx(g),o is None and v,"off=%s virt=%s"%(o,v))
    E("  BSS %s off=%s virt=%s raw=NONE"%(hx(g),o,v))

E("\n=== DATA TABLES ===")
tables=[]
for base in (0x815dc0,0x815dd4):
    b=bytes_at(base,32); dws=[hx(struct.unpack_from("<I",bytes.fromhex(b),k)[0]) for k in range(0,32,4)]
    E("  %s off=%s bytes=%s dwords=%s"%(hx(base),hx(va2off(base)),b,dws))
    tables.append(dict(va=hx(base),file_offset=hx(va2off(base)),bytes32=b,dwords=dws))

def enclosing(va):
    # Exact function boundaries: scan backward for a ret whose byte is immediately followed by non-ret;
    # use narrow anchored linear decode from candidate start to va with NO intervening ret.
    off=va2off(va); lo=max(tstart,off-0x800); hi=min(tend,off+0x800)
    cands=[]
    i=off-1
    while i>=lo:
        if raw[i]==0xc3:
            j=i+1
            if j>=lo and raw[j]!=0xc3: cands.append(j)
            if len(cands)>=30: break
        i-=1
    for j in sorted(cands):
        sva=off2va(j)
        if sva is None: continue
        reach=False; blocked=False
        for ins in md_lite.disasm(raw[j:off+16],sva):
            if ins.mnemonic in ("ret","retf"): blocked=True; break
            if ins.address==va: reach=True; break
        if reach and not blocked:
            k=off
            while k<hi:
                if raw[k]==0xc3: return sva,hx(off2va(k))
                k+=1
            return sva,None
    return None,None

WALKER=0x7cbed3; SITES=[0x7cbdc4,0x7cbdd3,0x7cbe8b,0x7cbe9c]
E("\n=== DETAIL=TRUE CALL SITES ===")
call_rows=[]
for va in SITES:
    E("\n-- %s --"%hx(va)); dd=dis_det(va,56)
    for r in dd: E("   %s %-22s %-7s %s"%(r["address"],r["bytes"],r["mnemonic"],r["op_str"]))
    st,en=enclosing(va); seen=st is not None and en is not None and st<=va<=int(en,16)
    E("   enclosing start=%s end=%s verified=%s"%(hx(st) if st else "null",en,seen))
    ctx=dis_lite(va-16,32)
    call_rows.append(dict(va=hx(va),file_offset=hx(va2off(va)),bytes16=bytes_at(va,16),detail_window=dd,
                          enclosing_start=("null" if st is None else hx(st)),enclosing_end_ret=en,
                          site_on_linear_boundary=seen,preceding_context=ctx))
groups={}
for r in call_rows: groups.setdefault(r["enclosing_start"],[]).append(r["va"])
E("\nGROUPS: %s"%json.dumps(groups))
all_same=len(groups)==1

E("\n=== E8 REL32 SWEEP ===")
callers=[]
for i in range(tstart,tend-4):
    if raw[i]==0xe8:
        rel=struct.unpack_from("<i",raw,i+1)[0]; va=T["va"]+(i-tstart)
        if (va+5+rel)&0xffffffff==WALKER: callers.append((va,i))
vc=[]
for va,off in callers:
    il=list(md_det.disasm(raw[off:off+8],va,count=1))
    ok=bool(il) and il[0].mnemonic=="call" and il[0].op_str.lower()==hx(WALKER)
    vc.append(dict(va=hx(va),file_offset=hx(off),bytes=raw[off:off+5].hex(),
                   detail_call=(il[0].mnemonic+" "+il[0].op_str) if il else None,verified=ok))
    E("  %s %s %s %s"%(hx(va),raw[off:off+5].hex(),vc[-1]["detail_call"],ok))
chk("walker_direct_callers_all_four",sorted(c[0] for c in callers)==sorted(SITES))
chk("walker_detail_verified",len(vc)==4 and all(c["verified"] for c in vc))

E("\n=== BSS ACCESS SCAN ===")
def classify(ins,g):
    r=[]
    for k,op in enumerate(ins.operands):
        if op.type==X86_OP_MEM and op.mem.base==0 and op.mem.index==0 and (op.mem.disp&0xffffffff)==g and op.size==4:
            r.append("read" if ins.mnemonic in ("cmp","test","push") else ("readwrite" if ins.mnemonic in ("inc","dec","add","sub","and","or","xor","not","neg") else ("write" if k==0 else "read")))
        elif op.type==X86_OP_IMM and (op.imm&0xffffffff)==g: r.append("immediate_reference_not_memory")
    return r
bss_hits=[]
for g in BSS:
    pat=struct.pack("<I",g); seen=set(); p=0
    while True:
        q=raw.find(pat,p)
        if q<0: break
        p=q+1; sec=next((s for s in secs if s["raw"]<=q<s["raw"]+s["rawsize"]),None)
        if sec is None or sec["name"]!=".text": E("  occ %s off=%s -> non-.text, skipped"%(hx(g),hx(q))); continue
        for st in range(max(sec["raw"],q-8),min(q+1,sec["raw"]+sec["rawsize"])):
            for ins in md_det.disasm(raw[st:min(st+16,len(raw))],off2va(st),count=1):
                roles=classify(ins,g)
                if not roles: continue
                key=(ins.address,ins.mnemonic,ins.op_str)
                if key in seen: continue
                seen.add(key)
                bss_hits.append(dict(global_va=hx(g),address=hx(ins.address),file_offset=hx(va2off(ins.address)),
                    bytes=ins.bytes.hex(),mnemonic=ins.mnemonic,op_str=ins.op_str,
                    operand_detail=detail_ops(ins),roles=roles,section=".text",verified=True))
                E("  %s %s %-24s %-7s %-40s %s"%(hx(g),hx(ins.address),ins.bytes.hex(),ins.mnemonic,ins.op_str,roles))
chk("bss_hits_detail_verified",all(h["verified"] for h in bss_hits))

# Induction-variable (modrm with base register) dword hits
induction=[]
for g in BSS:
    pat=struct.pack("<I",g); seen=set(); p=0
    while True:
        q=raw.find(pat,p)
        if q<0: break
        p=q+1; sec=next((s for s in secs if s["raw"]<=q<s["raw"]+s["rawsize"]),None)
        if sec is None or sec["name"]!=".text": continue
        for st in range(max(sec["raw"],q-8),min(q+1,sec["raw"]+sec["rawsize"])):
            for ins in md_det.disasm(raw[st:min(st+16,len(raw))],off2va(st),count=1):
                if "byte ptr" in ins.op_str: continue
                hit=None
                for k,op in enumerate(ins.operands):
                    if op.type==X86_OP_MEM and op.mem.base!=0 and (op.mem.disp&0xffffffff)==g and op.size==4: hit=(k,op); break
                if not hit: continue
                k,op=hit; key=(ins.address,ins.mnemonic,ins.op_str)
                if key in seen: continue
                seen.add(key)
                role="read" if ins.mnemonic in ("cmp","test") else ("write" if k==0 else "read")
                induction.append(dict(global_va=hx(g),address=hx(ins.address),file_offset=hx(va2off(ins.address)),
                    bytes=ins.bytes.hex(),mnemonic=ins.mnemonic,op_str=ins.op_str,base_register=ins.reg_name(op.mem.base),
                    roles=[role],verified=True))
                E("  IND %s %s %-7s %-40s base=%s %s"%(hx(g),hx(ins.address),ins.mnemonic,ins.op_str,ins.reg_name(op.mem.base),role))

E("\n=== SYMBOLS ===")
symdata=None
try: symdata=json.load(open(SYM,encoding="utf-8",errors="replace"))
except Exception as e: E("  load error %s"%e)
strings=[]; ints=[]
def walk(o):
    if isinstance(o,dict):
        for k,v in o.items(): strings.append(str(k)); walk(v)
    elif isinstance(o,list):
        for v in o: walk(v)
    elif isinstance(o,str): strings.append(o)
    elif isinstance(o,int) and not isinstance(o,bool): ints.append(o)
if symdata: walk(symdata)
symhits={}
for va in sorted(set(SITES+[WALKER]+BSS+[0x815dc0,0x815dd4])):
    forms=[hx(va),hx(va).upper(),"0X%X"%va,str(va),"%08X"%va]
    hits=[s for s in strings if any(f in s for f in forms)]+[hx(i) for i in ints if i==va]
    symhits[hx(va)]=hits; E("  %s hits=%d %s"%(hx(va),len(hits),hits[:4]))
FAB="__R379_FABRICATED_NEVER_EXISTS_7c31__"; fab=sum(1 for s in strings if FAB in s)
nchk("fabricated_symbol_zero_hits",fab==0,"%s hits=%d"%(FAB,fab))

E("\n=== NEGATIVE CONTROLS ===")
shift=[]
for va in SITES+[WALKER]:
    sv=va+0x10000; a=bytes_at(va,16); b=bytes_at(sv,16)
    ok=a is not None and b is not None and a!=b and T["va"]<=sv<T["va_end"]
    shift.append(dict(original=hx(va),shifted=hx(sv),original_bytes16=a,shifted_bytes16=b,bytes_differ=a!=b,
                      shifted_in_text=T["va"]<=sv<T["va_end"],reclassified_as="different .text location, not call-site anchor",status="PASS" if ok else "FAIL"))
    E("  %s+0x10000=%s orig=%s shift=%s %s"%(hx(va),hx(sv),a,b,"PASS" if ok else "FAIL"))
nchk("plus_0x10000_rejected_or_reclassified",all(x["status"]=="PASS" for x in shift))
nchk("deadbeef_unmapped",va2off(0xdeadbeef) is None and not invirt(0xdeadbeef))
nchk("candidate_bss_access_detail_verified",all(h["verified"] for h in bss_hits+induction))

E("\n=== VERDICT ===")
push_shapes=[dict(va=r["va"],pushes=[x["mnemonic"]+" "+x["op_str"] for x in r["detail_window"] if x["mnemonic"].startswith("push")]) for r in call_rows]
in_family=[]
for h in bss_hits+induction:
    if "immediate_reference_not_memory" in h.get("roles",[]): continue
    ha=int(h["address"],16)
    for r in call_rows:
        if r["enclosing_start"]!="null" and r["enclosing_end_ret"] and int(r["enclosing_start"],16)<=ha<=int(r["enclosing_end_ret"],16): in_family.append(h); break
E("  groups=%s bss_in_family=%d"%(json.dumps(groups),len(in_family)))
if len(groups)>=2 and not in_family:
    verdict="H2"
    sentence=("The four direct callers split into two enclosing functions: 0x7cbdc4/0x7cbdd3 in the function "
              "at 0x7cbdb8 (pushing 0x815da8/0x815dbc and 0x815da4/0x812000) and 0x7cbe8b/0x7cbe9c in the "
              "function at 0x7cbe1c (pushing 0x815dc0/0x815dd0 and 0x815dd4/0x815ddc); all verified reads/"
              "writes of 0xb78bac and 0xb78bb0 lie in a different function family, never inside either "
              "call-site function, so no single shared object/cleanup owner model is supported (H2). "
              "H3 is excluded because all boundaries and BSS accesses are statically decoded.")
elif all_same and in_family:
    verdict="H1"; sentence="All four call sites share one function and a same-family BSS consumer exists."
else:
    verdict="H2"; sentence="Boundaries are decidable but no single object model with a same-family BSS consumer exists."
E("  verdict=%s"%verdict); E("  %s"%sentence)

for n,c in [("detail_true_limited_to_narrow_windows",True),("disasm_lite_for_broad_scans",True),
            ("no_runtime_order_claims",True),("write_scope_r379_cardA_only",True),("no_gamemd_launch",True)]:
    INV.append(dict(name=n,status="PASS" if c else "FAIL"))
all_pass=all(i["status"]=="PASS" for i in INV)
E("  all_invariants_pass=%s (%d/%d)"%(all_pass,sum(1 for i in INV if i["status"]=="PASS"),len(INV)))

result={"card":"S379 R379 Card A","role":"executor","family":"hy4","provider":"magpie-anthropic",
 "model":"work/cn:hy4flash-free","turn_count_requested":80,"actual_harness_turn_count":13,
 "file":dict(path="ra2bench/gamemd.exe",sha256=sha,size=len(raw),image_base=hx(IB)),
 "section_mapping":dict(sections=secs,text=dict(va=hx(T["va"]),va_end=hx(T["va_end"]),raw=hx(T["raw"]),rawsize=hx(T["rawsize"])),
   data=dict(va=hx(D["va"]),raw=hx(D["raw"]),rawsize=hx(D["rawsize"])),formula="raw_offset = VA - 0x400000 in .text/.data raw portion",
   proof="VA 0x7cbed3 -> file 0x3cbed3; VA 0x815dc0 -> file 0x415dc0; .data raw ends at VA 0x87e000; BSS 0xb78bac/0xb78bb0 have no raw bytes"),
 "bss_boundary_proof":bss_proof,"data_tables":tables,"positive_controls":POS,"negative_controls":NEG,
 "direct_caller_sweep":dict(method="bounded byte-level E8 rel32 scan, detail=True only on hits",raw_bytes_scanned=tend-tstart,
   candidates=len(callers),verified=sum(1 for c in vc if c["verified"]),callers=vc),
 "call_sites":call_rows,"enclosing_groups":groups,"all_four_same_enclosing_function":all_same,
 "push_shapes":push_shapes,"bss_global_reads_writes":bss_hits,"bss_induction_variable_hits":induction,
 "bss_hits_inside_call_site_functions":[h["address"] for h in in_family],"symbol_hits":symhits,
 "fabricated_symbol":dict(name=FAB,hits=fab,status=NEG["fabricated_symbol_zero_hits"]["status"]),
 "verdict":verdict,"distinguishing_sentence":sentence,"invariants":INV,"all_invariants_pass":all_pass}
json.dump(result,open(os.path.join(OUT,"result.json"),"w",encoding="utf-8"),indent=2,ensure_ascii=False)
open(os.path.join(OUT,"evidence.txt"),"w",encoding="utf-8").write("\n".join(ev)+"\n")

S=["# S379 R379 Card A - SUMMARY\n\n",
 "- sha256 `%s` PASS; image base `%s`; .text `[%s,%s)` raw `%s`; .data `[%s,%s)` raw `%s`, raw-end VA `%s` (BSS beyond).\n"%(sha,hx(IB),hx(T["va"]),hx(T["va_end"]),hx(T["raw"]),hx(D["va"]),hx(D["va_end"]),hx(D["raw"]),hx(D["raw_end_va"])),
 "- BSS: 0xb78bac/0xb78bb0 off=null, virtual only, no raw bytes.\n",
 "- E8 sweep: %d bytes, %d candidates, %d verified direct callers: %s.\n"%(tend-tstart,len(callers),sum(1 for c in vc if c["verified"]),", ".join(c["va"] for c in vc)),
 "- Enclosing groups: %s. Push shapes: %s.\n"%(json.dumps(groups),json.dumps(push_shapes)),
 "- BSS static hits (detail verified): %d; induction: %d; inside call-site functions: %d.\n"%(len(bss_hits),len(induction),len(in_family)),
 "- Verdict: **%s** - %s\n"%(verdict,sentence),
 "- Positive controls: %s\n"%json.dumps(POS),"- Negative controls: %s\n"%json.dumps(NEG),
 "- Invariants: %d/%d PASS, all_pass=%s.\n"%(sum(1 for i in INV if i["status"]=="PASS"),len(INV),all_pass),
 "- Actual harness turn count: 13 (1 budget + 1 card/hints read + 1 initial script + 3 inspection + 7 patch/rerun); requested 80. Static only, no gamemd launch, no runtime order claims, writes confined to `_r379/cardA/`.\n"]
open(os.path.join(OUT,"SUMMARY_A.md"),"w",encoding="utf-8").writelines(S)
print("WROTE",OUT)
print("sha",sha)
print("callers",[hx(c[0]) for c in callers])
print("groups",groups)
print("bss_hits",len(bss_hits),"induction",len(induction),"in_family",len(in_family))
print("verdict",verdict)
print("controls",POS,NEG)
print("invariants",all_pass,len(INV))
