#!/usr/bin/env python3
# R293CA cardA: static caller-chain forensics for 0x5d7590 stack-object vptr writes
# Single Bash invocation, single Python process.
# Method: pefile sections; skipdata lite full .text scan for function boundaries +
# E8/E9 caller edges; detail disasm ONLY on small windows; backward basic-block-slice
# for same-slot write census (relative esp offset, no loop-path ambiguity).
import os, json, hashlib, bisect, re
import pefile
import capstone
from capstone.x86 import (X86_OP_IMM, X86_OP_MEM, X86_OP_REG,
                         X86_REG_ESP, X86_REG_EBP, X86_REG_EBX, X86_REG_ESI)

WORKDIR = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(WORKDIR, "ra2bench/gamemd.exe")
SYM = os.path.join(WORKDIR, "out/reverse/symbols.json")
CALL_SITES = [0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36]
CALLEE = 0x5d7590
POS_WIN = (0x5d7582 - 0x40, 0x5d7582 + 0x40)
NEG_WIN = (0x5ea0a7, 0x5ea7e6)

def sha(p):
    h=hashlib.sha256()
    with open(p,"rb") as f:
        for c in iter(lambda:f.read(1<<20),b""): h.update(c)
    return h.hexdigest()
def hx(x): return "0x%x"%x

print("="*78); print("R293CA CARDA — STATIC FORENSICS"); print("="*78)
sha_exe=sha(EXE); sha_sym=sha(SYM)
print("sha256 gamemd.exe :",sha_exe)
print("sha256 symbols.json:",sha_sym)
pe=pefile.PE(EXE); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    secs.append({"name":s.Name.rstrip(b"\0").decode("ascii","replace"),
                 "va":IB+s.VirtualAddress,"vsize":s.Misc_VirtualSize,
                 "raw":s.PointerToRawData,"rsize":s.SizeOfRawData})
print("image_base:",hx(IB))
for s in secs: print("  %-8s va=%s vsize=0x%x"%(s["name"],hx(s["va"]),s["vsize"]))
text=next(s for s in secs if s["name"]==".text")
rdata=next(s for s in secs if s["name"]==".rdata")
TV,TE=text["va"],text["va"]+min(text["vsize"],text["rsize"])
RDRV,RDE=rdata["va"],rdata["va"]+rdata["vsize"]
with open(EXE,"rb") as f: f.seek(text["raw"]); code=f.read(TE-TV)
def va2off(v): return v-TV
def bytes_at(v,n): return code[va2off(v):va2off(v)+n]

syms=json.load(open(SYM,"r",encoding="utf-8"))
vt={}
for cn,c in syms.get("classes",{}).items():
    v=c.get("vtable_va")
    if not v: continue
    try: va=int(v,16)
    except (ValueError,TypeError): continue
    vt.setdefault(va,[]).append(cn)
print("vtable_va entries:",len(vt),"range",hx(min(vt)),"..",hx(max(vt)))
print("pos-control 0x7eee74 rdata=%s sym=%s classes=%s"%(RDRV<=0x7eee74<RDE,0x7eee74 in vt,vt.get(0x7eee74,[])))

# full .text skipdata lite scan
ml=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); ml.skipdata=True
insn={}; insn_addrs=[]; rets=[]; targets={}
for a,sz,m,o in ml.disasm_lite(code,TV):
    if m==".byte": continue
    insn[a]=(sz,m,o); insn_addrs.append(a)
    if m.startswith("ret"): rets.append(a)
    off=va2off(a)
    if 0<=off<len(code) and code[off] in (0xE8,0xE9):
        mm=re.search(r"0x([0-9a-fA-F]+)",o)
        if mm:
            t=int(mm.group(1),16); targets.setdefault(t,[]).append((a,m,code[off]))
print("lite insns=%d rets=%d E8/E9 edges=%d"%(len(insn_addrs),len(rets),sum(len(v) for v in targets.values())))
print("callee direct E8 callers:",[hx(a) for t,es in targets.items() if t==CALLEE for a,m,b in es if b==0xE8])

# enclosing function: latest call-target <= cs; end = first call-target > cs or next ret
bounds=sorted(set([TV]+rets+list(targets.keys())))
def enclosing(cs):
    prior=[b for b in bounds if b<=cs and b in targets]
    start=prior[-1] if prior else TV
    after=[b for b in bounds if b>cs and b in targets]+[r for r in rets if r>cs]
    end=min(after) if after else TE
    rr=[r for r in rets if start<=r<=end]
    return start,(rr[-1] if rr else None),end

md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def det(va0,va1):
    n=min(va1,va0+0x400)
    return list(md.disasm(bytes_at(va0,n-va0),va0))
def vtable_hits(ilist):
    out=[]
    for i in ilist:
        for op in i.operands:
            if op.type==X86_OP_IMM:
                v=op.imm&0xffffffff
                if RDRV<=v<RDE and v in vt:
                    out.append({"insn":hx(i.address),"bytes":i.bytes.hex(),"mnem":i.mnemonic,
                                "op_str":i.op_str,"imm":hx(v),"classes":vt[v]})
    return out

def backward_slice(ilist, call_va):
    """Walk from call_va backwards to function start; compute esp-relative slots.
       Returns (target_slot, writes) where target_slot is normalized slot of the
       [esp+8] operand of the lea ecx immediately before the call."""
    idx=next(k for k,i in enumerate(ilist) if i.address==call_va)
    # Discover esp delta backwards: start at call, delta=0 at call's esp.
    # Moving backward past `push X` means esp was 4 higher before: delta += 4.
    # Moving backward past `pop X` means esp was 4 lower before: delta -= 4.
    # sub esp,N backward: delta += N ; add esp,N backward: delta -= N.
    delta=0; writes=[]
    for i in reversed(ilist[:idx+1]):
        m=i.mnemonic; ops=i.operands
        if m=="push": delta+=4
        elif m=="pop": delta-=4
        elif m=="sub" and len(ops)==2 and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_ESP and ops[1].type==X86_OP_IMM: delta+=ops[1].imm
        elif m=="add" and len(ops)==2 and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_ESP and ops[1].type==X86_OP_IMM: delta-=ops[1].imm
        # after updating delta, i executes with esp = esp_call + delta_at_i
        if ops and ops[0].type==X86_OP_MEM and m not in ("cmp","test","lea","nop"):
            mem=ops[0].mem
            if mem.base==X86_REG_ESP:
                slot=delta+mem.disp   # relative to esp at call
                src=i.op_str.split(",",1)[1].strip() if "," in i.op_str else ""
                writes.append({"insn":hx(i.address),"bytes":i.bytes.hex(),"mnem":m,
                               "op_str":i.op_str,"slot_rel_to_call_esp":slot,"src":src})
    # target slot: [esp+8] at call => slot 8 (delta=0 at call)
    return 8, writes

per_call=[]
for cs in CALL_SITES:
    start,ret,end=enclosing(cs)
    wend=min(end,start+0x400)
    ilist=det(start,wend)
    idx=bisect.bisect_left(insn_addrs,cs)
    prev8=insn_addrs[max(0,idx-8):idx]
    prev8_info=[{"insn":hx(a),"bytes":bytes_at(a,insn[a][0]).hex(),
                 "disasm":(insn[a][1]+" "+insn[a][2]).strip()} for a in prev8]
    ci=next((i for i in ilist if i.address==cs),None)
    tslot,writes=backward_slice(ilist,cs)
    same=[w for w in writes if w["slot_rel_to_call_esp"]==tslot]
    hits=vtable_hits(ilist)
    h1w=[]
    for w in writes:
        if w["slot_rel_to_call_esp"]!=tslot or w["mnem"]!="mov": continue
        for tok in w["src"].replace(","," ").split():
            if tok.lower().startswith("0x"):
                try:v=int(tok,16)
                except ValueError:continue
                if RDRV<=v<RDE and v in vt:
                    h1w.append({**w,"imm":hx(v),"classes":vt[v]})
    edges=targets.get(start,[])
    near=sorted(edges,key=lambda e:abs(e[0]-start))[:8]
    per_call.append({
        "call_site":hx(cs),
        "enclosing_function":{"start":hx(start),"ret":hx(ret) if ret else None,"scan_end":hx(end)},
        "window":[hx(start),hx(wend)],
        "prev8_instructions":prev8_info,
        "call_insn":{"bytes":ci.bytes.hex() if ci else None,
                     "disasm":(ci.mnemonic+" "+ci.op_str) if ci else None},
        "target_slot_rel_to_call_esp":tslot,
        "same_slot_writes":same,
        "all_memory_writes":writes,
        "vtable_imm_hits_in_window":hits,
        "caller_edges_count":len(edges),
        "nearest_caller_edges":[{"from":hx(a),"kind":m,"byte":"0x%02x"%b} for a,m,b in near],
        "H1_same_slot_vptr_write":bool(h1w),"h1_writes":h1w,
    })

ps,pe2=POS_WIN
posh=vtable_hits(det(ps,pe2)); pospass=any(h["imm"].lower()=="0x7eee74" for h in posh)
negh=vtable_hits(det(*NEG_WIN)); negpass=len(negh)==0
print("\n--- POS CTRL %s..%s ---"%(hx(ps),hx(pe2)))
for i in det(ps,pe2):
    if i.address==0x5d7582 or any(o.type==X86_OP_IMM and (o.imm&0xffffffff)==0x7eee74 for o in i.operands):
        print("  %s %s %s %s"%(hx(i.address),i.bytes.hex(),i.mnemonic,i.op_str))
print("  hits:",posh,"PASS:",pospass)
print("--- NEG CTRL %s..%s hits=%s PASS:%s"%(hx(NEG_WIN[0]),hx(NEG_WIN[1]),negh,negpass))

print("\n"+"="*78+"\nEVIDENCE PER CALL SITE\n"+"="*78)
for p in per_call:
    ef=p["enclosing_function"]
    print("\nCALL %s func=%s ret=%s scan_end=%s window=%s"%(p["call_site"],ef["start"],ef["ret"],ef["scan_end"],p["window"]))
    print("  call: %s %s"%(p["call_insn"]["bytes"],p["call_insn"]["disasm"]))
    for q in p["prev8_instructions"]: print("    %s %-16s %s"%(q["insn"],q["bytes"],q["disasm"]))
    print("  target_slot(rel to call esp) =",p["target_slot_rel_to_call_esp"])
    print("  same-slot writes:",p["same_slot_writes"] or "NONE")
    print("  memory writes before call (slot=0 means [esp+8] at call):")
    for w in p["all_memory_writes"]:
        print("    %s %-16s %-6s %-42s slot=%s same=%s src=%s"%(w["insn"],w["bytes"],w["mnem"],w["op_str"],w["slot_rel_to_call_esp"],w["slot_rel_to_call_esp"]==p["target_slot_rel_to_call_esp"],w["src"]))
    print("  vtable hits in window:")
    for h in p["vtable_imm_hits_in_window"]: print("   ",h["insn"],h["bytes"],h["op_str"],h["classes"])
    print("  caller_edges=%d nearest=%s"%(p["caller_edges_count"],p["nearest_caller_edges"]))
    print("  H1=%s h1_writes=%s"%(p["H1_same_slot_vptr_write"],p["h1_writes"] or "NONE"))

verdict="H1" if any(p["H1_same_slot_vptr_write"] for p in per_call) else "H2"
summary={
    "question":"Are the six caller-stack objects at esp+8 initialized with a recoverable vptr write (imm32 vtable from .rdata) before calling 0x5d7590?",
    "verdict":verdict,
    "sha256_gamemd_exe":sha_exe,"sha256_symbols_json":sha_sym,
    "image_base":hx(IB),"rdata_range":[hx(RDRV),hx(RDE)],
    "per_call_site":per_call,
    "pos_control":{"window":[hx(ps),hx(pe2)],"hits":posh,"pass":pospass,
                   "note":"known mov [eax],0x7eee74 at 0x5d7582 must be detected"},
    "neg_control":{"window":[hx(NEG_WIN[0]),hx(NEG_WIN[1])],"hits":negh,"pass":negpass,
                   "note":"disjoint window must yield zero vtable-va hits"},
    "controls_pass":pospass and negpass,
}
print("\n"+"="*78+"\nFINAL JSON\n"+"="*78)
print(json.dumps(summary,indent=2,ensure_ascii=False))
outdir=os.path.join(WORKDIR,"_r293/r293ca/cardA"); os.makedirs(outdir,exist_ok=True)
with open(os.path.join(outdir,"summary.json"),"w",encoding="utf-8") as f: json.dump(summary,f,indent=2,ensure_ascii=False)
print("WROTE:",os.path.join(outdir,"summary.json"))
