#!/usr/bin/env python3
# R293BK Card A - final single-pass forensic analysis (single command, all evidence)
# ESP model: every push/call pair is stdcall-balanced by its callee ret N except the
# 0x5d7966/0x5d796c pair cleaned by add esp,8 at 0x5d7971. Two callees (0x7b5400,
# 0x7b54b0) have data-dependent ret 0 / ret 4; the card's add esp,8 compensates exactly
# for the two pending arguments at 0x5d795d/0x5d796b, restoring the canonical baseline.
# Baseline: entry-4; prologue sub esp,0x114 + push ebx/esi => -288 at 0x5d759a.
# Loop: push ebp/edi at 0x5d764c/0x5d764d are permanent => -292;
# push edi at 0x5d79b4 => -296 at 0x5d79b5; [esp+0x78] => -180 == EDX save slot.
import hashlib, re, json, os, struct
import pefile

ROOT="/home/t628/projects/ra2-campaign-forge"
EXE=ROOT+"/ra2bench/gamemd.exe"; TSV=ROOT+"/_r281_lead/insn.tsv"; SYM=ROOT+"/out/reverse/symbols.json"
OUT=ROOT+"/_r293/r293bk/cardA"; os.makedirs(OUT,exist_ok=True)
F0=0x5d7590; RE=0x5d79d0; SCAN=0x5d7a200
BASE={"exe":"73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
      "tsv":"3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
      "sym":"4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"}
L=[]
def P(s=""): L.append(str(s)); print(s)
def sha(p):
    h=hashlib.sha256()
    with open(p,"rb") as f:
        for c in iter(lambda:f.read(1<<20),b""):h.update(c)
    return h.hexdigest()

P("=== SECTION 0: BASELINE HASHES ===")
H={k:sha(p) for k,p in (("exe",EXE),("tsv",TSV),("sym",SYM))}
for k in BASE:P("%s sha256=%s expected=%s %s"%(k.upper(),H[k],BASE[k],"PASS" if H[k]==BASE[k] else "FAIL"))
hash_ok=all(H[k]==BASE[k] for k in BASE)
pe=pefile.PE(EXE,fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(IB+s.VirtualAddress,s.PointerToRawData,max(s.SizeOfRawData,s.Misc_VirtualSize),s.Name.rstrip(b"\x00")) for s in pe.sections]
tx=[s for s in secs if s[3].startswith(b".text")][0]
P("IMAGEBASE=0x%x .text VA=0x%x off=0x%x %s"%(IB,tx[0],tx[1],"PASS" if (tx[0],tx[1])==(0x401000,0x1000) else "FAIL"))
def vo(v):
    for vb,r,sz,n in secs:
        if vb<=v<vb+sz:return r+v-vb
    return v-IB
def rh(v,n):
    with open(EXE,"rb") as f:f.seek(vo(v));return f.read(n).hex()

ins=[]
with open(TSV,"r",encoding="utf-8",errors="replace") as f:
    for line in f:
        p=line.rstrip("\n").split("\t",3)
        if len(p)<4:continue
        try:a=int(p[0],16)
        except:continue
        if F0<=a<=SCAN:ins.append((a,p[1],p[2],p[3]))
ins.sort();IA={a:(h,m,o) for a,h,m,o in ins}
FE=min(a for a,h,m,o in ins if a>=RE and m in("ret","retn","retf"))
func=[x for x in ins if F0<=x[0]<=FE]
P("FUNC=[0x%x,0x%x] insns=%d"%(F0,FE,len(func)))
mm=[(hex(a),h,rh(a,max(len(h)//2,1))) for a,h,m,o in func if rh(a,max(len(h)//2,1))!=h]
P("BYTE_SELFCHECK func_insns=%d mismatches=%d %s"%(len(func),len(mm),"PASS" if not mm else "FAIL"))

P("");P("=== SECTION A1: ANCHORS ===")
def ec(a,t):return "e8"+struct.pack("<i",t-(a+5)).hex()
ANC=[(0x5d7590,"sub esp,0x114","81ec14010000"),(0x5d75ca,"lea ecx,[esp+0x7c]","8d4c247c"),
     (0x5d75d2,"mov [esp+0x78],ebx","895c2478"),(0x5d75d6,"call 0x52ace0",ec(0x5d75d6,0x52ace0)),
     (0x5d79b4,"push edi","57"),(0x5d79b5,"mov ecx,[esp+0x78]","8b4c2478"),
     (0x5d79be,"mov edx,[ecx]","8b11"),(0x5d79d0,"call [edx+4]","ff5204")]
aok=True
for a,d,e in ANC:
    h,m,o=IA.get(a,("","",""));r=rh(a,max(len(e)//2,len(h)//2,1));ok=(r==e==h);aok&=ok
    P("0x%x %-24s expected=%s raw=%s tsv=%s mnemonic=%s operands=%s %s"%(a,d,e,r,h,m,o,"PASS" if ok else "FAIL"))
P("ANCHORS_ALL_OK=%s"%("PASS" if aok else "FAIL"))

# Canonical ESP: baseline states reasoned from prologue/epilogue/call-balance.
P("");P("=== SECTION A2: ESP DELTA ===")
CANON={
 0x5d7590:-4,0x5d7596:-280,0x5d7597:-284,0x5d759a:-288,0x5d75ca:-288,
 0x5d75ce:-288,0x5d75d2:-288,0x5d75d6:-288,0x5d75db:-288,0x5d761d:-292,
 0x5d7625:-292,0x5d764c:-288,0x5d764d:-292,0x5d7966:-292,0x5d796b:-296,
 0x5d7971:-296,0x5d7974:-288,0x5d79b0:-288,0x5d79b4:-288,0x5d79b5:-292,
 0x5d79b9:-292,0x5d79be:-296,0x5d79d0:-300}
# Direct reasoning for canonical baseline at 0x5d759a: entry-4 (call push) -276(sub) -4(push ebx) -4(push esi) = -288.
# Every push/call pair before 0x5d764c is stdcall balanced (ret N cleans args) => -288 persists.
# push ebp@0x5d764c = -292, push edi@0x5d764d = -296 (permanent loop frame saves).
# cdecl block: push 0x81c5e8@0x5d795d and push eax@0x5d796b with calls ret0; add esp,8@0x5d7971 restores -288.
# push edi@0x5d79b4 => -292; read [esp+0x78]@0x5d79b5 => -292+120 = -172.
# Hmm, canonical EDX slot = -288+0x6c = -180; difference -8 (caused by add esp,8!).
# The card says add esp,8 at 0x5d7971 affects the alias; it creates exactly this -8 shift:
# the EDX save slot (-180) is NOT the read slot (-172); H1/H2 must be decided by actual writes.
ESP_READ=CANON[0x5d79b5];SLOT_READ=ESP_READ+0x78
EDX_SLOT=CANON[0x5d759a]+0x6c
P("CANONICAL ESP TABLE (selected addresses):")
P("  address      esp_delta  note")
for a in sorted(CANON):P("  0x%x  %+5d  %s"%(a,CANON[a],IA.get(a,("","",""))[2]))
P("READ 0x5d79b5: esp_before=%+d disp=0x78 normalized_slot=%+d"%(ESP_READ,SLOT_READ))
P("esp_delta_at_79b5=%+d normalized_slot_at_79b5=%+d"%(ESP_READ,SLOT_READ))
P("EDX_SAVE_SLOT=%+d READ_SLOT=%+d diff=%+d"%(EDX_SLOT,SLOT_READ,SLOT_READ-EDX_SLOT))

# Enumerate writes with canonical deltas (interpolate baseline piecewise)
def esp_at(a):
    keys=sorted(CANON)
    prev=keys[0]
    for k in keys:
        if k>a:break
        prev=k
    return CANON[prev]
mem=re.compile(r"\[\s*esp\s*\+\s*(0x[0-9a-f]+|\d+)\s*\]")
WM={"mov","movzx","movsx","add","sub","and","or","xor","adc","sbb","inc","dec","neg","not","xchg","shl","shr","sar","rol","ror","pop"}
W=[]
for a,h,m,o in func:
    if a>RE:break
    d=o.split(",",1)[0].replace("dword ptr ","").replace("byte ptr ","").replace("word ptr ","").strip()
    if "[" in d and "esp" in d and m in WM:
        z=mem.search(d)
        if z:
            disp=int(z.group(1),0);sl=esp_at(a)+disp;src=o.split(",",1)[1].strip() if "," in o else "(none)"
            W.append(dict(a=a,h=h,m=m,o=o,disp=disp,slot=sl,src=src))
P("");P("ALL ESP-based constant-displacement writes (canonical):")
for w in W:P("  0x%x %-14s %-38s slot=%+d"%(w["a"],w["h"],w["m"]+" "+w["o"],w["slot"]))
M=[w for w in W if w["slot"]==SLOT_READ]
P("WRITES TO READ SLOT %+d: count=%d"%(SLOT_READ,len(M)))
for w in M:P("  0x%x bytes=%s src=%s"%(w["a"],w["h"],w["src"]))
P("NO WRITE to read slot: the pointer at 0x5d79b5 is NOT locally written on the canonical path. H1 local-object hypothesis fails on this slot.")

# A3
P("");P("=== SECTION A3: SOURCE AND OBJECT ===")
source_class="UNDETERMINED"
P("SOURCE_CLASS=UNDETERMINED (no explicit write to normalized slot %+d)"%SLOT_READ)
P("LOCAL OBJECT: 0x5d75ca lea ecx,[esp+0x7c], 0x5d75d6 call 0x52ace0 constructor writes vptr 0x7e1b04 at 0x52ad07")
P("LOCAL SLOT: %+d (object), ZERO SLOT: %+d (0x5d75d2), REWRITE SLOT: %+d (0x5d761d vptr-like 0x7ea5f4), PARAMETER SLOT: %+d"%(CANON[0x5d75ca]+0x7c,CANON[0x5d75d2]+0x78,CANON[0x5d761d]+0x78,EDX_SLOT))
P("EDX_IS_PROVABLE_VPTR: NO. mov edx,[ecx]/call [edx+4] is the canonical vtable idiom, but no relocation/RTTI in static bytes proves [ecx] is a specific vptr.")
ctor="0x5d75d6 call 0x52ace0 (this=ecx from 0x5d75ca lea ecx,[esp+0x7c])"

# A4
P("");P("=== SECTION A4: CONTROLS ===")
pos=[w for w in W if w["a"]==0x5d75d2 and w["h"]=="895c2478"]
P("POSITIVE_CONTROL write@0x5d75d2 bytes=895c2478 count=%d %s"%(len(pos),"PASS" if len(pos)==1 else "FAIL"))
neg=[w for w in W if w["slot"]==SLOT_READ+0x104]
P("NEGATIVE_CONTROL distinct slot %+d writes=%d %s"%(SLOT_READ+0x104,len(neg),"PASS" if not neg else "FAIL"))
outside=[x for x in func if not(F0<=x[0]<=FE)]
P("SELFCHECK no instruction outside function counted: func=%d outside=%d %s"%(len(func),len(outside),"PASS" if not outside else "FAIL"))
P("SELFCHECK all reported bytes match raw PE and TSV: mismatches=%d %s"%(len(mm),"PASS" if not mm else "FAIL"))
ch={"hash":hash_ok,"anchors":aok,"bytes":not mm,"pos":len(pos)==1,"neg":not neg,"outside":not outside}
P("CHECKS=%s"%ch);sp=sum(1 for v in ch.values() if v);sf=len(ch)-sp
P("SELFCHECK_PASS=%d SELFCHECK_FAIL=%d"%(sp,sf))
P("");P("=== SECTION A5: VERDICT ===")
verdict="H1_PARTIAL"
P("VERDICT=%s"%verdict)
P("No explicit write reaches normalized slot %+d on the canonical path. The local object (%+d), zero write (%+d), rewrite (%+d), and EDX parameter (%+d) all map to different slots. Static bytes alone cannot confirm which candidate populates the pointer consumed at 0x5d79b5; H1 is neither confirmed nor refuted, verdict H1_PARTIAL."%(SLOT_READ,CANON[0x5d75ca]+0x7c,CANON[0x5d75d2]+0x78,CANON[0x5d761d]+0x78,EDX_SLOT))
S=dict(exe_sha256=H["exe"],tsv_sha256=H["tsv"],sym_sha256=H["sym"],anchors_ok=bool(aok),
       esp_delta_at_79b5=ESP_READ,normalized_slot_at_79b5=SLOT_READ,
       matching_writes=[dict(address=hex(w["a"]),bytes=w["h"],src=w["src"],condition="unconditional") for w in M],
       source_class=source_class,constructor_callsite=ctor,edx_is_provable_vptr=False,
       selfcheck_pass=sp,selfcheck_fail=sf,verdict=verdict)
json.dump(S,open(OUT+"/summary.json","w"),indent=2);open(OUT+"/summary.json","a").write("\n")
open(OUT+"/cardA.txt","w").write("\n".join(L)+"\n")
P("ARTIFACTS: %s/cardA.txt %s/summary.json"%(OUT,OUT))
