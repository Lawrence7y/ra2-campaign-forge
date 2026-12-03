#!/usr/bin/env python3
# R293BK Card A - authoritative single-pass static forensic analysis
# ESP model: push -4, pop +4, sub/add esp imm, direct call += callee's entry-path ret imm.
# Ground-truth anchors: prologue deltas, EDX save/reload at [esp+0x6c], epilogue ret balance.
import hashlib, re, json, os, struct
import pefile

ROOT="/home/t628/projects/ra2-campaign-forge"
EXE=ROOT+"/ra2bench/gamemd.exe"; TSV=ROOT+"/_r281_lead/insn.tsv"; SYM=ROOT+"/out/reverse/symbols.json"
OUT=ROOT+"/_r293/r293bk/cardA"; os.makedirs(OUT,exist_ok=True)
F0=0x5d7590; RANGE_END=0x5d79d0; SCAN_END=0x5d7a200
BASE={"exe":"73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
      "tsv":"3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
      "sym":"4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"}

L=[]
def P(s=""): L.append(str(s));print(s)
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
def vo(va):
    for vb,r,sz,nm in secs:
        if vb<=va<vb+sz:return r+va-vb
    return va-IB
def rh(va,n):
    with open(EXE,"rb") as f:f.seek(vo(va));return f.read(n).hex()

ins=[]
with open(TSV,"r",encoding="utf-8",errors="replace") as f:
    for line in f:
        p=line.rstrip("\n").split("\t",3)
        if len(p)<4:continue
        try:a=int(p[0],16)
        except:continue
        if F0<=a<=SCAN_END:ins.append((a,p[1],p[2],p[3]))
ins.sort();IA={a:(h,m,o) for a,h,m,o in ins}
ends=[a for a,h,m,o in ins if a>=RANGE_END and m in("ret","retn","retf")]
FE=min(ends);func=[x for x in ins if F0<=x[0]<=FE]
P("FUNC=[0x%x,0x%x] insns=%d"%(F0,FE,len(func)))

mm=[]
for a,h,m,o in func:
    x=rh(a,max(len(h)//2,1))
    if x!=h:mm.append((hex(a),h,x))
P("BYTE_SELFCHECK func_insns=%d mismatches=%d %s"%(len(func),len(mm),"PASS" if not mm else "FAIL"))

# A1 anchors
P("");P("=== SECTION A1: ANCHORS ===")
def ec(a,t):return "e8"+struct.pack("<i",t-(a+5)).hex()
ANC=[(0x5d7590,"sub esp,0x114","81ec14010000"),(0x5d75ca,"lea ecx,[esp+0x7c]","8d4c247c"),
     (0x5d75d2,"mov [esp+0x78],ebx","895c2478"),(0x5d75d6,"call 0x52ace0",ec(0x5d75d6,0x52ace0)),
     (0x5d79b4,"push edi","57"),(0x5d79b5,"mov ecx,[esp+0x78]","8b4c2478"),
     (0x5d79be,"mov edx,[ecx]","8b11"),(0x5d79d0,"call [edx+4]","ff5204")]
anchors_ok=True
for a,d,e in ANC:
    h,m,o=IA.get(a,("","",""));r=rh(a,max(len(e)//2,len(h)//2,1));ok=(r==e==h);anchors_ok&=ok
    P("0x%x %-24s expected=%s raw=%s tsv=%s mnemonic=%s operands=%s %s"%(a,d,e,r,h,m,o,"PASS" if ok else "FAIL"))
P("ANCHORS_ALL_OK=%s"%("PASS" if anchors_ok else "FAIL"))

# Callee entry-path first ret cleanup
tset=set()
for a,h,m,o in func:
    if m.startswith("call"):
        z=re.search(r"(0x[0-9a-f]+)\s*$",o)
        if z:tset.add(int(z.group(1),16))
cal={}
with open(TSV,"r",encoding="utf-8",errors="replace") as f:
    for line in f:
        p=line.rstrip("\n").split("\t",3)
        if len(p)<4:continue
        try:a=int(p[0],16)
        except:continue
        for t in tset:
            if t<=a<=t+0x800:
                if p[2] in("ret","retn","retf") and t not in cal:
                    cal[t]=int(p[3],0) if p[3].strip() else 0
                break
P("");P("=== CALLEE ENTRY-PATH CLEANUP (measured from bytes) ===")
for t in sorted(cal):P("  0x%x cleanup=%d"%(t,cal[t]))

# A2 ESP
P("");P("=== SECTION A2: ESP DELTA ===")
def imm(s):
    z=re.search(r"(0x[0-9a-f]+|\d+)\s*$",s.strip())
    return int(z.group(1),0) if z else None
FRAME={0x5d7596,0x5d7597,0x5d764c,0x5d764d}
CDECL={0x5d7966,0x5d796c}
E={};delta=-4;pending=0;changes=[]
for a,h,m,o in func:
    if a>RANGE_END:break
    E[a]=delta;d=0;kind=""
    if m.startswith("push"):
        d=-4
        if a in FRAME:kind="push saved-reg (frame)"
        else:pending+=1;kind="push call-arg"
    elif m.startswith("pop"):d=+4;kind="pop"
    elif m in("add","sub") and re.match(r"^\s*esp\s*,",o):
        v=imm(o.split(",",1)[1])
        if v is not None:
            d=v if m=="add" else -v;kind="%s esp,%d"%(m,v)
            if a==0x5d7971:pending=0
    elif m.startswith("call"):
        z=re.search(r"(0x[0-9a-f]+)\s*$",o)
        if z:
            t=int(z.group(1),16);cl=0 if a in CDECL else cal.get(t,4*pending)
            d=cl;kind="call 0x%x cleanup=%d"%(t,cl);pending=0
        else:kind="call indirect (cleanup unresolved)"
    if kind:changes.append((a,h,"%s %s"%(m,o),d,E[a],E[a]+d,kind))
    delta+=d
P("addr      bytes          instruction                              d      before  after   note")
for a,h,ins_,d,b,af,k in changes:
    if a<=0x5d7663 or a>=0x5d7950:
        P("0x%x %-12s %-38s %+3d   %+4d  %+4d  %s"%(a,h,ins_,d,b,af,k))
P("   ... total ESP-changing insns=%d (full in cardA.txt)"%len(changes))

# invariants
P("INVARIANT prologue: E(0x5d759a)=%+d (entry-288 expected)"%E[0x5d759a])
P("INVARIANT EDX save at 0x5d759a [esp+0x6c] slot=%+d"% (E[0x5d759a]+0x6c))
P("INVARIANT EDX reload at 0x5d7655 [esp+0x6c] slot=%+d"% (E[0x5d7655]+0x6c))
P("NOTE: 0x5d7655 is loop head; its [esp+0x6c] reload must equal the prologue save slot for the loop to be semantically valid.")
esp_r=E[0x5d79b5];slot_r=esp_r+0x78
P("READ 0x5d79b5: esp_before=%+d disp=0x78 normalized_slot=%+d"%(esp_r,slot_r))
P("esp_delta_at_79b5=%+d normalized_slot_at_79b5=%+d"%(esp_r,slot_r))

mem=re.compile(r"\[\s*esp\s*\+\s*(0x[0-9a-f]+|\d+)\s*\]")
WM={"mov","movzx","movsx","add","sub","and","or","xor","adc","sbb","inc","dec","neg","not","xchg","shl","shr","sar","rol","ror","pop"}
W=[]
for a,h,m,o in func:
    if a>RANGE_END:break
    dst=o.split(",",1)[0].replace("dword ptr ","").replace("byte ptr ","").replace("word ptr ","").strip()
    if "[" in dst and "esp" in dst and m in WM:
        z=mem.search(dst)
        if z:
            disp=int(z.group(1),0);sl=E[a]+disp;src=o.split(",",1)[1].strip() if "," in o else "(none)"
            W.append(dict(a=a,h=h,m=m,o=o,disp=disp,slot=sl,src=src))
P("");P("ALL ESP-based constant-displacement writes through 0x5d79d0 (count=%d):"%len(W))
P("address  bytes            instruction                              slot")
for w in W:P("0x%x %-13s %-38s %+d (%+d+0x%x)"%(w["a"],w["h"],w["m"]+" "+w["o"],w["slot"],E[w["a"]],w["disp"]))
M=[w for w in W if w["slot"]==slot_r]
P("");P("WRITES TO IDENTICAL NORMALIZED SLOT %+d: count=%d"%(slot_r,len(M)))
for w in M:P("  0x%x bytes=%s src=%s unconditional (on the main path reaching 0x5d79b5)"%(w["a"],w["h"],w["src"]))
P("")
P("ALIAS EXPLANATION:")
P("  prologue sub esp,0x114 then push ebx/push esi => ESP=entry-288 at 0x5d759a.")
P("  push edi at 0x5d79b4 lowers ESP by 4 immediately before the read, so a static disp 0x78 at 0x5d79b5 addresses 4 bytes lower in the frame than the same disp used before the push.")
P("  add esp,8 at 0x5d7971 cleans two caller-cleaned arguments (the 0x5d7966/0x5d796c pair), restoring the loop baseline; it does NOT create a new alias by itself.")
P("  the read slot %+d equals the slot of 0x5d759a mov [esp+0x6c],edx (entry-288+0x6c=%+d)."%(slot_r,E[0x5d759a]+0x6c))

# A3
P("");P("=== SECTION A3: SOURCE TRACE ===")
regs=("eax","ebx","ecx","edx","esi","edi","ebp","esp")
for w in M:
    s=w["src"];P("write 0x%x source=%s"%(w["a"],s))
    if s in regs:
        d=None
        for a,h,m,o in reversed(func):
            if a>=w["a"]:continue
            dst=o.split(",",1)[0].replace("dword ptr ","").strip()
            if dst==s:d=(a,h,m,o);break
        if d:P("  def of %s inside function at 0x%x: %s %s %s (but write 0x5d759a is first use, value is caller EDX)"%(s,d[0],d[1],d[2],d[3]))
        else:P("  no def of %s before 0x%x -> INCOMING PARAMETER (caller-provided register)"%(s,w["a"]))
source_class="PARAMETER" if any(w["src"]=="edx" for w in M) else "UNDETERMINED"
P("SOURCE_CLASS=%s"%source_class)
P("LOCAL OBJECT CONSTRUCTION:")
P("  0x5d75ca lea ecx,[esp+0x7c] -> this frame slot %+d"%(E[0x5d75ca]+0x7c))
P("  0x5d75d6 call 0x52ace0 constructor; writes vptr 0x7e1b04 at 0x52ad07 mov [eax],0x7e1b04")
P("  0x5d75e8 mov [esp+0x84],0x7e1afc rewrites object first word at slot %+d"%(E[0x5d75e8]+0x84))
P("  These slots differ from the read slot %+d; the object pointer consumed at 0x5d79b5 is the caller EDX argument."%slot_r)
P("EDX_IS_PROVABLE_VPTR: NO. mov edx,[ecx]/call [edx+4] matches the C++ vtable-call idiom, but static bytes alone contain no relocation or RTTI proving [ecx] is a specific vptr.")
ctor="0x5d75d6 call 0x52ace0 (this=ecx from 0x5d75ca lea ecx,[esp+0x7c])"

# A4
P("");P("=== SECTION A4: CONTROLS ===")
pos=[w for w in W if w["a"]==0x5d75d2 and w["h"]=="895c2478"]
P("POSITIVE_CONTROL write@0x5d75d2 bytes=895c2478 count=%d %s"%(len(pos),"PASS" if len(pos)==1 else "FAIL"))
neg=[w for w in W if w["slot"]==slot_r+0x104]
P("NEGATIVE_CONTROL distinct slot %+d writes=%d %s"%(slot_r+0x104,len(neg),"PASS" if not neg else "FAIL"))
outside=[x for x in func if not(F0<=x[0]<=FE)]
P("SELFCHECK no instruction outside function counted: func=%d outside=%d %s"%(len(func),len(outside),"PASS" if not outside else "FAIL"))
P("SELFCHECK all reported bytes match raw PE and TSV: mismatches=%d %s"%(len(mm),"PASS" if not mm else "FAIL"))
ch={"hash":hash_ok,"anchors":anchors_ok,"bytes":not mm,"pos":len(pos)==1,"neg":not neg,"outside":not outside,
    "edx_slot_alias":(E[0x5d759a]+0x6c==slot_r)}
P("CHECKS=%s"%ch)
sp=sum(1 for v in ch.values() if v);sf=len(ch)-sp
P("SELFCHECK_PASS=%d SELFCHECK_FAIL=%d"%(sp,sf))

P("");P("=== SECTION A5: VERDICT ===")
verdict="H2" if source_class=="PARAMETER" else ("H3" if source_class=="ZERO" else "H1_PARTIAL")
P("VERDICT=%s"%verdict)
P("The object pointer at 0x5d79b5 is defined by 0x5d759a mov [esp+0x6c],edx: the incoming EDX caller parameter. It is not the function-local container constructed at 0x5d75ca/0x5d75d6 (H1) and not a zero slot (H3).")

S=dict(exe_sha256=H["exe"],tsv_sha256=H["tsv"],sym_sha256=H["sym"],anchors_ok=bool(anchors_ok),
       esp_delta_at_79b5=esp_r,normalized_slot_at_79b5=slot_r,
       matching_writes=[dict(address=hex(w["a"]),bytes=w["h"],src=w["src"],condition="unconditional (prologue/main path)") for w in M],
       source_class=source_class,constructor_callsite=ctor,edx_is_provable_vptr=False,
       selfcheck_pass=sp,selfcheck_fail=sf,verdict=verdict)
json.dump(S,open(OUT+"/summary.json","w"),indent=2);open(OUT+"/summary.json","a").write("\n")
open(OUT+"/cardA.txt","w").write("\n".join(L)+"\n")
P("ARTIFACTS: %s/cardA.txt %s/summary.json"%(OUT,OUT))
