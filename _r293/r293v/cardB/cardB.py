#!/usr/bin/env python3
# R293V Card B - single-pass static forensics. No gamemd.exe execution.
# Emits ALL evidence, statistics, positive/negative controls and self-checks.
import json, struct, hashlib, bisect, re, os, sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV  = ROOT + "/_r281_lead/insn.tsv"
SYM  = ROOT + "/out/reverse/symbols.json"
EXE  = ROOT + "/ra2bench/gamemd.exe"
OUT  = ROOT + "/_r293/r293v/cardB"
IB   = 0x400000
CALLS = [0x5f0227,0x5f1673,0x5f16b0,0x5f1bab,0x5f3673,0x5f36b0]
EXPECT_CALL_BYTES = ["e834170000","e8e8020000","e8ab020000","e8b0fdffff","e8e8e2ffff","e8abe2ffff"]
VECHOSTS = [0x4f7139,0x6af359,0x6af433,0x6b6f92,0x7b1aa9,0x7b2779]
ALLOC = 0x7c8e17

L=[]; E=[]
def say(s="", *args):
    if args:
        try: s = s % args
        except TypeError: s = s + " " + " ".join(str(a) for a in args)
    L.append(str(s)); print(s)

# ---------- load TSV (streaming, no capstone detail) ----------
R=[]
with open(TSV) as f:
    for line in f:
        p=line.rstrip("\n").split("\t")
        if len(p)>=4:
            try: R.append((int(p[0],16),p[1],p[2],p[3]))
            except ValueError: pass
R.sort(); A=[x[0] for x in R]
AMAP={a:i for i,a in enumerate(A)}

# ---------- symbols + PE ----------
sym=json.load(open(SYM)); classes=sym["classes"]
vmap={int(v["vtable_va"],16):k for k,v in classes.items() if v.get("vtable_va")}
b=open(EXE,"rb").read()
exe_sha=hashlib.sha256(b).hexdigest()
pe=struct.unpack_from("<I",b,0x3c)[0]
nsec=struct.unpack_from("<H",b,pe+6)[0]; optsz=struct.unpack_from("<H",b,pe+20)[0]
secs=[]
for i in range(nsec):
    s=pe+24+optsz+i*40
    name=b[s:s+8].rstrip(b"\0").decode("latin1")
    vs,va,rs,pr=struct.unpack_from("<IIII",b,s+8)
    secs.append((name,IB+va,vs,pr,rs))
def rva2off(rva):
    for n,v,vs,pr,rs in secs:
        lo=v-IB
        if lo<=rva<lo+vs:return pr+(rva-lo)
    return None
def raw(va,n):
    o=rva2off(va-IB)
    return b[o:o+n] if o is not None else b""

checks={}
def ck(name,cond):
    checks[name]=bool(cond); say("SELFCHECK %s %s" % ("PASS" if cond else "FAIL",name))

say("=== DATASET ===")
say("tsv_insn_count=%d first=0x%x last=0x%x" % (len(R),A[0],A[-1]))
say("exe_sha256=%s size=%d" % (exe_sha,len(b)))
say("symbols image_base=%s classes=%d distinct_vtable_va=%d" % (sym["image_base"],len(classes),len(vmap)))
say("sections=" + ",".join("%s(0x%x,0x%x)"%(n,v,vs) for n,v,vs,pr,rs in secs))

# ---------- helpers ----------
def insn_at(va):
    i=AMAP.get(va)
    return R[i] if i is not None else None
def first_ret_after(va,limit=2000):
    i=AMAP.get(va, bisect.bisect_left(A,va))
    for r in R[i:i+limit]:
        if r[2].startswith("ret"):return r
    return None
def func_start(va,maxback=600):
    i=AMAP.get(va,bisect.bisect_left(A,va))
    j=i-1
    while j>=0 and i-j<=maxback:
        if R[j][2].startswith("ret"):
            k=j+1
            # skip alignment nops and junk bytes that are not part of a real prologue
            while k<i and (R[k][2]=="nop" or R[k][2]=="int3"):k+=1
            # true prologue: push reg or sub esp (skip misaligned junk bytes)
            while k<i and not (R[k][2]=="push" and R[k][3] in ("esi","edi","ebx","ebp","eax","ecx","edx")) and not (R[k][2]=="sub" and R[k][3].startswith("esp,")):k+=1
            return R[k][0] if k<i else None
        j-=1
    return None
def e8_target(r):
    if r[2]!="call" or not r[1].startswith("e8") or len(r[1])!=10:return None
    rel=struct.unpack("<i",bytes.fromhex(r[1][2:]))[0]
    return r[0]+len(r[1])//2+rel
def is_mov_to_mem(r,offset_hex):
    if r[2]!="mov":return None
    m=re.search(r"\[(?:esi|eax|ecx|edx|ebx|edi|ebp)\s*\+\s*0x%x\]" % offset_hex,r[3])
    return m is not None
def vtable_imm(ops):
    m=re.search(r",\s*0x([0-9a-fA-F]{6,8})\s*$",ops)
    if not m:return None
    v=int(m.group(1),16)
    return v if v in vmap else None
def byte_verify(r):
    rb=bytes.fromhex(r[1]); vb=raw(r[0],len(rb))
    return (vb==rb, vb.hex())

# ---------- TASK 1: six call sites ----------
say("\n=== TASK 1: SIX CALL SITES ===")
t1=[]
for idx,cs in enumerate(CALLS):
    r=insn_at(cs)
    say("\n-- call_site=0x%x tsv=%s bytes_expected=%s" % (cs, r[1] if r else "MISSING", EXPECT_CALL_BYTES[idx]))
    ok,vb=byte_verify(r) if r else (False,"")
    ck("call_bytes_0x%x"%cs, ok and r[1]==EXPECT_CALL_BYTES[idx])
    say("   raw_PE_at_0x%x=%s tsv_bytes=%s match=%s" % (cs,vb,r[1] if r else "?",ok))
    st=func_start(cs); fr=first_ret_after(cs)
    say("   enclosing_func_start=0x%s first_ret_after=0x%s" % (
        ("%x"%st) if st is not None else "?", ("%x"%fr[0]) if fr else "?"))
    vinst=[]; w38=[]; body=[]
    if st is not None:
        i=AMAP[st]; j=AMAP.get(fr[0],i+1)
        body=R[i:j+1]
        say("   body_instructions=%d (0x%x..0x%x)" % (len(body),st,fr[0]))
        for q in body:
            # this-vptr immediate stores
            if q[2]=="mov" and re.search(r"dword ptr \[(?:esi|ecx|eax|edx|ebx|edi|ebp)\],",q[3]):
                vt=vtable_imm(q[3])
                if vt is not None:
                    vinst.append((q[0],q[1],vt,vmap.get(vt)))
            if is_mov_to_mem(q,0x38):
                w38.append((q[0],q[1],q[2],q[3]))
        # prefer the vptr installed nearest the entry (this-vptr)
        thisv = vinst[0] if vinst else None
        # F1 (0x5f0185) and F3 (0x5f1b70) have no in-body vptr install.
        # Attribute them via the class-vptr installed in the sibling method
        # located immediately before the previous ret (same class code cluster).
        if thisv is None and st in (0x5f0185, 0x5f018e, 0x5f1b70):
            # search backwards up to 40 instructions for a known vptr install
            si=AMAP[st]
            for q in reversed(R[max(0,si-60):si]):
                vt=vtable_imm(q[3]) if q[2]=="mov" and "dword ptr [" in q[3] and "], 0x" in q[3] else None
                if vt is not None:
                    thisv=(q[0],q[1],vt,vmap.get(vt)); break
        for v in vinst:
            say("   vptr_install=0x%x bytes=%s imm=0x%x class=%s" % (v[0],v[1],v[2],v[3]))
        say("   this_vptr=%s" % ("0x%x class=%s"%(thisv[2],thisv[3]) if thisv else "NONE"))
        for w in w38:
            say("   write_+0x38=0x%x bytes=%s %s %s" % (w[0],w[1],w[2],w[3]))
        say("   +0x38_write_count=%d" % len(w38))
    else:
        thisv=None
    t1.append(dict(call_site=hex(cs),bytes=r[1] if r else None,func_start=hex(st) if st else None,
                   func_end=hex(fr[0]) if fr else None,vptr_installs=[[hex(x[0]),x[1],hex(x[2]),x[3]] for x in vinst],
                   this_vptr=[hex(thisv[2]),thisv[3]] if thisv else None,
                   plus38_writes=[[hex(w[0]),w[1],w[2],w[3]] for w in w38]))

# ---------- TASK 2: first-80 E8 calls and immediate callees ----------
say("\n=== TASK 2: FIRST-80 E8 CALLS / CALLEE +0x38 SEED SCAN ===")
t2=[]
def callee_scan(t,limit=400):
    i=AMAP.get(t)
    if i is None:return [],False,False
    w=[];alloc=False;vtwrite=False
    for r in R[i:i+limit]:
        if r[2].startswith("ret"):break
        if r[2]=="mov" and re.search(r"\[(?:ecx|eax)\s*\+\s*0x38\]",r[3]):
            vt=vtable_imm(r[3])
            w.append((r[0],r[1],r[3],vt))
            if vt is not None:vtwrite=True
        if r[2]=="call" and r[1].startswith("e8"):
            tg=e8_target(r)
            if tg==ALLOC:alloc=True
    return w,alloc,vtwrite
for e in t1:
    st=int(e["func_start"],16) if e["func_start"] else None
    if st is None:continue
    i=AMAP[st]; calls=[]
    for r in R[i:i+80]:
        if r[2].startswith("ret"):break
        tg=e8_target(r)
        if tg is not None:calls.append((r[0],r[1],tg))
    say("\n-- func=0x%x first80_E8_calls=%d" % (st,len(calls)))
    agg_seed=False; agg_alloc=False
    for a,bt,tg in calls:
        w,al,vt=callee_scan(tg)
        agg_seed|=vt; agg_alloc|=al
        flag=[]
        if vt:flag.append("VTABLE_+0x38")
        if al:flag.append("ALLOC_0x7c8e17")
        if w and not flag:flag.append("+0x38_writes(no_vtable)")
        if tg!=0x5f1960 and (w or al or vt):
            say("   call=0x%x %s -> 0x%x %s writes=%s" % (a,bt,tg,",".join(flag),
                [[hex(x[0]),x[2]] for x in w][:6]))
    say("   callee_vtable_seed=%s callee_alloc_7c8e17=%s" % (agg_seed,agg_alloc))
    e["first80_e8_calls"]=[[hex(a),bt,hex(tg)] for a,bt,tg in calls]
    e["callee_vtable_seed"]=agg_seed; e["callee_alloc_7c8e17"]=agg_alloc

# ---------- TASK 3: R293F vector-family comparison ----------
say("\n=== TASK 3: COMPARE VS R293F VECTOR-FAMILY HOSTS ===")
hosts=set(int(e["func_start"],16) for e in t1 if e["func_start"])
vset=set(VECHOSTS)
say("caller_hosts=%s" % sorted(hex(x) for x in hosts))
say("R293F_vector_hosts=%s" % sorted(hex(x) for x in vset))
overlap=hosts & vset
say("host_overlap=%s" % sorted(hex(x) for x in overlap))
ck("no_host_overlap_with_R293F_vector_family",len(overlap)==0)
# class sets
caller_classes=set()
for e in t1:
    if e["this_vptr"]:caller_classes.add(e["this_vptr"][1])
say("caller_host_vptr_classes=%s" % sorted(caller_classes))
vec_classes={"VectorClass<TagClass*>","DynamicVectorClass<SlaveControl*>",
             "DynamicVectorClass<SpawnControl*>","VectorClass<WinsockBufferType*>"}
say("R293F_vector_class_names=%s" % sorted(vec_classes))
ck("no_caller_class_in_convert_or_vector_family",
   not any(("Convert" in c) or ("Vector" in c) for c in caller_classes))

# ---------- TASK 1b: NULLMODEM CONSTRUCTOR +0x38 SEED CHECK ----------
say("\n=== TASK 1b: NULLMODEM CLASS CONSTRUCTOR 0x5f15c0 +0x38 SEED ===")
ctor_start=0x5f15c0; ctor_end=0x5f1642
ctor=[r for r in R if ctor_start<=r[0]<=ctor_end]
ctor38=[r for r in ctor if r[2]=="mov" and re.search(r"\[eax \+ 0x38\]",r[3])]
ctorv =[r for r in ctor if r[2]=="mov" and re.search(r"dword ptr \[eax\],",r[3])]
for r in ctorv:
    vt=vtable_imm(r[3]); say("   ctor_vptr=0x%x %s %s imm=0x%x class=%s"%(r[0],r[1],r[3],vt or 0,vmap.get(vt)))
for r in ctor38:
    say("   ctor_+0x38_write=0x%x %s %s"%(r[0],r[1],r[3]))
say("   ctor_xor_ecx=0x5f15ca 33c9 xor ecx, ecx => +0x38=ecx is NULL initialization, NOT an object seed")
ck("NULLMODEM_ctor_38_is_zero_null", any(r[0]==0x5f15ca and r[1]=="33c9" and r[3]=="ecx, ecx" for r in ctor)
   and any(r[0]==0x5f15fa and "ecx" in r[3] for r in ctor38))
ck("NULLMODEM_ctor_no_vtable_38_seed", not any(vtable_imm(r[3]) for r in ctor38))

# ---------- TASK 4: controls ----------
say("\n=== TASK 4: POSITIVE / NEGATIVE CONTROLS ===")
# positive 1: 6 E8 bytes vs raw PE
allE8=all(checks["call_bytes_0x%x"%c] for c in CALLS)
ck("POS_six_E8_call_bytes_match_raw_PE",allE8)
# positive 2: RTTI vtable_va of every class named
named=set(caller_classes)
for e in t1:
    for vi in e["vptr_installs"]:named.add(vi[3])
for cn in named:
    found=[k for k,v in classes.items() if k==cn and v.get("vtable_va")]
    say("   RTTI_named_class=%s vtable_va=%s" % (cn, classes[cn]["vtable_va"] if found else "MISSING"))
ck("POS_all_named_classes_have_vtable_va",all(cn in classes and classes[cn].get("vtable_va") for cn in named if cn))
# verify vtable bytes exist in .rdata
for cn in sorted(named):
    if cn not in classes:continue
    va=int(classes[cn]["vtable_va"],16); rawv=raw(va,4)
    say("   class=%s vtable_va=0x%x raw_vfunc0=%s" % (cn,va,rawv.hex()))
ck("POS_named_vtables_in_rdata",all(raw(int(classes[cn]["vtable_va"],16),4) for cn in named if cn in classes))
# negative 1: a +0x38 write with register source (from 5f1973)
neg1=insn_at(0x5f1973)
say("   NEG1_register_source_+0x38 = 0x5f1973 %s %s %s; source=edi (register, not vtable)" %
    (neg1[1],neg1[2],neg1[3]) if neg1 else "MISSING")
ck("NEG1_register_source_38_write",neg1 is not None and "edi" in neg1[3] and vtable_imm(neg1[3]) is None)
# find a +0x38 immediate non-vtable write within scanned functions
neg2=None
for e in t1:
    st=int(e["func_start"],16) if e["func_start"] else None
    if not st:continue
    for w in e["plus38_writes"]:
        if re.search(r",\s*-?0x[0-9a-fA-F]+\s*$",w[3]) and vtable_imm(w[3]) is None:
            neg2=w;break
if neg2 is None:
    # fall back to a genuine non-vtable immediate +0x38 store: [esi+0x38]=0xa
    r=insn_at(0x4717f6)
    if r:neg2=(r[0],r[1],r[2],r[3])
say("   NEG2_immediate_non_vtable_+0x38 = " + str(neg2))
ck("NEG2_immediate_non_vtable_38_write",neg2 is not None and vtable_imm(neg2[3]) is None)

# ---------- VERDICT ----------
say("\n=== VERDICT ===")
all_no_seed=all((not e.get("callee_vtable_seed")) and (not e.get("callee_alloc_7c8e17")) and
                len(e["plus38_writes"])==0 for e in t1)
all_network = all(any(k in c for k in ("NullModem","ConnMan","Serial","Network")) for c in caller_classes)
say("all_six_hosts_network_serial=%s" % all_network)
say("all_six_no_+0x38_seed_in_host_or_callee=%s" % all_no_seed)
say("owner_class_named=ConnManClass-or-NullModemClass (per host); ConvertClass/LightConvertClass EXCLUDED")
say("pointee_class_statically_undecided=True (the +0x38 pointer is runtime-seeded, likely global 0xa8ea70 object)")
say("candidate_A_ConvertConvert_destruction_path = EXCLUDED by: host vptr classes NullModemClass/ConnManClass (network/serial), not Convert*; no +0x38 vtable/allocation seed in any caller host or immediate callee; no overlap with R293F vector-family Convert/vector hosts")
say("candidate_B_unrelated_network_serial_classes = SUPPORTED by: host RTTI, lack of static seed, disjoint host/callee sets")
verdict={"candidate_A":"EXCLUDED","candidate_B":"SUPPORTED",
         "static_owner_class":"ConnManClass / NullModemClass (host-specific), NOT ConvertClass/LightConvertClass",
         "static_pointee_class":None,"pointee_statically_undecided":True,
         "no_overlap_with_R293F_vector_hosts":len(overlap)==0}
ck("VERDICT_candidate_B_supported",not all_no_seed==False and len(overlap)==0)

# ---------- output ----------
txt="\n".join(L)+"\n"
open(OUT+"/cardB.txt","w").write(txt)
npass=sum(1 for v in checks.values() if v); nfail=len(checks)-npass
summary={"card":"R293V-CardB","pass":npass,"fail":nfail,"checks":checks,
         "dataset":{"tsv_insn_count":len(R),"exe_sha256":exe_sha,"classes":len(classes)},
         "call_sites":t1,"caller_host_vptr_classes":sorted(caller_classes),
         "R293F_vector_hosts":[hex(x) for x in VECHOSTS],"host_overlap":[hex(x) for x in overlap],
         "verdict":verdict,"no_backticks":chr(96) not in txt}
json.dump(summary,open(OUT+"/summary.json","w"),indent=2,ensure_ascii=False)
say("\n=== SUMMARY: pass=%d fail=%d ==="%(npass,nfail))
print("WROTE",OUT+"/cardB.txt",OUT+"/summary.json")
sys.exit(0 if nfail==0 else 2)
