#!/usr/bin/env python3
# S427-R427-B single-run forensic collector. Static only; no gamemd.exe launch.
# Classification logic mirrors R426-A (proven H1=0/H2=5/H3=8 at 0x180), extended to 0x300.
import os, sys, re, struct, hashlib, time
import pefile
from capstone import *
from capstone.x86 import *

EXE  = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT  = "/home/t628/projects/ra2-campaign-forge/_r427/S427-R427-B"
EVID = os.path.join(OUT, "EVIDENCE.md")
TARGET = 0x47a9d0
AF10   = 0x47af10
EXPECT = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
SLICE  = 0x300
WIN_LO = 0x60
R426_SLICE = 0x180
TRACE  = 0x100

t0 = time.time()
L = []
def W(s=""): L.append(str(s))

W("# S427-R427-B EVIDENCE — 0x47a9d0 调用点 H3 站点 0x300 跨块切片")
W()
W("> 单脚本 `collect.py` 一次性运行生成；所有数字均为本机实测。")
W("> 分判规则与 R426-A 一致（在 0x180 复算 H1=0/H2=5/H3=8），本轮将窗口扩至 0x300。")
W()

# ---- 0. integrity + PE ----
raw = open(EXE,"rb").read()
sha = hashlib.sha256(raw).hexdigest()
ok  = sha == EXPECT
W("## 0. 元数据和完整性")
W()
W("| 项 | 值 |")
W("|---|---|")
W(f"| sha256 实测 | `{sha}` |")
W(f"| sha256 期望 | `{EXPECT}` |")
W(f"| 校验 | {'PASS' if ok else 'FAIL'} |")
W(f"| 文件大小 | {len(raw)} 字节 |")
W(f"| pefile / capstone | {pefile.__version__} / {__import__('capstone').__version__} |")
W()
if not ok:
    W("**FATAL: sha256 不匹配，终止。**")
    open(EVID,"w").write("\n".join(L)+"\n"); print("\n".join(L)); sys.exit(2)
pe = pefile.PE(EXE, fast_load=False)
IB  = pe.OPTIONAL_HEADER.ImageBase
W(f"ImageBase = 0x{IB:x}")
W()
W("### 段表 (pefile)")
W()
W("| # | Name | VA | VSize | RawSize | RawPtr | Characteristics |")
W("|---:|---|---:|---:|---:|---:|---|")
secs=[]
for i,s in enumerate(pe.sections):
    nm=s.Name.decode("utf-8","replace").rstrip("\x00")
    va,vs,rs,pr,ch=s.VirtualAddress,s.Misc_VirtualSize,s.SizeOfRawData,s.PointerToRawData,s.Characteristics
    secs.append((nm,va,vs,rs,pr,ch))
    W(f"| {i} | {nm} | 0x{IB+va:08x} | 0x{vs:x} | 0x{rs:x} | 0x{pr:x} | 0x{ch:x} |")
W()
def find_sec(va):
    rva=va-IB
    for nm,vs_,vsize,rs,pr,ch in secs:
        if vs_ <= rva < vs_+max(vsize,rs): return (nm,vs_,vsize,rs,pr,ch)
    return None
def va2off(va):
    z=find_sec(va)
    if not z: return None
    nm,vs_,vsize,rs,pr,ch=z
    return pr+(va-IB-vs_)
z=find_sec(TARGET)
if not z:
    W("FATAL: TARGET 不在段内"); open(EVID,"w").write("\n".join(L)+"\n"); print("\n".join(L)); sys.exit(3)
tn,tvs,tvsize,trs,tpr,tch=z
TVA=IB+tvs
TEXT=raw[tpr:tpr+trs]
W(f"含 TARGET 的段: {tn} VA=[0x{TVA:08x},0x{TVA+trs:08x}) rawSize=0x{trs:x}")
W()

# ---- decoders ----
MD = Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True   # detail used only on bounded windows
def disasm_window(va, maxlen):
    off=va2off(va)
    if off is None: return [],"no-section"
    n=min(maxlen,(tpr+trs)-off)
    ins=[]; stop=f"slice_end(0x{maxlen:x})"
    for i in MD.disasm(raw[off:off+n],va):
        ins.append(i)
        if i.mnemonic in ("ret","int3","iret","retf"):
            stop=f"early_stop:{i.mnemonic}@0x{i.address:x}"; break
    return ins,stop

def op_regs(op):
    out=set()
    if op.type==X86_OP_REG: out.add(op.reg)
    elif op.type==X86_OP_MEM:
        if op.mem.base: out.add(op.mem.base)
        if op.mem.index: out.add(op.mem.index)
    return out
EAX_SET={X86_REG_EAX,X86_REG_AX,X86_REG_AL,X86_REG_AH}
_DST0={"mov","movzx","movsx","lea","pop","movaps","movd","movq","cmovz","cmovnz","cmove","cmovne","setz","setnz","sete","setne"}
_RMW0={"add","sub","and","or","xor","adc","sbb","inc","dec","shl","shr","sar","rol","ror","imul","neg","not","xchg"}
_SRC_ONLY={"cmp","test","push"}
def op_is_eax(op): return bool(EAX_SET & op_regs(op))
def insn_eax_read(ins):
    if EAX_SET & set(ins.regs_read): return True
    ops=ins.operands; m=ins.mnemonic
    if m in _SRC_ONLY: idx=range(len(ops))
    elif m in _DST0 or m in _RMW0: idx=range(1,len(ops))
    else: idx=range(len(ops))
    return any(EAX_SET & op_regs(ops[k]) for k in idx)
def insn_eax_write(ins):
    if EAX_SET & set(ins.regs_write): return True
    ops=ins.operands
    if ins.mnemonic in _DST0 or ins.mnemonic in _RMW0:
        return bool(ops) and bool(EAX_SET & op_regs(ops[0]))
    return False
def insn_ecx_write(ins):
    if X86_REG_ECX in set(ins.regs_write): return True
    ops=ins.operands
    if ins.mnemonic in _DST0 or ins.mnemonic in _RMW0:
        return bool(ops) and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_ECX
    return False
def classify(ins):
    tags=[]; m=ins.mnemonic
    if m=="mov" and len(ins.operands)==2:
        d,s=ins.operands
        if d.type==X86_OP_REG and d.reg==X86_REG_ECX and op_is_eax(s): tags.append("mov ecx,eax")
        if d.type==X86_OP_MEM and d.mem.base==X86_REG_ESP and op_is_eax(s):
            idx="" if d.mem.index==0 else "+idx"
            tags.append("mov [esp%s+0x%x],eax"%(idx,d.mem.disp & 0xFFFFFFFF))
    if m=="push" and len(ins.operands)==1 and op_is_eax(ins.operands[0]): tags.append("push eax")
    return tags
def call_target(ins):
    for op in ins.operands:
        if op.type==X86_OP_IMM: return op.imm
    return None

# ---- 1. site scan ----
sites=[]; hits=0
for i in range(len(TEXT)-4):
    if TEXT[i]!=0xE8: continue
    rel=struct.unpack_from("<i",TEXT,i+1)[0]
    va=TVA+i
    if va+5+rel==TARGET:
        hits+=1
        one=list(MD.disasm(raw[va2off(va):va2off(va)+8],va,count=1))
        if one and one[0].mnemonic=="call" and call_target(one[0])==TARGET:
            sites.append(va)
sites=sorted(set(sites))
W("## 1. 指向 0x47a9d0 的直接 E8 调用点")
W()
W(f"- 字节级 E8 候选: {hits}; 经单指令复核: {len(sites)}; 期望 13 -> {'MATCH' if len(sites)==13 else 'MISMATCH'}")
W()
W("| idx | VA | file off | call bytes |")
W("|---:|---:|---:|---|")
for k,va in enumerate(sites):
    W(f"| {k} | 0x{va:08x} | 0x{va2off(va):x} | {raw[va2off(va):va2off(va)+5].hex()} |")
W()

# ---- per-window analysis (R426-compatible) ----
def analyze(va, slen):
    ins,stop=disasm_window(va,slen)
    win=[i for i in ins if WIN_LO <= i.address-va < slen]
    writes=[(i.address,i.address-va,i) for i in ins[1:] if insn_eax_write(i)]
    reads=[(i.address,i.address-va,i) for i in ins[1:] if insn_eax_read(i)]
    calls=[]
    for i in ins[1:]:
        if i.mnemonic=="call":
            b=raw[va2off(i.address)]
            calls.append((i.address,i.address-va,"E8/direct" if b==0xE8 else ("FF/indirect" if b==0xFF else "other"),call_target(i)))
    cnt={"mov ecx,eax":0,"mov [esp+X],eax":0,"push eax":0}
    cands=[]
    for i in win:
        for t in classify(i):
            if t.startswith("mov [esp"): cnt["mov [esp+X],eax"]+=1
            elif t in cnt: cnt[t]+=1
            else: cnt[t]=cnt.get(t,0)+1
            cands.append((i.address,t,i))
    rd_win=[i for i in win if insn_eax_read(i)]
    first_rd=(reads[0][0],reads[0][1]) if reads else None
    first_rd_win=(rd_win[0].address,rd_win[0].address-va) if rd_win else None
    # H2 gate: pre-window eax rewrite classified as unrelated-to-this (R426 rule)
    w_pre=[w for w in writes if 0<w[1]<WIN_LO]
    unrelated=False; w_desc="none"
    if w_pre:
        w=w_pre[0]; i=w[2]; ops=i.op_str
        if ((i.mnemonic=="mov" and re.match(r"eax,\s*0x",ops)) or
            (i.mnemonic in ("xor","sub") and re.match(r"(?:eax,\s*eax|ax,\s*ax|al,\s*al)",ops)) or
            (i.mnemonic=="lea" and re.match(r"eax,\s*\[esp",ops)) or
            (i.mnemonic=="mov" and re.match(r"eax,\s*\[",ops)) or
            (i.mnemonic in ("mov","xor") and re.match(r"(?:al|ax),",ops))):
            unrelated=True
        w_desc=f"0x{w[0]:08x} +0x{w[1]:x} {i.mnemonic} {ops}"
    # H3 branch merge (R426): forward jcc whose taken range crosses eax/ecx write
    jcc=[]; bm_ins=None
    for i in ins:
        if i.mnemonic.startswith("j") and i.mnemonic!="jmp":
            jcc.append(i)
            try: jt=int(i.op_str,16)
            except ValueError: continue
            if va<jt<=va+slen:
                crossed=[q for q in ins if i.address<q.address<jt and
                         (insn_eax_write(q) or insn_ecx_write(q))]
                if crossed and bm_ins is None: bm_ins=(i,crossed[0])
    ind=[c for c in calls if c[2]=="FF/indirect"]
    # candidate -> 0x100 trace
    traces=[]
    for addr,tag,insc in cands:
        sub,_=disasm_window(addr,TRACE)
        e8s=[]; af10s=[]; loads=[]; inds=[]
        for q in sub:
            if q.mnemonic=="call":
                b=raw[va2off(q.address)]
                if b==0xE8:
                    t=call_target(q); e8s.append((q.address,t))
                    if t==AF10: af10s.append((q.address,t))
                elif b==0xFF: inds.append(q.address)
            if q.mnemonic in ("lea","mov") and len(q.operands)==2 and q.operands[0].type==X86_OP_REG and q.operands[0].reg==X86_REG_ECX and q.operands[1].type==X86_OP_MEM and q.operands[1].mem.base==X86_REG_ESP:
                loads.append((q.address,"%s ecx,[esp+0x%x]"%(q.mnemonic,q.operands[1].mem.disp & 0xFFFFFFFF)))
        near=min(e8s,key=lambda z:z[0]) if e8s else None
        slot=tag if tag.startswith("mov [esp") else None
        if near is None: verdict="none"
        elif near[1]==AF10: verdict="0x47af10"
        else: verdict=f"other:0x{near[1]:x}" if near[1] is not None else "none"
        af10_slot="none"
        if af10s and slot:
            for a,tx in loads:
                m=re.search(r"0x([0-9a-f]+)",tx)
                if m and m.group(1) in slot:
                    af10_slot=f"YES static: {tx}@0x{a:x} precedes AF10@0x{af10s[0][0]:x}"; break
        traces.append(dict(addr=addr,tag=tag,near=near,af10s=af10s,loads=loads,
                           inds=inds,verdict=verdict,slot=slot,af10_slot=af10_slot))
    h1=any(z["af10_slot"].startswith("YES") for z in traces)
    h2=(cnt["mov ecx,eax"]==0 and cnt["mov [esp+X],eax"]==0 and cnt["push eax"]==0 and unrelated)
    cls="H1" if h1 else ("H2" if h2 else "H3")
    return dict(ins=ins,stop=stop,win=win,writes=writes,reads=reads,calls=calls,
                cnt=cnt,cands=cands,first_rd=first_rd,first_rd_win=first_rd_win,
                unrelated=unrelated,w_desc=w_desc,jcc=jcc,bm_ins=bm_ins,ind=ind,
                traces=traces,cls=cls)

# ---- 2. R426 replication ----
rep180=[analyze(v,R426_SLICE) for v in sites]
a180={k:sum(1 for r in rep180 if r["cls"]==k) for k in ("H1","H2","H3")}
W("## 2. R426 复算 (0x180)")
W()
W(f"- H1={a180['H1']} / H2={a180['H2']} / H3={a180['H3']} (R426 实测 0/5/8) -> {'MATCH' if a180=={'H1':0,'H2':5,'H3':8} else 'MISMATCH'}")
W()

res=[analyze(v,SLICE) for v in sites]
agg={k:sum(1 for r in res if r["cls"]==k) for k in ("H1","H2","H3")}
W(f"## 3. 逐点 0x300 跨块切片 (H1={agg['H1']} / H2={agg['H2']} / H3={agg['H3']})")
W()

def fs(i): return f"0x{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip()

for k,(va,r) in enumerate(zip(sites,res)):
    W(f"### 站点 {k}: call 0x{va:08x}")
    W()
    W(f"- 切片: 0x{va:x}..0x{va+r['ins'][-1].size if r['ins'] else va:x}; 指令 {len(r['ins'])} 条; 停止: {r['stop']}")
    W(f"- mov ecx,eax={r['cnt']['mov ecx,eax']} mov [esp+X],eax={r['cnt']['mov [esp+X],eax']} push eax={r['cnt']['push eax']}")
    fr=r["first_rd"]
    W(f"- 首个 eax 读: {'none' if not fr else f'0x{fr[0]:x} +0x{fr[1]:x}'}")
    W(f"- 首个 eax 写: {r['w_desc']} ; unrelated_to_this={r['unrelated']}")
    W(f"- jcc={len(r['jcc'])} FF-indirect={len(r['ind'])} branch_merge={'YES' if r['bm_ins'] else 'NO'}")
    if r["bm_ins"]:
        W(f"- 首次不可判边界: jcc {fs(r['bm_ins'][0])} 跨过 {fs(r['bm_ins'][1])}")
    else:
        W("- 首次不可判边界: 无")
    W("- jcc/jmp 基本块边界及边界后 eax 状态:")
    for i in r["jcc"]+[i for i in r["ins"] if i.mnemonic=="jmp"]:
        W(f"  - {fs(i)} -> 0x{int(i.op_str,16):x}" if re.fullmatch(r"[0-9a-f]+",i.op_str) else f"  - {fs(i)}")
    W("- E8 直接 / FF 间接调用:")
    for a,o,kk,t in r["calls"]:
        W(f"  - 0x{a:x} +0x{o:x} {kk} target={'0x%x'%t if t is not None else 'indirect'}")
    W("- eax 消费候选 -> +0x100 最近 call:")
    if not r["traces"]: W("  - 无")
    for z in r["traces"]:
        near="none" if not z["near"] else f"0x{z['near'][0]:x} target=0x{z['near'][1]:x}" if z["near"][1] is not None else f"0x{z['near'][0]:x} indirect"
        W(f"  - 0x{z['addr']:x} {z['tag']} -> nearest {near}; verdict={z['verdict']}; AF10_this_slot={z['af10_slot']}")
    W(f"- **分类: {r['cls']}**")
    W()
    W("<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>")
    W()
    W("| addr | bytes | mnemonic | operands | W eax | R eax | kind |")
    W("|---:|---|---|---|---|---|---|")
    for i in r["ins"]:
        W(f"| 0x{i.address:x} | {i.bytes.hex()} | {i.mnemonic} | {i.op_str} | {'Y' if insn_eax_write(i) else ''} | {'Y' if insn_eax_read(i) else ''} | {'jcc' if i.mnemonic.startswith('j') and i.mnemonic!='jmp' else ('jmp' if i.mnemonic=='jmp' else ('call' if i.mnemonic=='call' else ''))} |")
    W()
    W("</details>")
    W()

# ---- 4. conclusion table ----
W("## 4. 结论表")
W()
W("| idx | call VA | 分类 | 首次不可判地址:指令 | 首个 eax 写 (unrelated) | 消费候选/最近 call 判定 | 停止原因 | 静态可判/不可判分界 |")
W("|---:|---:|:--:|---|---|---|---|---|")
for k,(va,r) in enumerate(zip(sites,res)):
    u="无" if not r["bm_ins"] else f"0x{r['bm_ins'][0].address:x} {r['bm_ins'][0].mnemonic} {r['bm_ins'][0].op_str}"
    vv=";".join(z["verdict"] for z in r["traces"]) if r["traces"] else "none"
    b=f"0x{r['bm_ins'][0].address:x}" if r["bm_ins"] else (f"0x{r['writes'][0][0]:x}" if r["writes"] else "none")
    side="不可判" if r["bm_ins"] else "可判"
    W(f"| {k} | 0x{va:x} | {r['cls']} | {u} | {r['w_desc']} / {r['unrelated']} | {vv} | {r['stop']} | {side}@{b} |")
W()
W(f"聚合 (0x300): H1={agg['H1']} / H2={agg['H2']} / H3={agg['H3']} (总 {len(sites)})")
h3s=[(k,sites[k],res[k]) for k in range(len(sites)) if rep180[k]["cls"]=="H3"]
h3now={k:res[k]["cls"] for k,_,_ in h3s}
W()
c_agg={k:sum(1 for v in h3now.values() if v==k) for k in ("H1","H2","H3")}
W(f"R426 的 8 个 H3 站点在 0x300 窗口: 编号 {[k for k,_,_ in h3s]}")
W(f"其中 H1={c_agg['H1']} / H2={c_agg['H2']} / H3={c_agg['H3']}")
W("禁止强行闭合：所有 branch_merge 站点保留 H3 并给出首次不可判地址，不按调用约定推测。")
W()

# ---- 5. controls ----
W("## 5. 正反控 (同命令输出)")
W()
pv=0x47a9e9; po=va2off(pv); pb=raw[po:po+20]
pi=list(MD.disasm(pb,pv))
W(f"### 正控 0x{pv:x}")
W(f"- 字节: `{pb[:16].hex()}`")
for i in pi[:6]: W(f"  - {fs(i)}")
t0c=call_target(pi[0]) if pi and pi[0].mnemonic=="call" else None
W(f"- 首指令 call 目标=0x{t0c:x} (期望 0x47ae10) -> {'PASS' if t0c==0x47ae10 else 'FAIL'}")
movs=[i for i in pi[:6] if i.mnemonic=="mov" and "eax" in i.op_str and "esi" in i.op_str]
W(f"- 后续 mov eax,esi: {'; '.join(fs(i) for i in movs) if movs else '未在前6条发现'}")
W()
nv=0x47a9d1; no=va2off(nv)
ni=list(MD.disasm(raw[no:no+8],nv,count=1))
W(f"### 反控1 错锚 0x{nv:x}")
W(f"- 0x47a9d0 字节: `{raw[va2off(TARGET):va2off(TARGET)+8].hex()}`")
W(f"- 0x{nv:x} 字节: `{raw[no:no+8].hex()}`")
W(f"- 解码: {fs(ni[0]) if ni else 'undecodable'} -> 非 E8 call 起点: {'PASS' if not (ni and ni[0].mnemonic=='call' and raw[no]==0xE8) else 'FAIL'}")
W("- 0x47a9d1=TARGET+1, 仅作错锚控制, 不采信。")
W()
def run(b,ch):
    bl,bs,cur,st=0,0,0,0
    for i,x in enumerate(b):
        if x==ch:
            if cur==0: st=i
            cur+=1
            if cur>bl: bl,bs=cur,st
        else: cur=0
    return bl,bs
l9,s9=run(TEXT,0x90); lc,sc=run(TEXT,0xCC)
if l9>=lc: nl,ns,nb=l9,s9,0x90
else: nl,ns,nb=lc,sc,0xCC
nva=TVA+ns; nc=TEXT[ns:ns+min(nl,32)]
nz=list(MD.disasm(nc,nva))
nr=sum(1 for i in nz if insn_eax_read(i))
W(f"### 反控2 nop/int3 填充区")
W(f"- 区间 0x{nva:x}..0x{nva+len(nc):x} 字节(0x{nb:02x}): `{nc[:16].hex()}`")
W(f"- 指令 {len(nz)} 条, eax 读计数={nr} -> {'PASS' if nr==0 else 'FAIL'}")
W("- 仅作控制, 不采信。")
W()

el=time.time()-t0
W("## 6. 回填占位字段")
W()
W("| 字段 | 值 |")
W("|---|---|")
W("| 实际轮数 | __FILL__ |")
W(f"| 脚本实测耗时(秒) | {el:.2f} |")
W("| 是否 OVERTIME | __FILL__ |")
W("| 主会话复算结论 | __FILL__ |")
W()

txt="\n".join(L)+"\n"
os.makedirs(OUT,exist_ok=True)
open(EVID,"w").write(txt)
print("=== S427-R427-B ===")
print("sha:",sha,"PASS" if ok else "FAIL")
print("sites:",len(sites),[hex(v) for v in sites])
print("R426 replication 0x180:",a180)
print("primary 0x300:",agg)
print("R426-H3 subset 0x300:",c_agg)
print("per-site:",[(k,hex(v),r["cls"],None if not r["bm_ins"] else hex(r["bm_ins"][0].address)) for k,(v,r) in enumerate(zip(sites,res))])
print("pos-ctrl call target:",None if t0c is None else hex(t0c),"nop eax reads:",nr)
print("elapsed %.2fs"%el,"EVIDENCE bytes:",len(txt))
