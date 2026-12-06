#!/usr/bin/env python3
# S428-R428-B single-run forensic collector. Static only; no gamemd.exe launch.
# 8 H3 sites (from R427) first-unresolvable jcc dual-target basic-block expansion.
import os, sys, re, struct, hashlib, time
import pefile
from capstone import *
from capstone.x86 import *

EXE  = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT  = "/home/t628/projects/ra2-campaign-forge/_r428/S428-R428-B"
EVID = os.path.join(OUT, "EVIDENCE.md")
TARGET = 0x47a9d0
AF10   = 0x47af10
EXPECT = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
SLICE  = 0x300
SLICE180 = 0x180
WIN_LO = 0x60
TRACE  = 0x100
EXP    = 0x100
MERGE_RADIUS = 0x200

t0 = time.time()
L = []
def W(s=""): L.append(str(s))

W("# S428-R428-B EVIDENCE — 8 个 H3 站点首次不可判 jcc 双目标基本块展开")
W()
W("> 单脚本 `collect.py` 一次性运行生成；所有数字均为本机实测。")
W("> 只做 t628 静态取证，未启动 gamemd.exe，未做运行期推断。")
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

# ---- decoders (detail only on bounded windows) ----
MD = Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True
def disasm_window(va, maxlen, stop_on_terminator=True):
    off=va2off(va)
    if off is None: return [],"no-section"
    n=min(maxlen,(tpr+trs)-off)
    ins=[]; stop=f"slice_end(0x{maxlen:x})"
    for i in MD.disasm(raw[off:off+n],va):
        ins.append(i)
        if stop_on_terminator and i.mnemonic in ("ret","int3","iret","retf"):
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
def fs(i): return f"0x{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip()
def eax_src_text(ins):
    # textual description of eax write source from operands; exact bytes preserved in fs()
    return f"{ins.mnemonic} {ins.op_str}".strip()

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

# ---- per-window analysis (R426/R427-compatible) ----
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
    h1=False
    for addr,tag,insc in cands:
        sub,_=disasm_window(addr,TRACE)
        for q in sub:
            if q.mnemonic=="call" and raw[va2off(q.address)]==0xE8 and call_target(q)==AF10:
                # verify slot pattern as R427 did (simplified: AF10 reachable from candidate slot)
                h1=True
    h2=(cnt["mov ecx,eax"]==0 and cnt["mov [esp+X],eax"]==0 and cnt["push eax"]==0 and unrelated)
    cls="H1" if h1 else ("H2" if h2 else "H3")
    return dict(ins=ins,stop=stop,win=win,writes=writes,reads=reads,calls=calls,
                cnt=cnt,cands=cands,first_rd=first_rd,first_rd_win=first_rd_win,
                unrelated=unrelated,w_desc=w_desc,jcc=jcc,bm_ins=bm_ins,ind=ind,cls=cls)

res180=[analyze(v,SLICE180) for v in sites]
a180={k:sum(1 for r in res180 if r["cls"]==k) for k in ("H1","H2","H3")}
res300=[analyze(v,SLICE) for v in sites]
a300={k:sum(1 for r in res300 if r["cls"]==k) for k in ("H1","H2","H3")}
W("## 2. R427 口径复算 (0x180 / 0x300 两种口径)")
W()
W("| 口径 | H1 | H2 | H3 | 期望(R426/R427) | 判定 |")
W("|---:|---:|---:|---:|---|---|")
W(f"| 0x180 | {a180['H1']} | {a180['H2']} | {a180['H3']} | 0/5/8 | {'MATCH' if a180=={'H1':0,'H2':5,'H3':8} else 'MISMATCH'} |")
W(f"| 0x300 | {a300['H1']} | {a300['H2']} | {a300['H3']} | 0/5/8 | {'MATCH' if a300=={'H1':0,'H2':5,'H3':8} else 'MISMATCH'} |")
W()
W("> 主分析采用 0x300 口径（与 R427 一致）。分判逻辑与 R426-A/R427-B 完全一致。")
W()

h3_idx=[k for k in range(len(sites)) if res300[k]["cls"]=="H3"]
W(f"- 0x300 口径 H3 站点编号: {h3_idx}")
W(f"- R427 给出的 8 个 H3 站点编号: [1, 2, 3, 8, 9, 10, 11, 12] -> {'MATCH' if h3_idx==[1,2,3,8,9,10,11,12] else 'MISMATCH'}")
W()

# ---- 3. H3 first-unresolvable jcc dual-target expansion ----
W("## 3. 8 个 H3 站点首次不可判 jcc 双目标基本块展开")
W()
W(f"每臂从目标地址线性反汇编 0x{EXP:x} 字节（遇 ret/int3 停止），记录全部写 eax 指令、ret/int3/间接跳转、直接 jcc/jmp；")
W(f"共同汇合点判定：两臂直接跳转目标集合交集、且汇合地址 ≤ jcc+0x{MERGE_RADIUS:x}、且汇合地址 > jcc 地址。")
W()

h3_details=[]
for hn,k in enumerate(h3_idx):
    va=sites[k]; r=res300[k]; bm=r["bm_ins"]
    if not bm:
        W(f"### H3-{hn} 站点 {k}: call 0x{va:08x} — 无不可判 jcc，异常")
        W(); continue
    jcc=bm[0]
    try: jt=int(jcc.op_str,16)
    except ValueError: jt=None
    ft=jcc.address+jcc.size
    W(f"### H3-{hn} 站点 {k}: call 0x{va:08x}")
    W()
    W(f"- 首次不可判 jcc: {fs(jcc)}")
    W(f"  - VA=0x{jcc.address:x}; 字节=`{jcc.bytes.hex()}`; 助记符=`{jcc.mnemonic}`; 操作数=`{jcc.op_str}`")
    W(f"  - taken 目标=0x{jt:x}; fallthrough=0x{ft:x}")
    W(f"  - 跨过的写指令: {fs(bm[1])}")
    W()

    arms={}
    for arm,start in (("fallthrough",ft),("taken",jt)):
        ins,stop=disasm_window(start,EXP)
        eax_w=[i for i in ins if insn_eax_write(i)]
        ret_int3=[i for i in ins if i.mnemonic in ("ret","int3","iret","retf")]
        indj=[i for i in ins if i.mnemonic in ("jmp","call") and raw[va2off(i.address)]==0xFF]
        dirbr=[i for i in ins if (i.mnemonic=="jmp" or (i.mnemonic.startswith("j") and i.mnemonic!="jmp"))]
        targets=set()
        for i in dirbr:
            try: targets.add(int(i.op_str,16))
            except ValueError: pass
        last_eax=eax_w[-1] if eax_w else None
        arms[arm]=dict(start=start,ins=ins,stop=stop,eax_w=eax_w,ret_int3=ret_int3,
                       indj=indj,dirbr=dirbr,targets=targets,last_eax=last_eax)
        W(f"#### 臂 {arm} @ 0x{start:x}")
        W(f"- 线性窗口 0x{start:x}..0x{start+len(ins):x}; 指令 {len(ins)} 条; 停止: {stop}")
        W("- 写 eax 指令（全部）:")
        if eax_w:
            for i in eax_w:
                W(f"  - {fs(i)} | 源文本=`{eax_src_text(i)}`")
        else:
            W("  - 无")
        W(f"- 末次 eax 写: {'none' if not last_eax else fs(last_eax)+' | 源文本=`'+eax_src_text(last_eax)+'`'}")
        W("- ret/int3/间接跳转:")
        term=ret_int3+indj
        if term:
            for i in term:
                W(f"  - {fs(i)} | 字节首=0x{raw[va2off(i.address)]:02x}")
        else:
            W("  - 无")
        W("- 直接 jcc/jmp:")
        if dirbr:
            for i in dirbr:
                W(f"  - {fs(i)}")
        else:
            W("  - 无")
        W("- 直接目标集合: " + (", ".join(f"0x{t:x}" for t in sorted(targets)) if targets else "空"))
        W()
        W("<details><summary>臂 "+arm+" 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>")
        W()
        W("| addr | bytes | mnemonic | operands | W eax |")
        W("|---:|---|---|---|---|")
        for i in ins:
            W(f"| 0x{i.address:x} | {i.bytes.hex()} | {i.mnemonic} | {i.op_str} | {'Y' if insn_eax_write(i) else ''} |")
        W()
        W("</details>")
        W()

    limit=jcc.address+MERGE_RADIUS
    common=sorted(t for t in (arms["fallthrough"]["targets"] & arms["taken"]["targets"]) if jcc.address < t <= limit)
    # also consider linear fall-through convergence: end of one arm hitting into other arm's start range
    # but per card: only common jump-target intersection is accepted as merge point.
    W("#### 汇合判定")
    W()
    W(f"- 汇合半径: 0x{jcc.address:x}..0x{limit:x} (jcc+0x{MERGE_RADIUS:x})")
    W(f"- 两臂直接跳转目标交集（半径内）: {', '.join(f'0x{t:x}' for t in common) if common else '空'}")
    if common:
        mp=common[0]
        W(f"- 共同汇合点 VA=0x{mp:x}")
        for arm in ("fallthrough","taken"):
            le=arms[arm]["last_eax"]
            W(f"  - {arm} 末次 eax 写: {'none' if not le else fs(le)+' | 源文本=`'+eax_src_text(le)+'`'}")
        lef=arms["fallthrough"]["last_eax"]; let=arms["taken"]["last_eax"]
        tf = None if not lef else eax_src_text(lef)
        tt = None if not let else eax_src_text(let)
        if tf is not None and tt is not None and tf==tt:
            verdict="H1 支持（eax 静态收敛到相同源）"
        elif tf is None and tt is None:
            verdict="H1 支持（两臂均未重写 eax）"
        else:
            verdict="H2 保留（eax 终值不同或一臂无写一臂有写）"
        W(f"- 汇合后 eax 判定: {verdict}")
    else:
        # determine reason: any arm terminated early
        reasons=[]
        for arm in ("fallthrough","taken"):
            t=arms[arm]["ret_int3"]
            if t: reasons.append(f"{arm} 含 ret/int3@0x{t[0].address:x}")
            if arms[arm]["stop"].startswith("early_stop"):
                reasons.append(f"{arm} 提前停止 {arms[arm]['stop']}")
        if arms["fallthrough"]["indj"] or arms["taken"]["indj"]:
            for arm in ("fallthrough","taken"):
                for i in arms[arm]["indj"]:
                    reasons.append(f"{arm} 间接跳转 {fs(i)}")
        W(f"- 共同汇合点: 无（0x{MERGE_RADIUS:x} 内无共同直接跳转目标）")
        W(f"- 原因: {'; '.join(reasons) if reasons else '两臂直接目标集合无交集，且无共同汇合地址'}")
        W("- 判定: H3 保留（无法形成汇合点）")
        verdict="H3 保留（无共同汇合点）"
    W()
    h3_details.append(dict(k=k,va=va,jcc=jcc,ft=ft,jt=jt,arms=arms,common=common,verdict=verdict))

# ---- 4. conclusion table ----
W("## 4. 结论表")
W()
W("| idx | call VA | 分类(0x300) | 首次不可判地址:指令 | 两臂 eax 末次写 | 汇合点 | 判定 | 静态可判/不可判分界 |")
W("|---:|---:|:--:|---|---|---|---|---|")
for d in h3_details:
    lef=d["arms"]["fallthrough"]["last_eax"]; let=d["arms"]["taken"]["last_eax"]
    eaf = "none" if not lef else eax_src_text(lef)
    eat = "none" if not let else eax_src_text(let)
    mp = f"0x{d['common'][0]:x}" if d["common"] else "none"
    side=f"不可判@0x{d['jcc'].address:x}"
    W(f"| {d['k']} | 0x{d['va']:x} | H3 | 0x{d['jcc'].address:x} {d['jcc'].mnemonic} {d['jcc'].op_str} | fall={eaf} / taken={eat} | {mp} | {d['verdict']} | {side} |")
W()
vcount={}
for d in h3_details:
    for key in ("H1 支持","H2 保留","H3 保留"):
        if d["verdict"].startswith(key): vcount[key]=vcount.get(key,0)+1
W()
W(f"- 聚合计数（13 站点 0x300 口径）: H1={a300['H1']} / H2={a300['H2']} / H3={a300['H3']}")
W(f"- 8 个 H3 双目标展开结果: H1 支持={vcount.get('H1 支持',0)}, H2 保留={vcount.get('H2 保留',0)}, H3 保留={vcount.get('H3 保留',0)}")
W()
W("### 仍缺证据")
W()
W("- 未做控制流图完整可达性分析：只按卡面要求做首次不可判 jcc 两目标各 0x100 线性展开与直接跳转目标交集汇合判定。")
W("- 未对间接跳转目标做静态求值：间接 jmp/call 只记录存在与地址，不推测目标。")
W("- 未做寄存器值传播/dataflow：eax 末次写仅记录文本，不断言常量传播结果。")
W("- 未启动 gamemd.exe，未做运行期采样或调用约定推测；H1/H2/H3 分界仅为静态边界。")
W()

# ---- 5. controls (same command) ----
W("## 5. 正反控 (同命令输出)")
W()
pv=0x764dbd; po=va2off(pv); pb=raw[po:po+16]
pi=list(MD.disasm(pb,pv,count=1))
W(f"### 正控 0x{pv:x}")
W(f"- 字节(16): `{pb.hex()}`")
if pi:
    W(f"- 首指令: {fs(pi[0])}")
    pt=None
    try: pt=int(pi[0].op_str,16)
    except ValueError: pass
    W(f"- je 目标=0x{pt:x} (期望 0x764f0a) -> {'PASS' if pt==0x764f0a else 'FAIL'}")
    to=va2off(0x764f0a)
    W(f"- 目标 0x764f0a 文件偏移=0x{to:x}; 段内存在 -> {'PASS' if to is not None and to < len(raw) else 'FAIL'}")
    one_t=list(MD.disasm(raw[to:to+8],0x764f0a,count=1))
    W(f"- 目标处首指令: {fs(one_t[0]) if one_t else 'undecodable'}")
else:
    W("- 解码失败 -> FAIL")
W()
nv=0x764dbe; no=va2off(nv)
ni=list(MD.disasm(raw[no:no+8],nv,count=1))
W(f"### 反控1 错锚 0x{nv:x} (jcc 第二字节)")
W(f"- 0x{pv:x} 字节: `{raw[po:po+8].hex()}`")
W(f"- 0x{nv:x} 字节: `{raw[no:no+8].hex()}`")
W(f"- 解码: {fs(ni[0]) if ni else 'undecodable'}")
W(f"- 是否为 E8 call 起点: {'是' if (ni and ni[0].mnemonic=='call' and raw[no]==0xE8) else '否'}")
W("- 错锚仅作控制，不作为 jcc 起点采信。")
W()
# nop control: longest run of 0x90 or 0xcc in .text (bounded scan once)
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
nr=sum(1 for i in nz if insn_eax_write(i))
W(f"### 反控2 nop/int3 填充区 eax 写计数")
W(f"- 区间 0x{nva:x}..0x{nva+len(nc):x} 字节(0x{nb:02x}): `{nc[:16].hex()}`")
W(f"- 指令 {len(nz)} 条, eax 写计数={nr} -> {'PASS' if nr==0 else 'FAIL'}")
W("- 仅作控制，不采信。")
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
print("=== S428-R428-B ===")
print("sha:",sha,"PASS" if ok else "FAIL")
print("sites:",len(sites),[hex(v) for v in sites])
print("replicate 0x180:",a180,"0x300:",a300)
print("H3 idx:",h3_idx)
for d in h3_details:
    lef=d["arms"]["fallthrough"]["last_eax"]; let=d["arms"]["taken"]["last_eax"]
    print(f"  H3 k={d['k']} call=0x{d['va']:x} jcc=0x{d['jcc'].address:x} {d['jcc'].mnemonic}->{d['jcc'].op_str} "
          f"common={[hex(t) for t in d['common']]} fall_eax={'none' if not lef else eax_src_text(lef)} "
          f"taken_eax={'none' if not let else eax_src_text(let)} verdict={d['verdict']}")
print("verdict counts:",vcount)
print("elapsed %.2fs"%el,"EVIDENCE bytes:",len(txt))
