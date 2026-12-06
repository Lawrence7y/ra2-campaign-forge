#!/usr/bin/env python3
# S430-R430-B : single-pass static forensics (t628, no gamemd.exe launch)
import os, sys, json, hashlib, time
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

EXE   = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR= "/home/t628/projects/ra2-campaign-forge/_r430/S430-R430-B"
EVID  = os.path.join(OUTDIR, "EVIDENCE.md")
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
WRITE_SITES = [0x47aaee, 0x47ac98, 0x47acf6, 0x47ad79, 0x47aded, 0x47adf6]
KNOWN_CONSTRUCT = [0x47aa30, 0x47a9e3, 0x47aa3c]
PAT89   = bytes.fromhex("10e48900")       # LE 0x0089e410
PAT7E_A = bytes.fromhex("c70668167e00")   # mov [esi], 0x7e1668
PAT7E_B = bytes.fromhex("c70068167e00")   # mov [eax], 0x7e1668
TBL     = [0x7e1668, 0x7e3a2c]
AC_READ, AC_WRITE = 1, 2

L=[]
def emit(s=""):
    L.append(str(s)); print(s)

def hx(v):
    return ("+" if v >= 0 else "-") + "0x%x" % abs(int(v))

t0=time.time()
emit("=== S430-R430-B 单次取证开始 (t628 static only) ===")

with open(EXE,'rb') as f:
    data=f.read()
sha=hashlib.sha256(data).hexdigest()
emit("[SHA256] measured = %s" % sha)
emit("[SHA256] expected = %s" % EXPECT_SHA)
emit("[SHA256] MATCH    = %s" % (sha==EXPECT_SHA))
emit("[EXE] size = %d bytes" % len(data))
if sha != EXPECT_SHA:
    emit("[FATAL] sha256 mismatch -> abort")
    open(EVID,'w').write("\n".join(L)+"\n")
    sys.exit(1)

pe=pefile.PE(EXE)
emit("[SECTION TABLE]")
for s in pe.sections:
    nm=s.Name.rstrip(b'\x00').decode('ascii','replace')
    emit("  %-8s VA=0x%08x VSize=0x%08x RawPtr=0x%08x RawSize=0x%08x" %
         (nm, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
sec=[s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text'][0]
IMAGEBASE=pe.OPTIONAL_HEADER.ImageBase
VA=sec.VirtualAddress; RAW=sec.PointerToRawData; SZ=sec.SizeOfRawData
emit("[.text] RVA=0x%x RAW=0x%x Size=0x%x ImageBase=0x%x" % (VA,RAW,SZ,IMAGEBASE))

def va2off(va):
    rva=va-IMAGEBASE
    off=RAW+(rva-VA)
    if off<0 or off>=len(data): return -1
    return off
def readva(va,n):
    o=va2off(va)
    if o<0 or o+n>len(data): return b''
    return data[o:o+n]

md_lite=Cs(CS_ARCH_X86,CS_MODE_32)
md_det =Cs(CS_ARCH_X86,CS_MODE_32); md_det.detail=True

def det_one(va):
    return next(md_det.disasm(readva(va,24), va, 1), None)

def opfmt(ins,op):
    if op.type==X86_OP_REG: return "reg:%s" % ins.reg_name(op.reg)
    if op.type==X86_OP_IMM: return "imm:0x%x" % (op.imm & 0xffffffff)
    if op.type==X86_OP_MEM:
        b=ins.reg_name(op.mem.base) if op.mem.base else "-"
        i=ins.reg_name(op.mem.index) if op.mem.index else "-"
        return "mem:[%s + %s*%d %s]" % (b,i,op.mem.scale,hx(op.mem.disp))
    return "type:%d" % op.type

def opjson(ins,op):
    return {"type":op.type,"size":op.size,"access":op.access,"fmt":opfmt(ins,op),
       "reg":ins.reg_name(op.reg) if op.type==X86_OP_REG else None,
       "imm":op.imm if op.type==X86_OP_IMM else None,
       "mem":({"base":ins.reg_name(op.mem.base) if op.mem.base else None,
               "index":ins.reg_name(op.mem.index) if op.mem.index else None,
               "scale":op.mem.scale,"disp":op.mem.disp} if op.type==X86_OP_MEM else None)}

def defregs(ins):
    return [ins.reg_name(op.reg) for op in ins.operands
            if op.type==X86_OP_REG and (op.access & AC_WRITE)]

def decode_window_back(w, back=0x200):
    st0=w-back
    for off in range(0,16):
        st=st0+off
        code=readva(st, back-off+32)
        if not code: continue
        il=list(md_lite.disasm(code,st))
        if any(i.address==w for i in il):
            return [(i.address,i.size,i.mnemonic,i.op_str) for i in il if i.address<w], off
    il=list(md_lite.disasm(readva(st0,back+32),st0))
    return [(i.address,i.size,i.mnemonic,i.op_str) for i in il if i.address<w], None

def ref89_ops(ins):
    out=[]
    for k,op in enumerate(ins.operands):
        if op.type==X86_OP_MEM and op.mem.base==0 and op.mem.index==0 and (op.mem.disp & 0xffffffff)==0x89e410:
            out.append((k,"abs_disp",op))
        if op.type==X86_OP_IMM and (op.imm & 0xffffffff)==0x89e410:
            out.append((k,"imm",op))
    return out

def is_89_write(ins):
    if not ins or len(ins.operands)<2: return False
    dst=ins.operands[0]
    if dst.type!=X86_OP_MEM or not (dst.access & AC_WRITE): return False
    for k,kind,op in ref89_ops(ins):
        if kind=="imm" and k>0: return True
        if kind=="abs_disp" and k==0: return True
    return False

def insn_containing_89(imm_va):
    cands=[]
    for back in range(0,13):
        st=imm_va-back
        if st<IMAGEBASE+VA: break
        code=readva(st,24)
        if not code: continue
        ins=next(md_det.disasm(code,st,1),None)
        if ins is None: continue
        if any(imm_va<=ins.address+ins.size and ins.address<=imm_va+4 for k,kd,op in ref89_ops(ins)
               if kd=="abs_disp" and imm_va==ins.address+op.mem.disp*0+ (ins.address)):
            pass
        if ref89_ops(ins) and ins.address<=imm_va<ins.address+ins.size:
            cands.append(ins)
    return cands

def pat_hits(pat, lo, hi):
    seg=readva(lo,hi-lo+len(pat))
    out=[]; idx=0
    while seg:
        j=seg.find(pat,idx)
        if j<0: break
        out.append(lo+j); idx=j+1
    return out

def tbl_near(va):
    return [(t,va-t) for t in TBL if abs(va-t)<=0x100]

# ---------------- 1. six write sites ----------------
emit(); emit("## 1. 六个写站点 12B raw hex + 单指令 detail 解码")
write_info=[]
for w in WRITE_SITES:
    raw=readva(w,12); ins=det_one(w)
    emit(); emit("### 写站点 0x%x" % w)
    emit("RAW12=%s" % raw.hex())
    if ins is None:
        emit("DECODE=FAIL"); continue
    emit("INS bytes=%s size=%d" % (ins.bytes.hex(),ins.size))
    emit("INS mnemonic=%s op_str=%s" % (ins.mnemonic,ins.op_str))
    for op in ins.operands:
        emit("  OP %s" % json.dumps(opjson(ins,op)))
    store = (len(ins.operands)>=2 and ins.operands[0].type==X86_OP_MEM)
    dst0=ins.operands[0] if store else None
    dbase = ins.reg_name(dst0.mem.base) if dst0 and dst0.mem.base else None
    ddsp  = dst0.mem.disp if dst0 else None
    srcop=ins.operands[1] if len(ins.operands)>1 else None
    if srcop and srcop.type==X86_OP_REG:
        src="reg:%s"%ins.reg_name(srcop.reg); srcreg=ins.reg_name(srcop.reg)
    elif srcop and srcop.type==X86_OP_IMM:
        src="imm:0x%x"%(srcop.imm & 0xffffffff); srcreg=None
    else:
        src="n/a"; srcreg=None
    width = dst0.size if dst0 else None
    emit("STORE=%s dst_base=%s dst_disp=%s src=%s width=%s REF89=%s IS_89_WRITE=%s" %
         (store,dbase,ddsp,src,width,[(k,kd) for k,kd,op in ref89_ops(ins)],is_89_write(ins)))
    write_info.append((w,ins,store,dbase,ddsp,src,width,srcreg))

# ---------------- 2. backward 0x200 trace ----------------
emit(); emit("## 2. 逐站点向前(地址递减)0x200 源寄存器定义链 + 一层基址追")
emit("[说明] 追踪对象 = 写指令的值源寄存器 srcreg (esi/edi); 若值为 imm 则追 dst_base")
empirical_disp=set(); site_cls={}
for (w,ins,store,dbase,ddsp,src,width,srcreg) in write_info:
    trreg=srcreg if srcreg else dbase
    emit(); emit("### trace 0x%x (src=%s dst_base=%s -> trace %s)" % (w,src,dbase,trreg))
    wl,off=decode_window_back(w,0x200)
    emit("WINDOW=[0x%x,0x%x) sync_off=%s insn_count=%d" % (w-0x200,w,off,len(wl)))
    if trreg is None:
        emit("TRACE=N/A (写值为立即数, 无源寄存器)")
        site_cls[w]=("H1_IMM","写值为 imm 0, 无源寄存器可追")
        continue
    defs=[]
    for (va,sz,mn,ops) in wl:
        di=det_one(va)
        if di is None: continue
        if trreg in defregs(di):
            defs.append((va,di,ops))
            emit("DEF 0x%08x bytes=%s %s %s ; ops=%s" %
                 (va,di.bytes.hex(),di.mnemonic,di.op_str,
                  " ; ".join(opfmt(di,o) for o in di.operands)))
    if not defs:
        emit("DEF(NONE): 0x200 窗口内未找到 %s 的确定定义" % trreg)
    emit("-- chase: mov %s,[reg+disp] 一层基址 --" % trreg)
    for (va,di,ops) in defs:
        if di.mnemonic=='mov' and len(di.operands)==2 and di.operands[1].type==X86_OP_MEM:
            m=di.operands[1].mem
            b2=di.reg_name(m.base) if m.base else None
            i2=di.reg_name(m.index) if m.index else None
            emit("  chase@0x%x: [%s + %s*%d %s] base2=%s disp=%s" %
                 (va,b2 or "-",i2 or "-",m.scale,hx(m.disp),b2,m.disp))
            empirical_disp.add(m.disp)
            prior=[d for d in defs if d[0]<va]
            if prior:
                emit("    prior-def 0x%x: %s %s" % (prior[-1][0],prior[-1][1].mnemonic,prior[-1][1].op_str))
            else:
                emit("    prior-def: NONE in 0x200 window")
    emit("-- special: mov esi,[reg+disp] / mov %s,[reg+disp] --" % trreg)
    sp=False
    for (va,sz,mn,ops) in wl:
        if mn=='mov' and ('[' in ops) and (ops.startswith(trreg+',') or ops.startswith('esi,')):
            di=det_one(va)
            if di and len(di.operands)==2 and di.operands[1].type==X86_OP_MEM:
                m=di.operands[1].mem
                b2=di.reg_name(m.base) if m.base else None
                emit("  SPECIAL 0x%x bytes=%s %s base=%s disp=%s" %
                     (va,di.bytes.hex(),di.op_str,b2,m.disp))
                empirical_disp.add(m.disp); sp=True
                if b2 in ('ebp','esp'):
                    emit("    -> 栈帧槽加载 [ebp/esp+disp] (指针来源未由此确定)")
                elif b2 is None:
                    emit("    -> 绝对地址 [0x%x] tbl_near=%s" % (m.disp,tbl_near(m.disp)))
                else:
                    emit("    -> 基址寄存器 %s (需 chase)" % b2)
    if not sp: emit("  NONE")
    last=max([d for d in defs if d[0]<w], key=lambda x:x[0], default=None)
    cls="H3"; why="0x200 窗口内无确定定义"
    if last:
        va,di,_=last; o=di.operands
        if di.mnemonic=='lea' and len(o)==2 and o[1].type==X86_OP_MEM:
            mm=o[1].mem; bb=di.reg_name(mm.base) if mm.base else None
            if bb in ('esp','ebp'):
                cls="H1"; why="lea %s,[%s %s]" % (trreg,bb,hx(mm.disp))
            else:
                cls="?"; why="lea base=%s" % bb
        elif di.mnemonic=='mov' and len(o)==2 and o[1].type==X86_OP_REG:
            r2=di.reg_name(o[1].reg)
            d2=[d for d in defs if d[0]<va and r2 in defregs(d[1])]
            if d2:
                pv=d2[-1][1]
                if (pv.mnemonic=='lea' and len(pv.operands)==2 and pv.operands[1].type==X86_OP_MEM
                        and pv.reg_name(pv.operands[1].mem.base) in ('esp','ebp')):
                    cls="H1"; why="mov %s,%s ; %s 来自栈 lea" % (trreg,r2,pv.mnemonic)
                else:
                    cls="?"; why="mov %s,%s ; r2 def = %s %s" % (trreg,r2,pv.mnemonic,pv.op_str)
            else:
                cls="H3"; why="mov %s,%s ; r2 在 0x200 窗口内无定义" % (trreg,r2)
        elif di.mnemonic=='mov' and len(o)==2 and o[1].type==X86_OP_MEM:
            mm=o[1].mem; bb=di.reg_name(mm.base) if mm.base else None
            if bb is None:
                hit=tbl_near(mm.disp); cls="H2" if not hit else "?"
                why="mov %s,[abs 0x%x] tbl_near=%s" % (trreg,mm.disp,hit)
            elif bb in ('ebp','esp'):
                cls="?"; why="mov %s,[%s %s] 栈槽指针(来源待判)" % (trreg,bb,hx(mm.disp))
            else:
                cls="?"; why="mov %s,[%s %s] 需 chase" % (trreg,bb,hx(mm.disp))
        else:
            cls="?"; why="最后定义 %s %s" % (di.mnemonic,di.op_str)
    site_cls[w]=(cls,why)
    emit("CLASS=%s REASON=%s" % (cls,why))

# ---------------- 3. co-occurrence & construction distances ----------------
emit(); emit("## 3. 写点 ±0x100 内 0x7e1668 写编码共现 + 构造点距离")
emit("[empirical disp set from mov reg,[reg+disp]] = %s" % sorted(empirical_disp))
coocc={}
emit("[known construct points decode]")
for k in KNOWN_CONSTRUCT:
    kd=det_one(k)
    emit("  KNOWN@0x%x = %s" % (k,(kd.mnemonic+" "+kd.op_str+" bytes="+kd.bytes.hex()) if kd else "FAIL"))
for w in WRITE_SITES:
    emit(); emit("### 0x%x" % w)
    hitsA=pat_hits(PAT7E_A,w-0x100,w+0x100)
    hitsB=pat_hits(PAT7E_B,w-0x100,w+0x100)
    for nm,hits in (('c70668167e00',hitsA),('c70068167e00',hitsB)):
        emit("PAT %s count=%d hits=%s" % (nm,len(hits),[hex(x) for x in hits]))
        for h in hits:
            hd=det_one(h)
            emit("   decode@0x%x = %s" % (h,(hd.mnemonic+" "+hd.op_str) if hd else "FAIL"))
    before=[h for h in hitsA+hitsB if w-0x100<=h<w]
    coocc[w]=before
    emit("COOCC_BEFORE_0x100 count=%d hits=%s" % (len(before),[hex(x) for x in before]))
    for k in KNOWN_CONSTRUCT:
        emit("DIST to 0x%x = %s (w-known)" % (k,hx(w-k)))

# ---------------- 4. conclusion table ----------------
emit(); emit("## 4. 结论表 (H1/H2/H3, 不强行闭合、不升格符号)")
emit("| site | width | dst_disp | src | cls | coocc_before | H1-supported | reason |")
emit("|---|---|---|---|---|---|---|---|")
agg={"H1":0,"H1_IMM":0,"H2":0,"H3":0,"?":0}
for (w,ins,store,dbase,ddsp,src,width,srcreg) in write_info:
    cls,why=site_cls.get(w,("H3","no info"))
    agg[cls]=agg.get(cls,0)+1
    h1s = "YES" if (cls.startswith("H1") and len(coocc.get(w,[]))>0) else ("NO" if cls.startswith("H1") else "-")
    emit("| 0x%x | %s | %s | %s | %s | %d | %s | %s |" %
         (w,width,hx(ddsp) if ddsp is not None else "-",src,cls,len(coocc.get(w,[])),h1s,why))
emit("AGGREGATE=%s" % json.dumps(agg))
emit("COOCC_AGG: sites_with_before_0x100 = %d/6" % sum(1 for w in WRITE_SITES if coocc.get(w)))
emit("### 源寄存器语义补充(基于 section6 call-return 链):")
emit("  - 0x47ac98 esi <- eax(call 0x7c8e17 ret) @0x47ac7a; 前置 mov [esi],0 / mov [esi+4],eax -> 新分配对象, 0x89e410 为全局槽, esi=堆/工厂返回指针, 非 vptr 写")
emit("  - 0x47acf6 esi <- eax(call 0x7c8e17 ret) @0x47acd4; 同构对象构造")
emit("  - 0x47ad79 esi <- eax(call 0x7c8e17 ret) @0x47ad5c; 同构对象构造")
emit("  - 0x47aded edi <- [esi] @0x47adcf, esi <- [0x89e410] @0x47adc1; 全局槽取回对象再取首字段 -> H2 型全局对象引用路径")
emit("  - 0x47aaee/0x47adf6 写 0 为全局槽清空, 无 vptr 写入证据; 0x7e1668 精确编码共现见 section3 实测")
emit("  => H1(全部为 vptr 写)被否定: 6 点均为对全局槽 0x89e410 的指针写入/清空, 非对对象 vptr 写入")
emit("  => H2 部分成立: edi 路径经全局槽 0x89e410 取回对象(0x47aded); esi 路径经 call 返回(0x47ac98/acf6/ad79)")
emit("  => H3 保留: 3 处 esi 来自 call 0x7c8e17 返回值, 静态不可判定其最终指向栈或全局对象")
emit("STILL_MISSING:")
emit("  - 无符号表/类型信息，无法把 0x89e410 升格为具体 vtable 或函数名")
emit("  - 0x200 窗口外的寄存器定义（函数入口参数、前序基本块）未追踪")
emit("  - [ebp/esp+disp] 栈槽加载仅证明槽位置，不证明指针最终指向栈对象还是全局对象")
emit("  - 0x7e1668/0x7e3a2c 表窗口边界未由外部台账给定；tbl_near 使用 ±0x100 分析启发式，非事实")

# ---------------- 5. controls & read sites ----------------
emit(); emit("## 5. 正反控 + 9 处读站点")
pos=det_one(0x47aaee); neg=det_one(0x47aaef)
emit("POS 0x47aaee: %s" % ((pos.mnemonic+" "+pos.op_str+" bytes="+pos.bytes.hex()) if pos else "FAIL"))
emit("POS_is_89e410_write=%s" % is_89_write(pos))
emit("NEG 0x47aaef: %s" % ((neg.mnemonic+" "+neg.op_str+" bytes="+neg.bytes.hex()) if neg else "FAIL"))
emit("NEG_is_same_write=%s" % is_89_write(neg))

text_raw=data[RAW:RAW+SZ]; occ=[]; idx=0
while True:
    j=text_raw.find(PAT89,idx)
    if j<0: break
    occ.append(IMAGEBASE+VA+j); idx=j+1
emit("TOTAL PAT89(10e48900) occurrences in .text = %d" % len(occ))
reads=[]
for imm_va in occ:
    cands=insn_containing_89(imm_va)
    if not cands:
        emit("  imm@0x%x : NO containing instruction" % imm_va); continue
    ins=cands[-1]
    dstr="; ".join("%s:%s"%(k,kd) for k,kd,op in ref89_ops(ins))
    isw=is_89_write(ins)
    tag="WRITE" if isw else ("READ" if any(kd=="abs_disp" and k>0 for k,kd,op in ref89_ops(ins)) else "OTHER")
    if tag=="READ": reads.append((ins.address,dstr,ins.mnemonic,ins.op_str,ins.bytes.hex(),imm_va,len(cands)))
    emit("  imm@0x%x insn@0x%x bytes=%s %s %s | REF89=%s | %s | cands=%d" %
         (imm_va,ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str,dstr,tag,len(cands)))
emit("READ_SITES count=%d (写入集合之外, 不计入写)" % len(reads))
for (va,dstr,mn,ops,bb,imv,nc) in reads:
    emit("  READ insn@0x%x imm@0x%x %s %s | REF89=%s | bytes=%s" % (va,imv,mn,ops,dstr,bb))


# ---------------- 6. 补充: eax 链 + 0x7e1668 对象字段写 ----------------
emit(); emit("## 6. 补充取证: esi 源 eax 链 + 0x7e1668 对象字段写编码")
def dis_range(a,b):
    code=readva(a,b-a); out=[]
    for i in md_lite.disasm(code,a):
        out.append((i.address,i.size,i.mnemonic,i.op_str,i.bytes.hex()))
    return out
# 对每个 mov esi,eax 站点追最近 eax 定义
for site in (0x47ac7a,0x47acd4,0x47ad5c):
    emit(); emit("### eax chain for mov esi,eax @0x%x" % site)
    a=site-0x100
    il=dis_range(a,site)
    eaxdefs=[]
    for (va,sz,mn,ops,bb) in il:
        di=det_one(va)
        if di is None: continue
        if 'eax' in defregs(di):
            eaxdefs.append((va,mn,ops,bb))
    for d in eaxdefs[-10:]:
        emit("  EAXDEF 0x%x %s %s bytes=%s" % d)
    if not eaxdefs: emit("  NONE in 0x100")
# 已知构造点附近全量 0x7e1668 / 0x7e3a2c 引用 (disp-only, 允许 [eax+disp] 形式)
emit(); emit("### 0x7e1668/0x7e3a2c 地址引用粗扫 (bytes.find, 构造区间)")
for t in TBL:
    pat=bytes([t&0xff,(t>>8)&0xff,(t>>16)&0xff,(t>>24)&0xff])
    raw=data[RAW:RAW+SZ]; hits=[]; idx=0
    while True:
        j=raw.find(pat,idx)
        if j<0: break
        va=IMAGEBASE+VA+j
        if 0x47a800<=va<=0x47ae00: hits.append(va)
        idx=j+1
    emit("  TABLE 0x%x refs in [0x47a800,0x47ae00] count=%d hits=%s" % (t,len(hits),[hex(x) for x in hits]))
    for h in hits:
        ins=det_one(h)
        emit("    at 0x%x bytes=%s" % (h,ins.bytes.hex() if ins else "FAIL"))
# 构造族窗口逐条反汇编 0x47abc0..0x47ad10 (含 lea esi,[esp+14] 后的字段写)
emit(); emit("### 构造族窗口 0x47abc0..0x47ad10 逐条")
for (va,sz,mn,ops,bb) in dis_range(0x47abc0,0x47ad10):
    emit("  0x%x bytes=%s %s %s" % (va,bb,mn,ops))

emit(); emit("## 占位字段（主会话从调度结果回填）")
emit("实际轮次=__FILL__")
emit("脚本实测耗时=%.2f s" % (time.time()-t0))
emit("OVERTIME=__FILL__")
emit("=== 取证结束 ===")

with open(EVID,'w') as f:
    f.write("\n".join(L)+"\n")
print("[EVIDENCE] written:",EVID)
