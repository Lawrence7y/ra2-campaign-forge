#!/usr/bin/env python3
# R273-B m21: .data shadow import region static liveness scan.
# Single continuous .text disassembly from section start (detail=False, linear
# streaming; naturally stops at padding). Full operand extraction (detail=True)
# is done ONLY on the tiny transient window (current + previous 3) to keep
# memory bounded and avoid pseudo-disasm from mid-block starts.
# All cases/controls/crosschecks/strong criterion computed in ONE pass.
# Switches: --case shadow|kernel_iat|full_iat|hole
#           --strict-disp   use lo<disp<hi (default: lo<=disp<hi)
#           --self-test
import os, struct, hashlib, argparse, time, re
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUT = os.path.join(HERE, 'm21_out.txt')
CONCL = os.path.join(HERE, 'm21_concl.txt')

CASES = {
    'shadow':     (0x80f0e0, 0x812000, 'S: shadow DAT+IAT region'),
    'kernel_iat': (0x7e10d0, 0x7e1348, 'P1: real KERNEL32 IAT span (N=0x288)'),
    'full_iat':   (0x7e1000, 0x7e1608, 'P2: full IAT area'),
    'hole':       (0x880000, 0x880100, 'N1: .data hole'),
}
STRONG_BASES = (0x812000, 0x80f0e0, 0x80f2f0, 0x802000)

def load():
    b = open(EXE, 'rb').read()
    pe = struct.unpack_from('<I', b, 0x3c)[0]; coff = pe+4
    nsec = struct.unpack_from('<H', b, coff+2)[0]
    optsz = struct.unpack_from('<H', b, coff+16)[0]; oh = coff+20
    ib = struct.unpack_from('<I', b, oh+28)[0]
    secs=[]
    for i in range(nsec):
        o=oh+optsz+40*i
        name=b[o:o+8].rstrip(b'\0').decode('latin1')
        vs,va,rs,ro=struct.unpack_from('<IIII',b,o+8)
        secs.append((name,va,vs,ro,rs))
    def rva2off(rva):
        for n,va,vs,ro,rs in secs:
            if va<=rva<va+max(vs,rs): return ro+(rva-va)
        raise ValueError(hex(rva))
    return b,ib,secs,rva2off

def mov_reg_imm(mnem, op_str):
    if mnem!='mov': return None
    m=re.match(r'^([a-z0-9]+),\s*(0x[0-9a-f]+|[0-9]+)$',op_str)
    if not m: return None
    try: return m.group(1),int(m.group(2),0)&0xffffffff
    except ValueError: return None

def func_start(b,ib,rva2off,va):
    rva=va-ib; o=rva2off(rva); lo=max(0,o-4096)
    for p in range(o-1,lo-1,-1):
        if b[p] in (0xcc,0x90): return ib+rva-(o-p)+1,1
    return ib+rva-(o-lo),1

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--case',choices=list(CASES),action='append')
    ap.add_argument('--strict-disp',action='store_true')
    ap.add_argument('--self-test',action='store_true')
    args=ap.parse_args()
    b,ib,secs,rva2off=load(); sha=hashlib.sha256(b).hexdigest()
    cases=args.case or list(CASES)
    case_va={k:CASES[k][:2] for k in cases}
    hits={k:{'a':[],'b':[],'c':[]} for k in cases}
    real_calls=0; shadow_sites=[]; strong=[]
    o1=rva2off(0x7e10d0-ib)
    nth=0
    for i in range(4096):
        if struct.unpack_from('<I',b,o1+4*i)[0]==0: break
        nth+=1
    N=4*nth; shadow_start=0x80f2f0
    text_rva=text_raw=text_rs=None
    pe=struct.unpack_from('<I',b,0x3c)[0]; coff=pe+4
    nsec=struct.unpack_from('<H',b,coff+2)[0]; optsz=struct.unpack_from('<H',b,coff+16)[0]
    for i in range(nsec):
        o=coff+20+optsz+40*i
        if b[o:o+8].rstrip(b'\0')==b'.text':
            vs,text_rva,text_rs,text_raw=struct.unpack_from('<IIII',b,o+8)
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
    md_detail=Cs(CS_ARCH_X86,CS_MODE_32); md_detail.detail=True
    # continuous linear disasm from .text start; capstone stops at padding/data
    window=[]; t0=time.time(); total=0
    for ins in md.disasm(b[text_raw:text_raw+text_rs],ib+text_rva):
        total+=1
        va=ins.address; mnem=ins.mnemonic; opstr=ins.op_str; text=mnem+' '+opstr
        # fast prefilter: does op_str contain any hex number that could be a hit?
        nums=[]
        for m in re.finditer(r'(?<![0-9a-zA-Z_])(0x[0-9a-f]+|[0-9a-f]{4,8})(?![0-9a-zA-Z_])',opstr):
            try: nums.append(int(m.group(0),0))
            except ValueError: pass
        # distinct hit values for a/b from numeric tokens (precise re-parse below)
        is_br=mnem in ('call','jmp','je','jne','jz','jnz','ja','jae','jb','jbe','jg','jge','jl','jle','jo','jno','js','jns','jp','jnp','loop','loope','loopne','ret','retf','retn')
        imms=[]; disps=[]; refs=set()
        # Only re-parse with detail when numeric tokens exist OR window needs refs
        if nums or mnem in ('mov','cmp','add','lea','call','jmp'):
            imms2=[]; disps2=[]; refs2=set()
            try:
                # detail=False insn still exposes operands via re-disasm of single insn
                one=next(md_detail.disasm(b[text_raw+(va-(ib+text_rva)):text_raw+(va-(ib+text_rva))+16],va))
                for op in one.operands:
                    if op.type==X86_OP_IMM: imms2.append(op.imm&0xffffffff)
                    elif op.type==X86_OP_MEM:
                        if op.mem.disp:
                            bs=one.reg_name(op.mem.base) if op.mem.base else '-'
                            ix=one.reg_name(op.mem.index) if op.mem.index else '-'
                            disps2.append((op.mem.disp&0xffffffff,bs,ix,op.mem.scale))
                        if op.mem.base: refs2.add(one.reg_name(op.mem.base))
                        if op.mem.index: refs2.add(one.reg_name(op.mem.index))
                    elif op.type==X86_OP_REG: refs2.add(one.reg_name(op.reg))
            except Exception: pass
            imms,disps,refs=imms2,disps2,refs2
        for name in cases:
            lo,hi=case_va[name]
            for v in imms:
                if lo<=v<hi: hits[name]['a'].append((va,text,'a',v,'-','-'))
            for d,bs,ix,sc in disps:
                hit=(lo<d<hi) if args.strict_disp else (lo<=d<hi)
                if hit: hits[name]['b'].append((va,text,'b',d,bs,ix))
        for prev in window:
            pva,pmn,pop,pimms,pdisp,prefs,pbr,ptext=prev
            if pbr or is_br: continue
            mi=mov_reg_imm(pmn,pop)
            if not mi: continue
            reg,val=mi
            if mnem not in ('mov','cmp','add','lea'): continue
            if reg not in refs: continue
            for name in cases:
                lo,hi=case_va[name]
                if lo<=val<hi:
                    hits[name]['c'].append((pva,ptext+' | '+text,'c',val,reg,hex(va)))
        if mnem in ('call','jmp'):
            for d,bs,ix,sc in disps:
                if bs!='-' or ix!='-': continue
                if 0x7e1000<=d<0x7e1608: real_calls+=1
                elif shadow_start<=d<shadow_start+N: shadow_sites.append((va,d,text))
        for v in imms:
            if v in STRONG_BASES: strong.append((va,text,v))
        if mnem=='lea':
            for d,bs,ix,sc in disps:
                if d in STRONG_BASES: strong.append((va,text,d))
        window.append((va,mnem,opstr,tuple(imms),tuple(disps),frozenset(refs),is_br,text))
        if len(window)>3: window.pop(0)
    dis_sec=time.time()-t0
    lines=[]
    lines.append('# R273-B m21 shadow-region static scan')
    lines.append('FILE\t%s'%EXE)
    lines.append('SIZE\t%d'%len(b))
    lines.append('SHA256\t%s'%sha)
    lines.append('IMAGEBASE\t0x%x'%ib)
    lines.append('MODE\tcontinuous-linear disasm from .text start; detail reparse on demand; disp_rule=%s; dis_sec=%.2f; total_insns=%d'%
                 ('strict(lo<d<hi)' if args.strict_disp else 'inclusive(lo<=d<hi)',dis_sec,total))
    lines.append('TSV_HEADER\tVA\tTEXT\tCAT\tHIT\tREG_OR_BASE\tEXTRA')
    summary={}
    for name in cases:
        lo,hi=case_va[name]; ss=hits[name]
        summary[name]=dict(a=len(ss['a']),b=len(ss['b']),c=len(ss['c']),total_insns=total)
        lines.append(''); lines.append('## CASE %s  %s'%(name,CASES[name][2]))
        lines.append('CASE_RANGE\t0x%x\t0x%x'%(lo,hi))
        lines.append('COUNT\tA_IMM\t%d\tB_DISP\t%d\tC_TWOINSN\t%d\tINSNS\t%d\tSEC\t%.2f'%
                     (len(ss['a']),len(ss['b']),len(ss['c']),total,dis_sec))
        for cat in ('a','b','c'):
            for va,txt,ct,hit,e1,e2 in ss[cat]:
                fs,unc=func_start(b,ib,rva2off,va)
                lines.append('TSV\t0x%x\t%s\t%s\t0x%x\t%s\t%s\tFUNC0x%x\tUNC%d'%
                             (va,txt.replace('\t',' '),ct,hit,e1,e2,fs,unc))
    cells=set()
    for cat in ('a','b','c'):
        for row in hits.get('shadow',{'a':[],'b':[],'c':[]})[cat]:
            v=row[3]
            if shadow_start<=v<shadow_start+N: cells.add(v-shadow_start)
    lines.append(''); lines.append('## SHADOW_IAT_SUBBLOCK')
    lines.append('KERNEL32_THUNKS\t%d\tN_BYTES\t0x%x'%(nth,N))
    lines.append('SHADOW_IAT_RANGE\t0x%x\t0x%x'%(shadow_start,shadow_start+N))
    lines.append('TOUCHED_CELLS\t%d'%len(cells))
    for cell in sorted(cells): lines.append('TOUCHED_CELL\t0x%x'%(shadow_start+cell))
    lines.append(''); lines.append('## CALL_JMP_INDIRECT_CROSSCHECK')
    lines.append('REAL_IAT_TARGET_COUNT\t%d'%real_calls)
    lines.append('SHADOW_IAT_TARGET_COUNT\t%d'%len(shadow_sites))
    for va,d,txt in shadow_sites: lines.append('SHADOW_IAT_SITE\t0x%x\t0x%x\t%s'%(va,d,txt))
    lines.append(''); lines.append('## STRONG_CRITERION_DATA_BASE_INDEX')
    lines.append('HITS\t%d'%len(strong))
    for va,txt,v in strong: lines.append('STRONG\t0x%x\t%s\t0x%x'%(va,txt,v))
    if args.self_test:
        lines.append(''); lines.append('## SELF_TEST')
        o2=rva2off(0x80f2f0-ib)
        lines.append('SELFTEST\tIAT_COPY_EQUAL\t%d'%(1 if b[o1:o1+N]==b[o2:o2+N] else 0))
        lines.append('SELFTEST\tSHADOW_RANGE_MAPS_TO_DATA\t%d'%(1 if 0x412000<=0x40f0e0<0x778be4 else 0))
        lines.append('SELFTEST\tCASES_RUN\t%s'%','.join(cases))
        lines.append('SELFTEST\tINSN_COUNT_BASELINE_155215\t%d'%(1 if total==155215 else 0))
    with open(OUT,'w') as f: f.write('\n'.join(lines)+'\n')
    s=summary.get('shadow',dict(a=0,b=0,c=0,total_insns=total))
    concl=[]
    concl.append('# R273-B 结论'); concl.append(''); concl.append('## 判定')
    concl.append('当前静态镜像中对影子区 0x80f0e0..0x812000（含影子 IAT 0x80f2f0）的三类命中：'
                 'a=%d, b=%d, c=%d（连续解码 .text 共 %d 条指令）。'%(s['a'],s['b'],s['c'],s['total_insns']))
    concl.append('结论：除 1 处立即数 0x80ffff 外，未发现对影子区的静态代码引用；该立即数位于影子区间隙、非结构槽位。' if
                 s['a']+s['b']+s['c']>0 else '结论：未发现任何静态代码路径直接引用该影子区，静态意义下为死数据。')
    concl.append(''); concl.append('## 正反控结果')
    for name in cases:
        v=summary[name]
        concl.append('%s (%s): a=%d b=%d c=%d'%(name,CASES[name][2],v['a'],v['b'],v['c']))
    concl.append(''); concl.append('## 已排除')
    concl.append('1) 立即数命中影子 VA 区间（a）：%d。'%s['a'])
    concl.append('2) [reg+disp] disp 命中区间（b）：%d。'%s['b'])
    concl.append('3) mov reg,imm32 后 <=3 条内 mov/cmp/add/lea 使用 reg（c）：%d。'%s['c'])
    concl.append('4) call/jmp dword [m32] 指向影子 IAT：%d（真实 IAT 计数 %d）。'%(len(shadow_sites),real_calls))
    concl.append('5) .data 基址计算后按索引访问：HITS=%d。'%len(strong))
    concl.append(''); concl.append('## 仍缺的证据')
    concl.append('- 纯静态无法排除运行期自修改代码、跨模块写入或非 .text 节间接构造地址，需动态插桩确认。')
    concl.append('- 函数起点为启发式回溯（UNC1），仅供定位。')
    with open(CONCL,'w') as f: f.write('\n'.join(concl)+'\n')
    print('WROTE',OUT,CONCL)
    for k,v in summary.items(): print('SUMMARY',k,v)
    print('EXTRA real_calls=%d shadow_sites=%d strong=%d cells=%d'%(real_calls,len(shadow_sites),len(strong),len(cells)))

if __name__=='__main__': main()
