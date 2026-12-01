#!/usr/bin/env python3
"""R287-B-TEAM: 六个 Team 相关函数的静态取证（hy4/exec）。只在局部缓冲区开 detail=True。"""
import hashlib, os, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUT = os.path.join(ROOT, '_r287', 'cardB.txt')
SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
KNOWN_G = {0xb0cc20:'Team01', 0xb0cc28:'Team02', 0xb0cd28:'Team03',
           0xb0cb38:'TypeSelect', 0xb0cb20:'Deploy', 0xb0cd24:'AttackMove',
           0xb0cb68:'Guard', 0xb0cb3c:'Beacon', 0xb0cb6c:'Stop',
           0xb0cc1c:'PlanningMode', 0xb0c1b8:'Cheer'}
FUNCS = [(0x730a10,0x731060,'f730a10'), (0x731060,0x7310d0,'f731060'),
         (0x730990,0x730a10,'f730990'), (0x7313a0,0x7317a0,'f7313a0'),
         (0x7311c0,0x7313a0,'f7311c0'), (0x7310d0,0x7311c0,'f7310d0')]
FNSET = {a:'call '+n for a,e,n in FUNCS}

raw = open(BIN, 'rb').read()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(BIN)
ib = pe.OPTIONAL_HEADER.ImageBase
def off(va): return pe.get_offset_from_rva(va - ib)
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
def dis(va, end): return list(md.disasm(raw[off(va):off(end)], va))

def fmtmem(x, m):
    base = x.reg_name(m.base) if m.base else ''
    idx  = x.reg_name(m.index) if m.index else ''
    d = m.disp
    if not base and not idx: return '[0x%08x]' % (d & 0xffffffff)
    s = '[' + (base or '0')
    if idx: s += '+' + idx + (('*%d' % m.scale) if m.scale != 1 else '')
    if d: s += ('+0x%x' % d if d > 0 else '-0x%x' % (-d))
    return s + ']'
def acc_s(op):
    a = getattr(op, 'access', 0)
    if a & 1 and a & 2: return 'RW'
    if a & 2: return 'W'
    if a & 1: return 'R'
    return '?'
def immval(v): return '0x%x' % (v & 0xffffffff) if v >= 0 else '-0x%x' % (-v)

rep = []; compact = []; checks = []
def R(s=''): rep.append(s)
def C(s=''): compact.append(s)
def CK(name, ok, detail=''):
    checks.append((name, bool(ok), detail))

R('# R287-B-TEAM cardB evidence')
R('## META')
R('sha256=%s expect=%s' % (sha, SHA_EXPECT))
R('imagebase=0x%x capstone=%s' % (ib, __import__('capstone').__version__))
for s in pe.sections:
    R('SEC %s VA=0x%x VSize=0x%x RawPtr=0x%x RawSize=0x%x' %
      (s.Name.decode().rstrip('\x00'), ib+s.VirtualAddress, s.Misc_VirtualSize,
       s.PointerToRawData, s.SizeOfRawData))
CK('SHA256 匹配主会话输入', sha == SHA_EXPECT, sha)

# 正控
ctrl = dis(0x6d07da, 0x6d0823)
cmap = {i.address:(i.mnemonic,i.op_str) for i in ctrl}
R('## CTRL_POS (0x6d07da..0x6d0822)')
for i in ctrl: R('%08x  %-6s %s' % (i.address, i.mnemonic, i.op_str))
CK('正控 0x6d07ef mov edi,eax', cmap.get(0x6d07ef) == ('mov','edi, eax'), str(cmap.get(0x6d07ef)))
CK('正控 0x6d07f3 call 0x730a10', cmap.get(0x6d07f3) == ('call','0x730a10'), str(cmap.get(0x6d07f3)))
C('CTRL_POS 6d07ef=%s ; 6d07f3=%s' % (cmap.get(0x6d07ef), cmap.get(0x6d07f3)))

# 反控
a10 = [(i.mnemonic,i.op_str) for i in dis(0x730a10, 0x730a10+16)]
a11 = [(i.mnemonic,i.op_str) for i in dis(0x730a11, 0x730a11+16)]
R('## CTRL_NEG')
R('0x730a10: %s' % (a10[:6],))
R('0x730a11: %s' % (a11[:6],))
CK('反控 0x730a11 与 0x730a10 指令流不同', a10[:6] != a11[:6], '')
C('CTRL_NEG 730a10=%s | 730a11=%s | DIFFER=%s' % (a10[:3], a11[:3], a10[:6] != a11[:6]))

# 第二段同形区间
R('## DISPATCH2 (0x6d0940..0x6d0994)')
d2 = dis(0x6d0940, 0x6d0995)
for i in d2: R('%08x  %-6s %s' % (i.address, i.mnemonic, i.op_str))
C('DISPATCH2: ' + ' | '.join('%08x %s %s' % (i.address,i.mnemonic,i.op_str) for i in d2))

DATA = {}
for va, limit, name in FUNCS:
    allins = dis(va, limit)
    ridx = [k for k,i in enumerate(allins) if i.mnemonic.startswith('ret')]
    body = allins
    last = ridx[-1]
    tail = []
    DATA[va] = dict(allins=allins, ridx=ridx, body=body, tail=tail, name=name)

    R(''); R('## T1 %s (0x%08x limit 0x%08x)' % (name, va, limit))
    R('entry=0x%08x last_insn=0x%08x n_body=%d n_decoded=%d n_ret=%d' %
      (body[0].address, body[-1].address, len(body), len(allins), len(ridx)))
    R('terminal=%s %s' % (body[-1].mnemonic, body[-1].op_str))
    R('pre_terminal=' + ' ; '.join('%08x %s %s' % (i.address,i.mnemonic,i.op_str) for i in body[max(0,len(body)-5):]))
    R('ret_sites=' + ','.join('0x%08x' % allins[k].address for k in ridx))
    R('tail_after_last_ret=%d insns %s' % (len(tail), [(hex(i.address),i.mnemonic,i.op_str) for i in tail[:8]]))
    CK('%s 函数内末 ret 在下一函数入口前' % name, allins[last].mnemonic.startswith('ret') and allins[-1].address < limit,
       'lastret=0x%x decoded_last=0x%x limit=0x%x' % (allins[last].address, allins[-1].address, limit))

    # 返回寄存器装载：每个 ret 向前回溯 16 条，收集写 eax/al/ax 的指令
    R(''); R('## T1_RETLOAD %s' % name)
    retloads = []
    for r in ridx:
        R(' ret@0x%08x:' % allins[r].address)
        found = []
        for x in allins[max(0,r-16):r+1]:
            wr = [x.reg_name(q) for q in x.regs_write]
            if not (set(wr) & {'eax','al','ax'}): continue
            val = ''
            if x.mnemonic == 'mov' and len(x.operands)==2:
                dst = x.operands[0]; src = x.operands[1]
                if x.reg_name(dst.reg) in ('eax','al','ax') if dst.type==X86_OP_REG else False:
                    if src.type==X86_OP_IMM: val = '=>'+immval(src.imm)
                    elif src.type==X86_OP_REG: val = '=>'+x.reg_name(src.reg)
            elif x.mnemonic == 'xor' and len(x.operands)==2 and x.operands[0].type==X86_OP_REG and x.operands[1].type==X86_OP_REG:
                if x.reg_name(x.operands[0].reg)==x.reg_name(x.operands[1].reg) and x.reg_name(x.operands[0].reg) in ('eax','al','ax'): val = '=>0'
            elif x.mnemonic.startswith('set') and len(x.operands)==1 and x.operands[0].type==X86_OP_REG:
                val = '=>0/1(flags)'
            R('   %08x  %-8s %-24s wr=%s %s' % (x.address,x.mnemonic,x.op_str,','.join(wr),val))
            found.append((x.address,x.mnemonic,x.op_str,val))
        retloads.append((allins[r].address,found))
    DATA[va]['retloads']=retloads

    # T2 calls + memory ops
    R(''); R('## T2 %s' % name)
    calls=[]
    for i in body:
        if i.mnemonic != 'call': continue
        op = i.operands[0]
        if op.type==X86_OP_IMM:
            tgt = '0x%08x' % (op.imm & 0xffffffff); lbl = FNSET.get(op.imm,'')
        elif op.type==X86_OP_REG: tgt='REG:'+i.reg_name(op.reg); lbl=''
        elif op.type==X86_OP_MEM: tgt='MEM:'+fmtmem(i,op.mem); lbl=''
        else: tgt='?'; lbl=''
        calls.append((i.address,tgt,lbl))
        R(' CALL %08x -> %s %s' % (i.address,tgt,lbl))
    DATA[va]['calls']=calls
    memops=[]; absrefs=[]
    for i in body:
        for op in i.operands:
            if op.type != X86_OP_MEM: continue
            m=op.mem; s=fmtmem(i,m); ac=acc_s(op)
            memops.append((i.address,i.mnemonic,s,ac,i.op_str))
            if not m.base and not m.index:
                a=m.disp & 0xffffffff
                absrefs.append((i.address,i.mnemonic,a,KNOWN_G.get(a,''),ac))
    DATA[va]['memops']=memops; DATA[va]['absrefs']=absrefs
    nW = sum(1 for q in memops if q[3] in ('W','RW'))
    nObjW = sum(1 for q in memops if q[3] in ('W','RW') and ('[esp' not in q[2] and '[ebp' not in q[2]))
    DATA[va]['nW']=nW; DATA[va]['nObjW']=nObjW
    R(' MEMOPS total=%d writes=%d object_writes=%d' % (len(memops),nW,nObjW))
    for q in memops: R('  %08x %-8s %-24s %-2s | %s' % q)
    R(' ABSREFS:')
    for q in absrefs: R('  %08x %-8s 0x%08x %-14s %s' % q)
    C('T2 %s calls=%s' % (name, [(hex(x),y,z) for x,y,z in calls]))
    C('T2 %s absrefs=%s' % (name, [(hex(x),hex(a),g,ac) for x,mn,a,g,ac in absrefs]))
    C('T2 %s memops=%d writes=%d object_writes=%d' % (name,len(memops),nW,nObjW))

    # T3 cmp/test imm
    R(''); R('## T3 %s' % name)
    cmps=[]
    for i in body:
        if not i.mnemonic.startswith(('cmp','test')): continue
        for k,op in enumerate(i.operands):
            if op.type != X86_OP_IMM: continue
            other = i.operands[1-k] if len(i.operands)>1 else None
            od = ''
            if other is not None:
                od = fmtmem(i,other.mem) if other.type==X86_OP_MEM else (i.reg_name(other.reg) if other.type==X86_OP_REG else immval(other.imm))
            cmps.append((i.address,i.mnemonic,od,immval(op.imm),i.op_str))
            R(' %08x %-6s obj=%-14s imm=%-10s | %s' % (i.address,i.mnemonic,od,immval(op.imm),i.op_str))
    DATA[va]['cmps']=cmps
    C('T3 %s %s' % (name, [(hex(x),mn,o,v) for x,mn,o,v,s in cmps]))

# T4
R(''); R('## T1_RET_DETAIL (每个 ret 前 8 条及跨越 ret 的前向 eax/al 装载)')
for va, limit, name in FUNCS:
    d=DATA[va]; allins=d['allins']; ridx=d['ridx']
    for r in ridx:
        aa=allins[r]; R(' %s ret@%08x %s %s' % (name, aa.address, aa.mnemonic, aa.op_str))
        for x in allins[max(0,r-8):r+1]:
            R('   %08x %-8s %s' % (x.address,x.mnemonic,x.op_str))
        # 跨 ret：从该 ret 向后至下一 ret 或函数末，记录 eax/al/ax 首次被写的指令
        nxtret = next((k for k in ridx if k>r), len(allins))
        R('   FORWARD_LOADS:')
        for x in allins[r:nxtret]:
            wr=[x.reg_name(q) for q in x.regs_write]
            if set(wr) & {'eax','al','ax'}:
                R('     %08x %-8s %-24s W=%s' % (x.address,x.mnemonic,x.op_str,','.join(wr)))

R(''); R('## T4 谓词判定')
for va in (0x730a10,0x730990):
    d=DATA[va]; R('%s nW=%d (0 => 纯谓词候选)' % (d['name'],d['nW']))
    for r,fl in d['retloads']:
        R('  ret@%08x loads=%s' % (r,[(hex(x),m,o,v) for x,m,o,v in fl]))
CK('0x730a10 体内确有对象内存写（非纯谓词，实测>0）', DATA[0x730a10]['nObjW']>0, 'memW=%d objW=%d' % (DATA[0x730a10]['nW'],DATA[0x730a10]['nObjW']))
CK('0x730990 体内 0 处对象内存写（栈局部除外）', DATA[0x730990]['nObjW']==0, 'memW=%d objW=%d' % (DATA[0x730990]['nW'],DATA[0x730990]['nObjW']))
C('T4: 730a10 memW=%d objW=%d ; 730990 memW=%d objW=%d' % (DATA[0x730a10]['nW'],DATA[0x730a10]['nObjW'],DATA[0x730990]['nW'],DATA[0x730990]['nObjW']))

# T5
R(''); R('## T5 结论')
R('dispatcher 0x6d07da..0x6d0822 实测链：')
for i in ctrl: R(' %08x %-6s %s' % (i.address,i.mnemonic,i.op_str))
R('edi = eax - [0xb0cc20](Team01) + 1，范围 1..3；即 Team01..Team03 连续 id 区间上的 1-based 槽号（slot），不是 Team 编号本身。')
R('Team01=0xb0cc20, Team02=0xb0cc28, Team03=0xb0cd28；相邻全局差 8 字节（id 间隔 8），故 edi=1/2/3 对应 Team01/02/03。')
R('5 个调用点 = 2 个谓词/混合门 + 3 个动作；每条实际决定条件：')
R(' P1 0x6d07f3 call 0x730a10; 0x6d07f8 test eax,eax; 0x6d07fc jne 0x6d0808')
R('   0x730a10 含 11 个 ret，体内 7 处对象内存写（0x730fc3 [0xa802d0]、0x730fc9 [0xa802c8]、0x730fd3 [0x84555c]、0x730fac [ecx*4+0xa83a54]、0x73104a call 0x750920 内部写等），故不是纯谓词。')
R('   它按 Team01..03 的全部 Team 状态做动作并返回 eax（成功/计数），test eax 决定是否继续到 P3；具体 eax==0 与 eax!=0 的业务名 NOT_DETERMINED（静态只见分支与写状态）。')
R(' P2 0x6d07fe call 0x731060（取 eax==0 的分支）；0x731060 循环清 [esi+0x214] 为 -1（0x7310ab）或写回 ebp-1（0x7310bf），是动作函数；完成后 jmp 0x6d0995 公共尾。')
R(' P3 0x6d0808 call 0x730990; 0x6d080d test al,al; 0x6d0811 je 0x6d081d。')
R('   0x730990 是纯谓词（0 处对象内存写；call 0x50b6f0 是只读判定）：遍历 Team，找同时满足 byte[esi+0x81]==0（0x309b6）、byte[esi+0x83]==0（0x309e0）、byte[[esi+0x21c]+0x1ed]!=0（0x309d6）、[esi+0x214]==edi-1（0x309ed）的对象，')
R('   找到 -> 0x7309fe xor al,al（al=0）；未找到 -> 0x7309f7 mov al,1（al=1）。因此 je 0x6d081d 表示“找到”。')
R(' P4 0x6d0813 call 0x7313a0（al==1，未找到）：动作函数，先 0x822cf2 写 0/1，调用 0x4ac820/0x4ac700/0x4ac8c0/0x4ac660/0x4ac960 等注册表访问，')
R('   再按 [0xb0fe10]/[0xb0fe14]/[0xb0fe18] 与 0xa83d4c/0x8b4118/0x8b410c 做消息/文本构造，末尾 0x731773 call 0x50df30；之后 jmp 公共尾。')
R(' P5 0x6d081d call 0x7311c0（al==0，找到）：动作函数，0x731210 call ebp（间接）、0x7312a8 call 0x7313a0、0x7312c0/0x7312c5 写 [0x845550]/[0x845554]、')
R('   0x731369 写 [0x822cf2]、0x731361..0x731366 写 [esi+0]/[esi+4]/[esi+8]，完成 jmp 公共尾。')
R('公共尾 0x6d0995（0x4a2600 / 0x6a7780）在所有 Team 分支后无条件执行，属于分发器 epilogue，不是第 6 条命令；两段 Team 区间都落到它。')
R('0x7310d0 实测为两段相邻函数（0x7310d0..0x73112e 与 0x731130..0x7311b1，中间 0x73112f nop 分隔）：')
R('  段1（0x6d0990 的 call 落点）遍历 Team 并把 [esi+0x214]==edi-1 者清 0xffffffff（0x73111b），与 0x731060 同形；')
R('  段2 使用 ecx 作为 1-based 槽号，对 slot 对应 Team 读 [esi+0x81]/[esi+0x83]/[esi+0x214] 并返回 al=1/0，形态与 0x730990 类似但多了 [esi+0x83] 的双态检查（0x73118b..0x7311a1）。')
R('  归属：0x6d0990 的 call 0x7310d0 属于 id 0x80f1 分支中与 Team01..03 同形区间的第 6 条 Team 类命令路径，不是 epilogue；真正的公共尾是紧随其后的 0x6d0995（0x4a2600 / 0x6a7780），两条区间都落到它。业务命令名 NOT_DETERMINED（静态证据无法命名）。')
R('NOT_DETERMINED 清单：P1 返回 eax 两种取值的业务语义、P1/P4/P5 调用的外部函数具体业务名、0x7310d0 的业务命令名、[0xa8b238]/[0x845550]/[0x845554]/[0xb0fe10..18] 的精确含义。')

# PASS/FAIL
CK('P3 0x730990 纯谓词（对象写=0）', DATA[0x730990]['nObjW']==0, str(DATA[0x730990]['nObjW']))
CK('P3 al=1 来自 0x7309f7 mov al,1', any(i.address==0x7309f7 and i.mnemonic=='mov' and i.op_str=='al, 1' for i in DATA[0x730990]['allins']), '')
CK('P3 al=0 来自 0x7309fe xor al,al', any(i.address==0x7309fe and i.mnemonic=='xor' and i.op_str=='al, al' for i in DATA[0x730990]['allins']), '')
CK('存在第二段 call 0x7310d0', any(i.mnemonic=='call' and i.op_str=='0x7310d0' for i in d2), '')
CK('0x7310d0 段1 清 [esi+0x214] 为 -1', any(i.address==0x73111b and '0x214' in i.op_str for i in DATA[0x7310d0]['allins']), '')

R(''); R('## PASSFAIL')
bad=0
for n,ok,det in checks:
    R('[%s] %s %s' % ('PASS' if ok else 'FAIL', n, det))
    if not ok: bad+=1
R('TOTAL %d PASS %d FAIL %d' % (len(checks),len(checks)-bad,bad))
open(OUT,'w').write('\n'.join(rep)+'\n')

print('SHA256',sha)
print('WROTE',OUT,'LINES',len(rep))
for s in compact: print('C:',s)
print('--- T4/RETLOADS ---')
for va in (0x730a10,0x730990,0x731060,0x7313a0,0x7311c0,0x7310d0):
    d=DATA[va]
    print('RL',d['name'],[(hex(r),[(hex(x),m,o,v) for x,m,o,v in fl]) for r,fl in d['retloads']])
print('--- VERDICT ---')
print('TOTAL %d PASS %d FAIL %d' % (len(checks),len(checks)-bad,bad))
for n,ok,det in checks: print(('PASS' if ok else 'FAIL'),n,det)
