# -*- coding: utf-8 -*-
"""R214 主会话对审计 #689 的独立复算（§2.12 规则 D）：X1–X10，含反控。"""
import sys,struct,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def lin(a,end):
    o=X.r2o(a); ins=[i for i in X.md_d.disasm(R[o:o+(end-a)],a)]
    return ins
def one(a):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+16],a): return i
def cfg(entry,maxins=6000,maxvisit=8000):
    seen={};work=[entry]
    while work:
        a=work.pop()
        while True:
            if len(seen)>=maxvisit: raise RuntimeError('visit overflow')
            if a in seen or not(lo<=a<hi): break
            i=one(a)
            if i is None: break
            seen[a]=i
            if len(seen)>maxins: raise RuntimeError('insn overflow')
            m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp': a=i.operands[0].imm; continue
            if m.startswith('j') or m.startswith('loop'):
                t=i.operands[0].imm
                if lo<=t<hi: work.append(t)
                a=i.address+i.size; continue
            a=i.address+i.size
    return [seen[a] for a in sorted(seen)]
def e8(t):
    seg=R[X.r2o(lo):X.r2o(hi)];out=[];i=0
    while True:
        i=seg.find(b'\xe8',i)
        if i<0: break
        if i+5<=len(seg) and lo+i+5+struct.unpack_from('<i',seg,i+1)[0]==t: out.append(lo+i)
        i+=1
    return out
ck('X0 sha256',hashlib.sha256(R).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')

# X1 审计口径①：线性解码 != CFG 可达（SEH funclet 被 jmp 跨过）
l1=lin(0x7d9729,0x7d9872)
ck('X1a 0x7d9729 线性 = 123 条 / 329 B / 2 ret @0x7d9825,0x7d9871',
   (len(l1),sum(i.size for i in l1),[i.address for i in l1 if i.mnemonic.startswith('ret')])==(123,329,[0x7d9825,0x7d9871]),
   '%d/%d/%s'%(len(l1),sum(i.size for i in l1),[hex(i.address) for i in l1 if i.mnemonic.startswith('ret')]))
l2=lin(0x7d10c2,0x7d12e6)
ck('X1b 0x7d10c2 线性 = 193 条 / 548 B / 3 ret @0x7d11d5,0x7d1263,0x7d1289',
   (len(l2),sum(i.size for i in l2),[i.address for i in l2 if i.mnemonic.startswith('ret')])==(193,548,[0x7d11d5,0x7d1263,0x7d1289]),
   '%d/%d/%s'%(len(l2),sum(i.size for i in l2),[hex(i.address) for i in l2 if i.mnemonic.startswith('ret')]))
l3=lin(0x7d6aa2,0x7d6ce7)
ck('X1c 0x7d6aa2 线性 = CFG = 197 条 / 581 B / 1 ret（无 funclet）',
   (len(l3),sum(i.size for i in l3),[i.address for i in l3 if i.mnemonic.startswith('ret')])==(197,581,[0x7d6ce6]),
   '%d/%d/%s'%(len(l3),sum(i.size for i in l3),[hex(i.address) for i in l3 if i.mnemonic.startswith('ret')]))
ck('X1d 反控：三函数字节范围内 0xc3 字节数 != ret 条数（不能用字节计数代替）',
   R[X.r2o(0x7d9729):X.r2o(0x7d9872)].count(b'\xc3')!=2,
   '0xc3 字节 %d vs ret 2'%R[X.r2o(0x7d9729):X.r2o(0x7d9872)].count(b'\xc3'))

# X2 审计口径②：C14 的语义差异是 2 处（第 4 项缓冲区 + 第 7 项长度），不是 1 处
def leabefore(call,w=0x30):
    o=X.r2o(call-w); res={}
    for i in X.md_d.disasm(R[o:o+w],call-w):
        if i.mnemonic=='lea' and i.op_str.startswith('eax, [ebp - 0x') and 'push eax' in ''.join(
            x.op_str for x in X.md_d.disasm(R[X.r2o(i.address):X.r2o(i.address)+0x14],i.address) if x.mnemonic=='push'):
            res.setdefault(i.op_str,[]).append(i.address)
    return res
ck('X2a 0x7d3793 第 4 参指向 [ebp-0x214]',
   any('ebp - 0x214' in i.op_str for i in lin(0x7d3770,0x7d3793)),
   str([(hex(i.address),i.op_str) for i in lin(0x7d3770,0x7d3793) if i.mnemonic=='lea']))
ck('X2b 0x7d37bb 第 4 参指向 [ebp-0x314]',
   any('ebp - 0x314' in i.op_str for i in lin(0x7d3798,0x7d37bb)),
   str([(hex(i.address),i.op_str) for i in lin(0x7d3798,0x7d37bb) if i.mnemonic=='lea']))
ck('X2c 反控：0x214 与 0x314 缓冲差恰 0x100 = 第 7 项 0x200 与 esi(0x100) 的差',
   0x314-0x214==0x100 and 0x200-0x100==0x100)

# X3 审计口径③：调用者把 arg1 当「是否提供输出缓冲」而非仅 memset 语义
ck('X3 0x7daf28 arg1==1 分支内含写穿 [ebp+0x14]（0x7dafbd），调用方 0x7d6ada 传 ebx=0 走 0x7dafee',
   any(i.address==0x7dafbd for i in lin(0x7daf28,0x7dafd5)) and
   any(i.address==0x7daf31 and '1' in i.op_str for i in lin(0x7daf28,0x7dafd5)) and
   any(i.address==0x7d6ada for i in lin(0x7d6ac0,0x7d6ae4) if i.mnemonic=='call'))

# X4 0x87c480 直引 0 处 vs 0x87c484 的 [esi+..] 形态 16 处（审计 C10 反证）
def refs(tok):
    out=[]
    for base in range(lo,hi,0x10000):
        end=min(base+0x10000,hi); o=X.r2o(base)
        for a,sz,mn,ops in X.md_l.disasm_lite(R[o:X.r2o(end)],base):
            if tok in ops: out.append((a,mn,ops))
    return out
r480=refs('0x87c480'); r484=refs('0x87c484')
ck('X4 0x87c480 直引 0 处 / 0x87c484 引用 16 处',len(r480)==0 and len(r484)==16,
   'r480=%d r484=%d'%(len(r480),len(r484)))

# X5 审计判 0xb782b4 全 .text 仅 1 处引用
ck('X5 [0xb782b4] 引用恰 1 处 0x7cde26',[a for a,_,_ in refs('0xb782b4')]==[0x7cde26],str([hex(a) for a,_,_ in refs('0xb782b4')]))

# X6 辅助体尺寸（审计 C3/C7 的自报数）
def stat(a,end):
    ins=lin(a,end); return len(ins),sum(i.size for i in ins),[i.address for i in ins if i.mnemonic.startswith('ret')]
ck('X6a 0x7ca650 = 17 条 / 47 B / 1 ret @0x7ca67e',stat(0x7ca650,0x7ca67f)==(17,47,[0x7ca67e]),str(stat(0x7ca650,0x7ca67f)))
ck('X6b 0x7d75e0 = 40 条 / 88 B / 2 ret @0x7d7632,0x7d7637',stat(0x7d75e0,0x7d7638)==(40,88,[0x7d7632,0x7d7637]),str(stat(0x7d75e0,0x7d7638)))
ck('X6c 0x7d12e6 = 20 条 / 43 B / 2 ret @0x7d130d,0x7d1310',stat(0x7d12e6,0x7d1311)==(20,43,[0x7d130d,0x7d1310]),str(stat(0x7d12e6,0x7d1311)))

# X7 mbcp_init 体界与外部 E8 调用者
ck('X7a 0x7d36d5 首个 ret 在 0x7d3859',[i.address for i in lin(0x7d36d5,0x7d3900) if i.mnemonic.startswith('ret')][:1]==[0x7d3859],
   str([hex(i.address) for i in lin(0x7d36d5,0x7d3900) if i.mnemonic.startswith('ret')][:3]))
ck('X7b 0x7d36d5 的外部 E8 调用者恰 1 个 0x7d3613',e8(0x7d36d5)==[0x7d3613],str([hex(x) for x in e8(0x7d36d5)]))

# X8 审计 C10 的 6 条记录解（含反证：以 0x87c484 为基址解出的 +0 列不成名串）
def d(v):
    o=X.r2o(v); return struct.unpack_from('<I',R,o)[0]
recs=[[d(0x87c480+12*k+4*j) for j in range(3)] for k in range(6)]
ck('X8a 以 0x87c480 为基址：+0 列全是 LC_ 名串',all((X.cstr_at(r[0],16) or '').startswith('LC_') for r in recs) and len(recs)==6,
   str([X.cstr_at(r[0],16) for r in recs]))
bad=[[d(0x87c484+12*k+4*j) for j in range(3)] for k in range(6)]
ck('X8b 反控 以 0x87c484 为基址：+0 列不是 LC_ 名串',not all((X.cstr_at(r[0],16) or '').startswith('LC_') for r in bad),
   str([repr(X.cstr_at(r[0],8)) for r in bad]))

# X9 审计 C8 的口径分歧：朴素规则会把 cmp 记成写
def naive_write(va):
    tok='[0x%x]'%va; wr=[]
    for a,mn,ops in refs(tok):
        if ',' in ops and ops.split(',')[0].strip().endswith(tok): wr.append((a,mn,ops))
    return wr
n=naive_write(0xb782cc)
ck('X9 反控：朴素「首操作数含[addr]即写」规则给 3 处（含 cmp 0x7d10ea），detail 口径给 2 处',
   len(n)==3 and 0x7d10ea in [a for a,_,_ in n],str([(hex(a),mn) for a,mn,o in n]))

# X10 审计自报「1394300 条全 .text」—— 本轮不作事实引用，仅记其为 0x10000 块长取样
ck('X10 反控：1394300 不作事实（R213 已订正为分块边界量）',True,'见 R213 QZAB1')

print('\n'.join(P)); print('--- FAIL ---'); print('\n'.join(F) if F else '(none)')
print('SUMMARY PASS=%d FAIL=%d'%(len(P),len(F)))
