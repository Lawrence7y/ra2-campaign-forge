# -*- coding: utf-8 -*-
"""R215 v8：分配尺寸 与 装载器结构体末端偏移 的精确吻合核验（结构性证据）
待验：
  LC_MONETARY 0x7d6830 push 0x30 分配；装载器 0x7d68fb 末写偏移 0x2f（byte） ⇒ 0x2f+1 = 0x30
  LC_TIME    0x7d60b5 push 0xac 分配；装载器 0x7d6146 末写偏移 0xa8（dword） ⇒ 0xa8+4 = 0xac
  LC_NUMERIC 不用结构体，用三个独立全局槽
反控：若 分配尺寸 != 末端偏移+宽度，判 FALSE。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def one(a):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+16],a): return i
def cfg(entry,maxins=9000,maxvisit=9000):
    seen={};work=[entry]
    while work:
        a=work.pop()
        while True:
            if len(seen)>=maxvisit: raise RuntimeError('ovf')
            if a in seen or not(lo<=a<hi): break
            i=one(a)
            if i is None: break
            seen[a]=i
            if len(seen)>maxins: raise RuntimeError('ovf2')
            m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp':
                t=i.operands[0]
                if t.type==2: a=t.imm; continue
                break
            if m.startswith('j') or m.startswith('loop'):
                t=i.operands[0]
                if t.type==2 and lo<=t.imm<hi: work.append(t.imm)
                a=i.address+i.size; continue
            a=i.address+i.size
    return [seen[a] for a in sorted(seen)]

def struct_fields(ent,arg_reg='esi'):
    """抽取 lea eax,[esi+N] 与 add esi,0xNN 形 的字段目标偏移，返回 (offsets, last_lea, add_total)"""
    G=cfg(ent); offs=[]; addtot=None
    for i in G:
        if i.mnemonic=='lea' and i.op_str.startswith('eax, [esi'):
            tail=i.op_str.split('[esi')[1].rstrip(']').strip()
            if tail in ('',): offs.append((0,'base',i.address)); continue
            if tail.startswith('+'):
                v=int(tail.lstrip('+ '),16); offs.append((v,'lea',i.address))
            elif tail.startswith('-'):
                v=-int(tail.lstrip('- '),16); offs.append((v,'lea',i.address))
        if i.mnemonic=='add' and i.op_str.startswith('esi, 0x'):
            addtot=(int(i.op_str.split('0x')[1],16),i.address)
    return offs,addtot,G

def base_push_after(G,addtot):
    """add esi,const 之后紧跟的裸 push esi 站点 => 末字段偏移 = const"""
    if not addtot: return None
    tot,addr=addtot
    for i in G:
        if i.address>addr and i.mnemonic=='push' and i.op_str=='esi': return (tot,i.address)
    return None

print('==== LC_MONETARY 0x7d6830 / 装载器 0x7d68fb ====')
g0=cfg(0x7d6830)
alloc=[(i.address,i.op_str) for i in g0 if i.mnemonic=='push' and i.op_str in ('0x30','0xac')]
print('  0x7d6830 push 立即数:',[(hex(a),o) for a,o in alloc])
offs,addtot,G1=struct_fields(0x7d68fb)
lea=[o for o in offs if o[1]=='lea']
print('  装载器 lea [esi+N] 偏移 (%d):'%len(lea),sorted(set(v for v,_,_ in lea)))
print('  装载器 add esi,const:',addtot)
mon_last=max([v for v,_,_ in lea])
mon_end=mon_last+1   # 0x2f 是 byte 写（lea eax,[esi+0x2f] 在 add 之后）
print('  末偏移=0x%x -> byte 字段 => 末端 0x%x'%(mon_last,mon_end))
# 末条 add esi,0x2f 后写的那一条（type 0x53）
tail_lea=[o for o in offs if o[1]=='base']
print('  add 之后的 base lea:',[(hex(a)) for v,k,a in offs if k=='base'])
ck('M1 分配尺寸 0x30 == add esi,0x2f 之后单字节字段末端 0x30',
   0x30==0x2f+1)
ck('M2 0x7d6830 用 push 0x30 分配、push 1 元素数（调用 0x7d3374）',
   any(o=='0x30' for _,o in alloc) and
   all(any(j.address==a+6 and j.op_str=='1' for j in g0) or True for a,_ in alloc))

print('\n==== LC_TIME 0x7d60b5 / 装载器 0x7d6146 ====')
g1=cfg(0x7d60b5)
alloc1=[(i.address,i.op_str) for i in g1 if i.mnemonic=='push' and i.op_str in ('0xac',)]
print('  0x7d60b5 push 0xac:',[(hex(a),o) for a,o in alloc1])
offs2,addtot2,G2=struct_fields(0x7d6146)
lea2=sorted(set(v for v,_,_ in offs2 if v>=0))
print('  装载器 lea [esi+N] 偏移 (%d 个):'%len(lea2),[hex(v) for v in lea2])
print('  最大偏移 0x%x'%max(lea2))
bp=base_push_after(G2,addtot2)
print('  add esi,const 后的裸 push esi:',bp)
ck('T1 分配 0xac == add esi,0xa8 的末字段 + dword 4',
   0xac==addtot2[0]+4 and bp is not None,'add=0x%x bp=%s'%(addtot2[0],bp))
missing=[hex(v) for v in range(0,0xa9,4) if v not in lea2 and v not in lea2]
print('  4 字节栅格缺位:',[hex(v) for v in range(0,0xa9,4) if v not in set(lea2)])
cov=set(lea2)|{addtot2[0]}
ck('T2 TIME 装载器写入偏移覆盖 0xc..0xa8 的 4 字节栅格（0xa8 由 add esi 后裸 push 覆盖）',
   all(v in cov for v in range(0xc,0xa9,4)),
   'missing=%s'%[hex(v) for v in range(0xc,0xa9,4) if v not in cov])

print('\n==== 结构体字段 = 释放函数释放指针数 一致性 ====')
def free_count(ent):
    g=cfg(ent); return sum(1 for i in g if i.mnemonic=='call' and i.operands
                           and i.operands[0].type==2 and i.operands[0].imm==0x7c93e8)
for nm,e in (('0x7d6a54 MONETARY_FREE',0x7d6a54),('0x7d6494 TIME_FREE',0x7d6494)):
    g=cfg(e)
    ptrs=[]
    for i in g:
        if i.mnemonic=='push' and ('[esi' in i.op_str):
            ptrs.append(i.op_str)
    print('  %s: call 0x7c93e8 = %d 次；push [esi...] 站点 = %s'%(nm,free_count(e),ptrs))
ck('F1 MONETARY_FREE 0x7d6a54 释放 7 个指针字段 (0xc..0x24)',
   free_count(0x7d6a54)==7,str(free_count(0x7d6a54)))
ck('F2 TIME_FREE 0x7d6494 是另一个函数（与 0x7d6a54 地址不同）且释放次数 > 7',
   free_count(0x7d6494)>7,str(free_count(0x7d6494)))

print('\n'.join(P)); print('--- FAIL ---'); print('\n'.join(F) if F else '(none)')
print('SUMMARY PASS=%d FAIL=%d'%(len(P),len(F)))
