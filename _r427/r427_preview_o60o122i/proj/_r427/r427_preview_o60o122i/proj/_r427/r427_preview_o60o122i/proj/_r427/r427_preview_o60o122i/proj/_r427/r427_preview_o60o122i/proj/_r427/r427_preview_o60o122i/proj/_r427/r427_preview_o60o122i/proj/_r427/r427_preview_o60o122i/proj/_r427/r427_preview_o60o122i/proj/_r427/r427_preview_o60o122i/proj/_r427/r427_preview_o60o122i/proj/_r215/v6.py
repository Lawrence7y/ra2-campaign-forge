# -*- coding: utf-8 -*-
"""R215 v6：0xb78298 类别状态槽数组的间接写入实证 + R214 W0 结论订正
关键订正：v4/执行卡用的精确 token 普查('[0xb782a0]')漏掉 setlocale 经
lea ebx,[edi*4+0xb78298] 后的 [ebx] 间接写。此处以数据流跟踪证明写点。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def one(a):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+16],a): return i
def cfg(entry,maxins=6000,maxvisit=8000):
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
LIN=[]
for base in range(lo,hi,0x10000):
    end=min(base+0x10000,hi); o=X.r2o(base)
    for a,sz,mn,ops in X.md_l.disasm_lite(R[o:X.r2o(end)],base): LIN.append((a,mn,ops))

# ---- A. 类别状态槽数组：静态布局证据
# 各 LC_* 回调首条指令读的槽
heads={0x7d6aa2:'LC_CTYPE',0x7d6830:'LC_MONETARY',0x7d6624:'LC_NUMERIC',0x7d60b5:'LC_TIME'}
slotmap={}
print('== 各 LC_* 回调前 6 条内命中 0xb782ax 槽的指令 ==')
for e,nm in heads.items():
    g=cfg(e)[:6]; hit=None
    for i in g:
        for k in range(2,8):
            if '0x%x'%(0xb78298+4*k) in i.op_str: hit=(i.address,0xb78298+4*k,i.mnemonic,i.op_str); break
        if hit: break
    if hit is None: raise RuntimeError('no slot for %s'%nm)
    slotmap[nm]=(e,hit[1])
    print('  %-12s 0x%x  site=0x%x  insn=%s %s  slot=0x%x  idx=%d'%(
        nm,e,hit[0],hit[2],hit[3],hit[1],(hit[1]-0xb78298)//4))
ck('A1 四回调首槽正好落在 0xb78298+idx*4 且 idx==类别号',
   slotmap['LC_CTYPE'][1]==0xb782a0 and slotmap['LC_MONETARY'][1]==0xb782a4
   and slotmap['LC_NUMERIC'][1]==0xb782a8 and slotmap['LC_TIME'][1]==0xb782ac,
   str({k:hex(v[1]) for k,v in slotmap.items()}))
ck('A2 类别号 2/3/4/5 与槽偏移全部一致 (LC_ALL=0,LC_COLLATE=1 不在回调里)',
   all((slotmap[k][1]-0xb78298)//4==i for k,i in
       (('LC_CTYPE',2),('LC_MONETARY',3),('LC_NUMERIC',4),('LC_TIME',5))))

# ---- B. setlocale 0x7cdd5a 的间接写点（数据流）
G=cfg(0x7cdd5a)
ind=[(i.address,i.mnemonic,i.op_str) for i in G if 'ebx' in i.op_str]
print('\n== 0x7cdd5a 内引用 ebx 的指令 ==')
for a,m,o in ind: print('  %08x %-8s %s'%(a,m,o))
wr=[(a,m,o) for a,m,o in ind if o.split(',')[0].strip().endswith('[ebx]') and m in ('mov','and','or','xor')]
print('  间接写 [ebx]:',[(hex(a),m,o) for a,m,o in wr])
ck('B1 0x7cdd5a 有两条 [ebx] 间接写（装入 0x7cde03 / 回滚 0x7cde4a）',
   [a for a,_,_ in wr]==[0x7cde03,0x7cde4a],str([hex(a) for a,_,_ in wr]))
ck('B2 ebx 由 lea ebx,[edi*4+0xb78298] 赋值（esi 为 edi*12 表索引，不同寄存器）',
   any(i.address==0x7cddaf and i.op_str=='ebx, [edi*4 + 0xb78298]' for i in G) and
   any(i.address==0x7cddb6 and i.op_str=='esi, 2' for i in G))
ck('B3 0x7cde03 装入 [ebp-0x10] 低 16 位，0x7cde4a 回滚 [ebp-0x14]，槽值在两个栈临时之间保存',
   any(a==0x7cde03 for a,_,_ in wr) and
   any(i.address==0x7cde4a and i.op_str=='dword ptr [ebx], eax' for i in G) and
   any(i.address==0x7cddc6 and i.op_str=='dword ptr [ebp - 0x14], eax' for i in G) and
   any(i.address==0x7cddff and i.op_str=='eax, word ptr [ebp - 0x10]' for i in G))

# ---- C. 全 .text 索引式写普查（任何 [reg*4+0xb78298] 之后的写）
cand=[(a,m,o) for a,m,o in LIN if '0xb78298' in o]
ck('C1 全 .text 仅 3 处引用 0xb78298，其中唯一索引形态是 0x7cddaf',
   len(cand)==3 and cand[2][0]==0x7cddaf,[(hex(a),m,o) for a,m,o in cand])
ck('C2 精确 token [0xb782a0] 的写点为 0（R214 QZAC5 结论在精确口径下成立）',
   not [1 for a,m,o in LIN if '[0xb782a0]' in o and o.split(',')[0].strip()=='[0xb782a0]']
   and not [1 for a,m,o in LIN if '[0xb782a4]' in o and o.split(',')[0].strip()=='[0xb782a4]'])
print('\n== 结论：0xb782a0/a4/a8/ac 的真实写点 = 0x7cde03(装入) + 0x7cde4a(回滚)，经 [ebx] 间接 ==')

# ---- D. 静态模板三件套
d={}
for va in (0x87d5e8,0x87d5f0,0x87d5f4,0x87d5f8,0x87d620,0x87c1e0,0x87c1e8,0x87c584,0x87c7a0,0x87c7a4):
    d['0x%x'%va]=struct.unpack_from('<I',R,X.r2o(va))[0]
print('\n== 静态槽/模板 dword ==')
for k,v in d.items():
    try: s=X.cstr_at(v,12)
    except: s=None
    print('  [%s] = 0x%08x  %r'%(k,v,s))
ck('D1 0x87d620 指向 0x87d5f0（MONETARY 静态模板首地址）',d['0x87d620']==0x87d5f0)
ck('D2 静态模板 = {ptr to ".", 0xb78594, 0xb78594}',
   d['0x87d5f0']==0x87d5e8 and d['0x87d5f4']==0xb78594 and d['0x87d5f8']==0xb78594)
ck('D3 0x87c1e0 指向 0x87c1e8，表首项指向 "Sun"（LC_TIME 静态回退）',
   d['0x87c1e0']==0x87c1e8 and X.cstr_at(struct.unpack_from('<I',R,X.r2o(0x87c1e8))[0],12)=='Sun')
ck('D4 0xb78594 在 .data 的 BSS 区（无文件字节），是 0xb7858c 起 8 字节缓冲的上界',
   X.r2o(0xb78594) is None)

# ---- E. 三回调定体数字（与 v1 一致复核）
for nm,e,en,byt,rl in (('LC_MONETARY',0x7d6830,63,203,[0x7d684f,0x7d68fa]),
                       ('LC_NUMERIC',0x7d6624,125,469,[0x7d67f8]),
                       ('LC_TIME',0x7d60b5,47,145,[0x7d60d7,0x7d6145])):
    g=cfg(e); rets=[i.address for i in g if i.mnemonic.startswith('ret')]
    ck('E %s 0x%x = %d 条 / %d B / ret %s'%(nm,e,en,byt,[hex(x) for x in rl]),
       (len(g),sum(i.size for i in g),rets)==(en,byt,rl),'%d/%d/%s'%(len(g),sum(i.size for i in g),rets))

print('\n'.join(P)); print('--- FAIL ---'); print('\n'.join(F) if F else '(none)')
print('SUMMARY PASS=%d FAIL=%d'%(len(P),len(F)))
