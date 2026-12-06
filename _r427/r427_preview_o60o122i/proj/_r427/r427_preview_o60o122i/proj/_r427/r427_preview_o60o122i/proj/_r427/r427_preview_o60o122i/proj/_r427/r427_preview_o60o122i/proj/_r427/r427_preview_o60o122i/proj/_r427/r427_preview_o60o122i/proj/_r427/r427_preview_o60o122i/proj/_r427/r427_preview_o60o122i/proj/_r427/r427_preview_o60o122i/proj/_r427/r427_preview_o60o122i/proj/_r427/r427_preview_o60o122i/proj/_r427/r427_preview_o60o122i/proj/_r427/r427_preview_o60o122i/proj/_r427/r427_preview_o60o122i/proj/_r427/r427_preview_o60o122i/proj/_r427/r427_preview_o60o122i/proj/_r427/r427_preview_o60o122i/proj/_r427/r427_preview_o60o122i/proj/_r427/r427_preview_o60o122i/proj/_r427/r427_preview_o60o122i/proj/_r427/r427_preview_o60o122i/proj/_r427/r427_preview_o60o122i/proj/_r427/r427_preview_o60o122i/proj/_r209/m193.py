# -*- coding: utf-8 -*-
"""R209-s17 m193（定稿 v2）：不依赖函数起点 oracle 的分发器分块普查
 口径：全部 cmpsd 站点（skipdata 扫描）中，edi 立即数落 .rdata 且与 mov edi 差 <24B 者为「分发点」。
 分块：按地址排序，相邻分发点间隔 > 0x80 即切开（模板间距实测 <= 0x40）。
 逐块：IID 序列、EP/EN 出现、块首/块尾、是否命中 77 成员同质族（slot0 == 桩+0x10）。
"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
RAW=P.RAW; r2o=P.r2o; dw=P.dw
MD=Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True
MDL=Cs(CS_ARCH_X86,CS_MODE_32); MDL.skipdata=True
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
tb=RAW[r2o(TLO):r2o(THI)]
PASS=[0];FAIL=[0];LOG=[]
def ck(n,c,d=''):
    if c: PASS[0]+=1; LOG.append('PASS %s | %s'%(n,d))
    else: FAIL[0]+=1; LOG.append('FAIL %s | %s'%(n,d))
def gd(va):
    o=r2o(va); d1,d2,d3=struct.unpack_from('<IHH',RAW,o); b=RAW[o+8:o+16]
    return '{%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,b[:2].hex().upper(),b[2:].hex().upper())
# 1 扫描
pairs=[]; le=None; lea=None; ncmpsd=0; nins=0
a=TLO
while a<THI:
    end=min(a+0x10000,THI); o=r2o(a); o2=r2o(end)
    for addr,size,mn,ops in MDL.disasm_lite(RAW[o:o2 if o2 is not None else len(RAW)],a):
        if addr<a: continue
        nins+=1
        if mn=='(bad)': continue
        if mn=='mov' and ops.startswith('edi, 0x'):
            try: le=int(ops.split(', ')[1],16); lea=addr
            except: le=None
        if 'cmpsd' in mn:
            ncmpsd+=1
            if le is not None and RLO<=le<RHI and addr-lea<24: pairs.append((addr,le,lea))
    a=end
rawF3A7=[]; j=tb.find(b'\xf3\xa7')
while j>=0: rawF3A7.append(TLO+j); j=tb.find(b'\xf3\xa7',j+1)
print('指令=%d cmpsd=%d 分发点=%d 裸字节 F3A7=%d'%(nins,ncmpsd,len(pairs),len(rawF3A7)))
ck('1 cmpsd 233（skipdata）', ncmpsd==233, str(ncmpsd))
ck('2 分发点 225', len(pairs)==225, str(len(pairs)))
ck('3 裸字节 235 > lite 233（2 个位于非法上下文）', len(rawF3A7)==235 and len(rawF3A7)-ncmpsd==2,
   '%d-%d=%d'%(len(rawF3A7),ncmpsd,len(rawF3A7)-ncmpsd))
# 4 分块
pairs.sort()
blocks=[]; cur=[pairs[0]]
for p in pairs[1:]:
    if p[0]-cur[-1][0]>0x80: blocks.append(cur); cur=[p]
    else: cur.append(p)
blocks.append(cur)
print('分块=%d'%len(blocks))
print('块规模分布:',dict(collections.Counter(len(b) for b in blocks)))
ck('4 分块成员总数 = 分发点总数', sum(len(b) for b in blocks)==len(pairs), str(sum(len(b) for b in blocks)))
# 5 77 同质族
pat=b'\x8b\xc1\xc7\x40\x04\x00\x00\x00\x00\xc7\x00'
ctors=[];j=tb.find(pat)
while j>=0:
    va=TLO+j; vt=struct.unpack_from('<I',tb,j+11)[0]
    if tb[j+15]==0xc3: ctors.append((va,vt))
    j=tb.find(pat,j+1)
fam=[c for c in ctors if 0x7f3768<=c[1]<=0x7f3e88]
ck('5 构造桩 78 / 同质族 77', len(ctors)==78 and len(fam)==77, '%d/%d'%(len(ctors),len(fam)))
ck('6 代码间距 0x180、虚表间距 0x18',
   len(set(fam[i+1][0]-fam[i][0] for i in range(len(fam)-1)))==1 and fam[1][0]-fam[0][0]==0x180
   and len(set(fam[i+1][1]-fam[i][1] for i in range(len(fam)-1)))==1 and fam[1][1]-fam[0][1]==0x18,
   '%s / %s'%(sorted(set(fam[i+1][0]-fam[i][0] for i in range(len(fam)-1))),
              sorted(set(fam[i+1][1]-fam[i][1] for i in range(len(fam)-1)))))
# 族成员 slot0 体内的分发点
def bodyD(f,cap=1500):
    o=r2o(f); ins=list(MD.disasm(RAW[o:o+8*cap],f,count=cap))
    keep=[];k=0;nn=len(ins)
    while k<nn:
        x=ins[k]; keep.append(x); k+=1
        if x.bytes==b'\x90' and x.address>f: break
        if x.mnemonic=='int3' and x.address>f: break
        if not (x.mnemonic.startswith('ret') or x.mnemonic=='int3' or x.mnemonic=='jmp'): continue
        if k>=nn: break
        nxt=ins[k].address; tg=set()
        for y in keep:
            if y.mnemonic.startswith('j'):
                for op in y.operands:
                    if op.type==X86_OP_IMM: tg.add(op.imm)
        if nxt in tg: continue
        break
    terms=[y for y in keep if y.mnemonic.startswith('ret') or y.mnemonic=='jmp' or y.mnemonic=='int3']
    if not terms: return keep
    end=terms[-1].address+terms[-1].size
    return [i for i in keep if i.address<end]
fam_rows=[]
ok_iids=0; ok_hr=0; ok_len=0
lens=collections.Counter()
for va,vt in fam:
    s0=va+0x10; b=bodyD(s0)
    ids=[]
    for i in b:
        if i.mnemonic=='mov' and i.op_str.startswith('edi, 0x'):
            ids.append(int(i.op_str.split(', ')[1],16))
    imms=[op.imm&0xffffffff for i in b for op in i.operands if op.type==X86_OP_IMM]
    lens[len(b)]+=1
    if ids==[0x7f7c90,0x7f7ca0]: ok_iids+=1
    if 0x80004002 in imms or 0x80004003 in imms: ok_hr+=1
    fam_rows.append((va,vt,s0,[hex(x) for x in ids],len(b),0x80004002 in imms,0x80004003 in imms))
print('族成员 slot0 视为桩+0x10 : IID 序列 == [0x7f7c90,0x7f7ca0] 的 = %d/77'%ok_iids)
print('   含 EP 或 EN 的 = %d/77 ; 体长分布=%s'%(ok_hr,dict(lens)))
ck('7 族成员 slot0 = 桩+0x10 且 IID 序列恒为 [IUnknown,0x7f7ca0]', ok_iids==77, '%d/77'%ok_iids)
ck('8 族成员 slot0 体长完全一致', len(lens)==1, str(dict(lens)))
# 6 逐块输出
print('\n=== 分块明细（%d 块）==='%len(blocks))
fam_s0=set(va+0x10 for va,vt in fam)
for b in blocks:
    ids=[e for c,e,m in b]
    head=b[0][0]; tail=b[-1][0]
    hit=[hex(x) for x in fam_s0 if head-0x60<=x<=tail+0x60]
    print('  %08x..%08x n=%d  %s%s'%(head,tail,len(b),' '.join('%08x'%e for e in ids),
          ('   [同质族 slot0=%s]'%hit[0]) if hit else ''))
# 7 分块数 vs 族
match=0
for b in blocks:
    for s0 in fam_s0:
        if b[0][0]-0x60<=s0<=b[-1][0]+0x60: match+=1; break
print('\n分块命中同质族 = %d / %d'%(match,len(blocks)))
json.dump({'ins':nins,'cmpsd':ncmpsd,'pairs':len(pairs),'raw':len(rawF3A7),
 'blocks':len(blocks),'bdetail':[[[hex(c),hex(e)] for c,e,m in b] for b in blocks],
 'fam':[[hex(a),hex(v),hex(s),ids,ln,ep,en] for a,v,s,ids,ln,ep,en in fam_rows]},
 open('m193.json','w'),indent=1,ensure_ascii=False)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS[0],FAIL[0]))
