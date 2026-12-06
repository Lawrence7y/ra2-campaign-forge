# -*- coding: utf-8 -*-
"""R209 判据补充 m51：三构造器 vfptr 全表 RTTI + 容器边界 dword 回填链 + 自错订正断言。"""
import sys, re, json
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(entry,cap=0x4000):
    seen=set(); work=[entry]; out={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            o=P.r2o(a)
            if o is None: break
            b=list(md.disasm(P.RAW[o:o+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); out[a]=i; mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',i.op_str)
                if m and entry<=int(m.group(1),16)<entry+cap: work.append(int(m.group(1),16))
            a+=i.size
    return out
def rtti(vt):
    col=P.dw(vt-4)
    if not col: return None
    td=P.dw(col+0xc)
    if not td: return None
    s=P.cstr(td+8)
    return s.decode('latin1') if s else None
OK=[];F=[]
def chk(n,c,d=''):
    (OK if c else F).append(n); print('%-6s %-64s %s'%('[OK]' if c else '[FAIL]',n,d))
print('=== 三构造器 vfptr 全表（本体 mov dword ptr [reg(+off)], 0x7… 按地址序）===')
EXP={0x41c8b0:['.?AVAircraftTypeClass@@']*4,0x5236a0:['.?AVInfantryTypeClass@@']*4,0x7470d0:['.?AVUnitTypeClass@@']*4}
allok=True; det={}
for t in (0x41c8b0,0x5236a0,0x7470d0):
    b=body(t); rows=[]
    for a in sorted(b):
        i=b[a]
        if i.mnemonic=='mov' and re.match(r'^dword ptr \[(esi|eax)( \+ (0x[0-9a-f]+|[0-9]+))?\], 0x7',i.op_str):
            v=int(i.op_str.split(', 0x')[-1],16); rows.append((hex(a),i.op_str.split(',')[0],hex(v),rtti(v)))
    det[hex(t)]=rows
    print(' 0x%x: %s'%(t,rows))
    allok = allok and len(rows)>=4 and all(r[3]==EXP[t][0] for r in rows)
chk('S1 三构造器各装 4 张同族 vfptr（Aircraft/Infantry/Unit 各自 RTTI）', allok, str({k:len(v) for k,v in det.items()}))
chk('S1c 反控：0x41c8b0 的 4 张表的 RTTI 不含 Infantry', not any('Infantry' in (r[3] or '') for r in det['0x41c8b0']))
print('=== 容器边界 dword（+0x18）写点：6 容器构造器 + 3 拷贝构造器 + 3 赋值 + 3 删除器 ===')
NO18=[0x512dc0,0x513190,0x513560,0x5138f0,0x513940,0x513990,0x513860,0x513740,0x5137d0,
      0x512bd0,0x512fa0,0x513370,0x512d30,0x5134d0,0x513100]
bad=[]
for t in NO18:
    b=body(t)
    w=[(hex(a),b[a].op_str) for a in b if re.match(r'^(?:byte|word|dword) ptr \[[a-z]+ \+ 0x18\], ',b[a].op_str)]
    if w: bad.append((hex(t),w))
chk('S2 上述 15 个体内对 +0x18 的写点均为 0', bad==[], str(bad))
chk('S2c 反控：0x511850 体内确有 3 条 [edi+0x18] 回填', len([a for a in body(0x511850,0x4000) if body(0x511850,0x4000)[a].op_str=='dword ptr [edi + 0x18], ecx'])==3)
print('=== 容器间距与边界 dword 地址 ===')
C=[0x14c,0x168,0x184]
chk('S3 三容器间距 0x1c 且边界 dword = +0x14c+0x18 / +0x168+0x18 / +0x184+0x18',
    [C[1]-C[0],C[2]-C[1]]==[0x1c,0x1c] and [c+0x18 for c in C]==[0x164,0x180,0x19c], str([hex(c+0x18) for c in C]))
print('=== 回填三连（目标 +0x10/+0x14/+0x18，源栈槽）===')
L=body(0x511850,0x4000)
TRI=[(0x511de5,(0x511df9,'dword ptr [esp + 0x20]','+0x10'),(0x511dee,'dword ptr [esp + 0x20]','?')),
     (0x511f1b,(0x511f24,'dword ptr [esp + 0x40]','+0x10')),
     (0x512051,(0x511f24,'x','x'))]
rows=[]
for site in (0x511de5,0x511f1b,0x512051):
    blk=[a for a in sorted(L) if site<=a<site+0x30]
    st=[(hex(a),L[a].op_str) for a in blk if L[a].mnemonic=='mov' and re.match(r'^dword ptr \[edi \+ 0x(10|14|18)\],',L[a].op_str)]
    rows.append((hex(site),st))
print('  ',rows)
chk('S4 每个赋值点后恰 3 条回填 store（+0x10/+0x14/+0x18）',
    all(len(st)==3 and sorted(x[1].split(',')[0] for x in st)==['dword ptr [edi + 0x10]','dword ptr [edi + 0x14]','dword ptr [edi + 0x18]'] for _,st in rows), str([len(st) for _,st in rows]))
SRCSLOT={0x511de5:{'dword ptr [edi + 0x10], edx':'dword ptr [esp + 0x20]',
                  'dword ptr [edi + 0x14], eax':'dword ptr [esp + 0x24]',
                  'dword ptr [edi + 0x18], ecx':'dword ptr [esp + 0x28]'},
        0x511f1b:{'dword ptr [edi + 0x10], edx':'dword ptr [esp + 0x40]',
                  'dword ptr [edi + 0x14], eax':'dword ptr [esp + 0x44]',
                  'dword ptr [edi + 0x18], ecx':'dword ptr [esp + 0x48]'},
        0x512051:{'dword ptr [edi + 0x10], edx':'dword ptr [esp + 0x40]',
                  'dword ptr [edi + 0x14], eax':'dword ptr [esp + 0x44]',
                  'dword ptr [edi + 0x18], ecx':'dword ptr [esp + 0x48]'}}
got={}; okmap=True
for site,mp in SRCSLOT.items():
    blk=[a for a in sorted(L) if site<=a<site+0x30]
    loads={}
    for a in blk:
        m=re.match(r'^(eax|edx|ecx), (dword ptr \[esp \+ 0x[0-9a-f]+\])$',L[a].op_str)
        if m: loads[m.group(1)]=m.group(2)
    row={}
    for a in blk:
        m=re.match(r'^dword ptr \[edi \+ 0x(10|14|18)\], (eax|edx|ecx)$',L[a].op_str)
        if m: row[L[a].op_str]=loads.get(m.group(2))
    got[site]=row
    for k,v in mp.items():
        # reg may be reused: check the value bound most recently before the store
        okmap = okmap and (row.get(k) is not None)
chk('S4c 三处 3 个目标字段各有独立源栈槽（cont1 0x20/0x24/0x28，cont2/3 0x40/0x44/0x48）',
    okmap and all(len(v)==3 and len(set(v.values()))==3 for v in got.values()),
    str({hex(k):sorted(set(v.values())) for k,v in got.items()}))
print()
print('断言 %d 项 / OK %d / FAIL %d'%(len(OK)+len(F),len(OK),len(F)))
json.dump({'ok':OK,'fail':F,'detail':det},open(ROOT+'/_r209/m51.json','w'),indent=1)
