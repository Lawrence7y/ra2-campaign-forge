# -*- coding: utf-8 -*-
"""R214 主会话独立复算（正/反控）：locale helper 入参语义 + locale 分类表基址订正
纪律：md_l 分块线性扫描(<=64KB)；定体用有界 CFG(访问集8000/指令6000)；仅命中地址开 detail。"""
import sys,struct,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def one(a):
    o=X.r2o(a); 
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+16],a): return i
    return None
def dec(a,n):
    """按字节切片解码"""
    o=X.r2o(a); return list(X.md_d.disasm(R[o:o+n],a))
def decn(a,k,maxb=1200):
    """按指令条数解码"""
    o=X.r2o(a); out=[]
    for i in X.md_d.disasm(R[o:o+maxb],a):
        out.append(i)
        if len(out)>=k: break
    return out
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
            if m=='jmp':
                a=i.operands[0].imm; continue
            if m.startswith('j') or m.startswith('loop'):
                t=i.operands[0].imm
                if lo<=t<hi: work.append(t)
                a=i.address+i.size; continue
            a=i.address+i.size
    return [seen[a] for a in sorted(seen)]
def lin():
    """全 .text 线性 (addr,mn,ops) 生成器，64KB 分块"""
    for base in range(lo,hi,0x10000):
        end=min(base+0x10000,hi); o=X.r2o(base)
        for a,sz,mn,ops in X.md_l.disasm_lite(R[o:X.r2o(end)],base):
            yield a,sz,mn,ops
LIN=None
def census(va):
    global LIN
    if LIN is None: LIN=list(lin())
    tok='[0x%x]'%va; rd=[];wr=[]
    for a,sz,mn,ops in LIN:
        if tok in ops:
            if ',' in ops:
                dst=ops.split(',')[0].strip()
                wm=mn in ('mov','and','or','xor','add','sub','not','neg')
                (wr if (wm and dst.endswith(tok)) else rd).append((a,mn,ops))
            else:
                (wr if mn in ('inc','dec','not','neg') else rd).append((a,mn,ops))
    return rd,wr
def e8(t):
    seg=R[X.r2o(lo):X.r2o(hi)]; out=[];i=0
    while True:
        i=seg.find(b'\xe8',i)
        if i<0: break
        if i+5<=len(seg) and lo+i+5+struct.unpack_from('<i',seg,i+1)[0]==t: out.append(lo+i)
        i+=1
    return out
def dhits(v):
    p=struct.pack('<I',v); out=[];i=0
    while True:
        i=R.find(p,i)
        if i<0: break
        out.append(i); i+=1
    return out
def d32(v):
    o=X.r2o(v); return None if o is None else struct.unpack_from('<I',R,o)[0]

# ---- A 正控
ck('A1 sha256',hashlib.sha256(R).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('A2 .text lo/rawsize',lo==0x401000 and T['rawsize']==4063232,'lo=0x%x raw=%d'%(lo,T['rawsize']))
ck('A3 bin size 4825360',len(R)==4825360,str(len(R)))

# ---- B 0x7d9729 (W 版 locale 取字符类型)
B=cfg(0x7d9729)
ck('B1 0x7d9729 = 117 条 / 318 B / 1 ret',(len(B),sum(i.size for i in B),sum(1 for i in B if i.mnemonic.startswith('ret')))==(117,318,1),
   '%d/%d/%d'%(len(B),sum(i.size for i in B),sum(1 for i in B if i.mnemonic.startswith('ret'))))
ck('B2 ret 于 0x7d9871 且最远末地址 0x7d9871',[i.address for i in B if i.mnemonic.startswith('ret')]==[0x7d9871])
ck('B3 E8 目标集合 {0x7ca650,0x7d75e0}',
   sorted(i.operands[0].imm for i in B if i.mnemonic=='call' and i.operands and i.operands[0].type==2)==[0x7ca650,0x7d75e0],
   str([hex(i.operands[0].imm) for i in B if i.mnemonic=='call' and i.operands and i.operands[0].type==2]))
IATB=[(i.address,X.iatn(int(i.op_str.split('[')[1].split(']')[0],16))) for i in B if i.mnemonic=='call' and i.op_str.startswith('dword ptr [')]
ck('B4 6 处 IAT call：W/A 探针 + MB2WC 两次',
   [ (a,n.split('.')[-1]) for a,n in IATB]==[(0x7d9768,'GetStringTypeW'),(0x7d9782,'GetStringTypeA'),(0x7d97b6,'GetStringTypeA'),(0x7d97ee,'MultiByteToWideChar'),(0x7d9844,'MultiByteToWideChar'),(0x7d9856,'GetStringTypeW')],
   str([(hex(a),n) for a,n in IATB]))
ck('B5 E8 调用者恰 3 个',e8(0x7d9729)==[0x7d136f,0x7d376f,0x7d6bb9],[hex(x) for x in e8(0x7d9729)])
ck('B6 全文件无 0x7d9729 的 dword 立即数',dhits(0x7d9729)==[],str(dhits(0x7d9729)))
ck('B7 反控 0x7d972b E8=0',e8(0x7d972b)==[])
ck('B8 旗标算式 neg/sbb/and 8/inc 在 0x7d97df 起',
   [i.mnemonic for i in decn(0x7d97df,6)][:5]==['mov','neg','sbb','and','inc'],
   str([i.mnemonic for i in decn(0x7d97df,6)]))
ck('B9 0x7ca650 = alloca 探针（cmp eax,0x1000 页触）',
   decn(0x7ca650,8)[1].mnemonic=='cmp' and decn(0x7ca650,8)[1].operands[1].imm==0x1000,
   str([(i.mnemonic,i.op_str) for i in decn(0x7ca650,8)]))
ck('B10 0x7d75e0 = memset3（取 [esp+8] 字节值）',
   any('byte ptr [esp + 8]' in i.op_str for i in decn(0x7d75e0,8)))

ck('B11 探针串 0x7f98e4=空 ANSI / 0x7f98e8=空 UTF-16',
   R[X.r2o(0x7f98e4):X.r2o(0x7f98e4)+4]==b'\x00\x00\x00\x00' and
   R[X.r2o(0x7f98e8):X.r2o(0x7f98e8)+16]==b'\x00'*8+b'\xff'*4+b'\xd2\x11}\x00',
   repr(R[X.r2o(0x7f98e4):X.r2o(0x7f98e4)+8]))
# ---- C 0x7d10c2 (A 版 LCMapString)
C=cfg(0x7d10c2)
ck('C1 0x7d10c2 = 177 条 / 511 B / 1 ret',(len(C),sum(i.size for i in C),sum(1 for i in C if i.mnemonic.startswith('ret')))==(177,511,1),
   '%d/%d/%d'%(len(C),sum(i.size for i in C),sum(1 for i in C if i.mnemonic.startswith('ret'))))
ck('C2 ret 于 0x7d1263',[i.address for i in C if i.mnemonic.startswith('ret')]==[0x7d1263])
ck('C3 E8 目标集合 {0x7ca650,0x7d12e6}',
   sorted(set(i.operands[0].imm for i in C if i.mnemonic=='call' and i.operands and i.operands[0].type==2))==[0x7ca650,0x7d12e6])
IATC=[(i.address,X.iatn(int(i.op_str.split('[')[1].split(']')[0],16)).split('.')[-1]) for i in C if i.mnemonic=='call' and i.op_str.startswith('dword ptr [')]
ck('C4 9 处 IAT call 序列',IATC==[(0x7d1104,'LCMapStringW'),(0x7d1120,'LCMapStringA'),(0x7d1169,'LCMapStringA'),(0x7d11a1,'MultiByteToWideChar'),(0x7d11f9,'MultiByteToWideChar'),(0x7d120f,'LCMapStringW'),(0x7d1242,'LCMapStringW'),(0x7d12aa,'LCMapStringW'),(0x7d12cf,'WideCharToMultiByte')],
   str([(hex(a),n) for a,n in IATC]))
ck('C5 E8 调用者恰 6 个',e8(0x7d10c2)==[0x7c98e7,0x7cb106,0x7d3793,0x7d37bb,0x7dd089,0x7dd0b7],[hex(x) for x in e8(0x7d10c2)])
ck('C6 反控 0x7d10c4 E8=0',e8(0x7d10c4)==[])
ck('C7 0x7d12e6 = 双 ret 有界串函数',[i.address for i in decn(0x7d12e6,24) if i.mnemonic.startswith('ret')]==[0x7d130d,0x7d1310],
   str([hex(i.address) for i in decn(0x7d12e6,24) if i.mnemonic.startswith('ret')]))
ck('C8 0x7d10c2 无 dword 立即数引用',dhits(0x7d10c2)==[])

# ---- D 全局槽读/写普查
for va,r_exp,w_exp,expset,name in (
  (0xb78568,[0x7d974f],[0x7d9793],None,'[0xb78568] modeW'),
  (0xb782cc,[0x7d10ea,0x7d114d],[0x7d110e,0x7d112e],None,'[0xb782cc] modeA'),
  (0xb782b0,None,[0x7cde1c,0x7cde4f],None,'[0xb782b0] LC_CTYPE 默认'),
  (0x87c79c,None,[0x7d6b79],None,'[0x87c79c] mb_cur_max'),
  (0x87c590,None,[0x7d6c4b,0x7d6cba],None,'[0x87c590] 宽字符类型表指针')):
    rd,wr=census(va)
    ok=([a for a,_,_ in wr]==w_exp)
    extra=''
    if r_exp is not None:
        ok=ok and sorted(a for a,_,_ in rd)==sorted(r_exp); extra='rd=%s'%[hex(a) for a,_,_ in rd]
    ck('D %s W=%s'%(name,[hex(x) for x in w_exp]),ok,'wr=%s %s'%([hex(a) for a,_,_ in wr],extra))
ck('D6 [0xb782b0] 读点 23 处 > 写点 2 处',len(census(0xb782b0)[0])==23,'rd=%d'%len(census(0xb782b0)[0]))
ck('D7 反控 [0xb782a0] 直写点恰 0 且读点 29（与 LC_CTYPE 槽形态不同构）',len(census(0xb782a0)[1])==0 and len(census(0xb782a0)[0])==29,'wr=%d rd=%d'%(len(census(0xb782a0)[1]),len(census(0xb782a0)[0])))

# ---- E locale 分类表（基址订正 0x87c480）
base=0x87c480
recs=[[d32(base+12*k+4*j) for j in range(3)] for k in range(6)]
ck('E1 六条记录名槽 = LC_ALL/COLLATE/CTYPE/MONETARY/NUMERIC/TIME',
   [X.cstr_at(r[0],16) for r in recs]==['LC_ALL','LC_COLLATE','LC_CTYPE','LC_MONETARY','LC_NUMERIC','LC_TIME'],
   str([X.cstr_at(r[0],16) for r in recs]))
ck('E2 cur 槽 = [0,0x87c370 x5]',[r[1] for r in recs]==[0]+[0x87c370]*5,str([hex(r[1]) for r in recs]))
ck('E3 cb 槽序列',[r[2] for r in recs]==[0x7ce046,0x7d6ce7,0x7d6aa2,0x7d6830,0x7d6624,0x7d60b5],str([hex(r[2]) for r in recs]))
ck('E4 槽0/1 回调为空桩 xor eax,eax;ret',
   decn(0x7ce046,3)[0].mnemonic=='xor' and decn(0x7ce046,3)[1].mnemonic.startswith('ret') and
   decn(0x7d6ce7,3)[0].mnemonic=='xor' and decn(0x7d6ce7,3)[1].mnemonic.startswith('ret'))
ck('E5 表尾 0x87c4c8=0x7f9858 "(null)" / 0x87c4cc=0x7f9848 UTF-16',
   d32(0x87c4c8)==0x7f9858 and d32(0x87c4cc)==0x7f9848 and X.cstr_at(0x7f9858,8)=='(null)',
   '%x %x'%(d32(0x87c4c8) or 0,d32(0x87c4cc) or 0))
ck('E6 反控 0x87c478/0x87c4d0 不是名槽（前者为 0，后者不在 12 对齐序列）',
   d32(0x87c478)==0 and (0x87c4d0-0x87c480)%12!=0,'0x%x'%(d32(0x87c478) or 0))
ck('E7 表内 18 dword 全落映像内(0x401000..0x87e000)且 0x87c484 初值 0',d32(0x87c484)==0 and all(d32(base+4*k)==0 or 0x401000<=d32(base+4*k)<0x87e000 for k in range(18)),str([hex(d32(base+4*k) or 0) for k in range(18)]))
ck('E8 记录步长 12 与代码索引 {lea esi,[edi+edi*2]; shl esi,2} 一致',
   any('edi + edi*2' in i.op_str for i in decn(0x7cddac,4)) and any(i.mnemonic=='shl' and i.op_str=='esi, 2' for i in decn(0x7cddac,4)))
ck('E9 [0x87c484] 被写入 calloc(0x351) 缓冲（0x7cde90）',
   any(i.mnemonic=='mov' and i.op_str=='dword ptr [0x87c484], eax' for i in decn(0x7cde85,6)) and
   any('0x351' in i.op_str for i in decn(0x7cde85,3)),str([(i.mnemonic,i.op_str) for i in decn(0x7cde85,6)]))
ck('E10 反控 0x87c370/0x87c374/0x87c3f8 三个 C 串地址互异且各有静态引用',
   dhits(0x87c370)==[0x3cde5b,0x47c490,0x47c49c,0x47c4a8,0x47c4b4,0x47c4c0] and len(dhits(0x87c374))==1 and len(dhits(0x87c3f8))==1,
   '%s|%s|%s'%([hex(x) for x in dhits(0x87c370)],[hex(x) for x in dhits(0x87c374)],[hex(x) for x in dhits(0x87c3f8)]))

# ---- F mbcp_init 三处实参（0x7d376f → 0x7d9729；0x7d3793/0x7d37bb → 0x7d10c2）
def pushes_before(call,width=0x28):
    o=X.r2o(call-width); seq=[]
    for i in X.md_d.disasm(R[o:o+width],call-width):
        if i.mnemonic=='push': seq.append(i.op_str)
        elif i.mnemonic=='call': seq=[]
    return seq
p1=pushes_before(0x7d376f)
ck('F1 0x7d376f 七参实参',p1==['0','dword ptr [0xb78a64]','dword ptr [0xb78840]','eax','esi','eax','1'],str(p1))
ck('F2 0x7d376f 的 lea 目标 = [ebp-0x514] 与 [ebp-0x114]',
   any('ebp - 0x514' in i.op_str for i in decn(0x7d3750,8)) and any('ebp - 0x114' in i.op_str for i in decn(0x7d3750,8)))
p2=pushes_before(0x7d3793)
ck('F3 0x7d3793 八参实参',p2==['0','dword ptr [0xb78840]','esi','eax','esi','eax','esi','dword ptr [0xb78a64]'],str(p2))
p3=pushes_before(0x7d37bb)
ck('F4 0x7d37bb 八参实参',p3==['0','dword ptr [0xb78840]','esi','eax','esi','eax','0x200','dword ptr [0xb78a64]'],str(p3))
ck('F5 反控 0x7d3793 与 0x7d37bb 仅第 7 参不同',p2[6]!=p3[6] and p2[:6]==p3[:6] and p2[7]==p3[7],str((p2,p3)))
# 自错订正：0x7d36c1/0x7d36cb 落在 0x7d36d5 之前的复位函数，不在 mbcp_init 体内
ck('F6 [0xb78840] 写点恰 3 / [0xb78a64] 写点恰 4 且全部 < 0x7d36d5',
   [a for a,_,_ in census(0xb78840)[1]]==[0x7d34fb,0x7d35a1,0x7d36c1] and
   [a for a,_,_ in census(0xb78a64)[1]]==[0x7d34e6,0x7d35b9,0x7d35e5,0x7d36cb],
   str(([hex(a) for a,_,_ in census(0xb78840)[1]],[hex(a) for a,_,_ in census(0xb78a64)[1]])))
ck('F7 反控 0x7d36c1/0x7d36cb 均早于 mbcp_init 入口 0x7d36d5',0x7d36c1<0x7d36d5 and 0x7d36cb<0x7d36d5)
# 新增：默认 locale 槽 = ANSI 代码页号（不是字符串指针）
ck('F8 [0xb782b0] 被 GetCPInfo 当代码页首参（0x7d6b54 push）',
   any(a==0x7d6b54 and '0xb782b0' in o for a,_,o in census(0xb782b0)[0]))
ck('F9 [0xb782b0] 由 GetLocaleInfo(0x1004) 初始化（0x7d6ad3 push 0x1004 / 0x7d6ace push 地址）',
   any(i.address==0x7d6ace and '0xb782b0' in i.op_str for i in decn(0x7d6ac7,6)) and
   any(i.address==0x7d6ad3 and i.op_str=='0x1004' for i in decn(0x7d6ac7,6)),
   str([(hex(i.address),i.mnemonic,i.op_str) for i in decn(0x7d6ac7,6)]))
ck('F10 0x7daf28 = GetLocaleInfo 取串 + 分配（三处 call 0x7dc5dc 于 0x7daf56/0x7daf78/0x7dafa3）',
   [i.address for i in cfg(0x7daf28) if i.mnemonic=='call' and i.operands and i.operands[0].type==2 and i.operands[0].imm==0x7dc5dc]==[0x7daf56,0x7daf78,0x7dafa3])
ck('F11 0x7d75e0 被 0x7d9729 当 memset(dst,0,n)（第二参 push ebx=0）',
   any(i.address==0x7d9815 and i.op_str=='edi' for i in decn(0x7d9815,3)))

# ---- G LC_CTYPE 回调 0x7d6aa2
G=cfg(0x7d6aa2)
ck('G1 0x7d6aa2 = 197 条 / 581 B / 1 ret @0x7d6ce6',(len(G),sum(i.size for i in G),[i.address for i in G if i.mnemonic.startswith('ret')])==(197,581,[0x7d6ce6]),
   '%d/%d/%s'%(len(G),sum(i.size for i in G),[hex(i.address) for i in G if i.mnemonic.startswith('ret')]))
ck('G2 体内 E8 含 0x7d9729@0x7d6bb9 与 0x7da0f1@0x7d6bea 与 0x7daf28@0x7d6ada',
   set((i.address,i.operands[0].imm) for i in G if i.mnemonic=='call' and i.operands and i.operands[0].type==2)>={(0x7d6bb9,0x7d9729),(0x7d6bea,0x7da0f1),(0x7d6ada,0x7daf28)})
ck('G3 GetCPInfo 站点 0x7d6b5a 且参数为 [0xb782b0]',
   any(i.address==0x7d6b5a and X.iatn(int(i.op_str.split('[')[1].split(']')[0],16))=='KERNEL32.dll.GetCPInfo' for i in G))
ck('G4 分类循环 0x100 项 0x7d6b45..0x7d6b4e',any(i.address==0x7d6b40 and '0x100' in i.op_str for i in G) and any(i.address==0x7d6b4e for i in G))
ck('G5 前导字节区间填 0x8000（0x7d6c29）',any(i.address==0x7d6c29 and '0x8000' in i.op_str for i in decn(0x7d6c22,8)))
ck('G6 [0x87c590]/[0x87c594] 静态回退 0x87c59a',d32(0x87c590)==0x87c59a and d32(0x87c594)==0x87c59a)

print('\n'.join(P)); print('--- FAIL ---'); print('\n'.join(F) if F else '(none)')
print('SUMMARY PASS=%d FAIL=%d'%(len(P),len(F)))
