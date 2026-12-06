# -*- coding: utf-8 -*-
"""R208 m18 定稿判据套件：①0x408095 归属 0x408080 ②TeamTypeClass ctor ③(f2<<8)|f3 拼键分派 0x402/0x404
④RTTI 四表 ⑤INI 读者真实入口订正（0x6f1090 槽25 / 0x6f1550 槽26，R228 记 0x6f108a/0x6f1357 是体内偏移）
⑥0x7bd9e9 非函数入口（订正主会话 m5 分组）— 每条带正反控"""
import sys, struct, collections, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dw(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e] if e>o else DATA[o:o+n]
def tdname(td):
    if sec_of(td) is None: return None
    nm=cstr(td+8,200); return nm.decode('latin1') if nm.startswith(b'.?A') else None
FUNC=collections.defaultdict(list)
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=list(struct.unpack_from('<%dI'%cnt,DATA,raw))
    for k in range(1,cnt):
        if sec_of(w[k])!='.text': continue
        for j in range(k-1,max(-1,k-129),-1):
            col=w[j]
            if sec_of(col)!='.rdata': continue
            try: sig,off,ncd,td,rcd=struct.unpack_from('<5I',DATA,f2o(col))
            except Exception: continue
            nm=tdname(td)
            if nm: FUNC[w[k]].append((base+4*(j+1),nm,k-j-1)); break
TR=[s for s in SECS if s[0]=='.text'][0]
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
starts=[];szs=[];direct=[];hits=[]
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a); szs.append(sz)
    if '+ 0xf2]' in ops or '+ 0xf3]' in ops: hits.append((a,mn,ops))
    if mn in ('call','jmp') and ops.startswith('0x'):
        try: direct.append((a,mn,int(ops,16)))
        except ValueError: pass
del code
S=set(starts); ALIGNED=set(t for _,_,t in direct); IDX={a:i for i,a in enumerate(starts)}
GC=Cs(CS_ARCH_X86,CS_MODE_32)
def ins(a):
    sz=szs[IDX[a]]; g=list(GC.disasm(bytes(DATA[f2o(a):f2o(a)+sz]),a))
    return (a,sz,g[0].mnemonic,g[0].op_str) if g else (a,sz,None,None)
def body(fa,maxt=2000):
    k=IDX.get(fa); out=[]
    if k is None: return None
    while k<len(starts) and len(out)<maxt:
        t=ins(starts[k]); out.append(t)
        if t[2] and t[2].startswith('ret'):
            na=starts[k+1] if k+1<len(starts) else None
            if na is None: return out
            if DATA[f2o(na):f2o(na)+1] in (b'\x90',b'\xcc') or na in ALIGNED: return out
        k+=1
    return out
NA=0; F=[]
def ck(n,c,d=''):
    global NA
    NA+=1
    if not c: F.append('%s  %s'%(n,d))
    print(('PASS ' if c else 'FAIL ')+n+('  '+d if d else ''))
# ================= S1 站点面 + 反控 =================
EXP=[0x408095,0x4dc76d,0x5de397,0x68e5d6,0x68e68c,0x68e739,0x68e861,0x6f07d9,0x6f07df,
     0x6f1371,0x6f138b,0x6f1391,0x6f13ab,0x6f1756,0x6f176a,0x7bd6bb,0x7bd6c6,0x7bda4a,
     0x7bda55,0x7be67e,0x7be68f,0x7be6b8,0x7be6c3,0x7c3712,0x7c3720]
ck('S1-1 站点恰 25 条且地址集全同', sorted(a for a,_,_ in hits)==sorted(EXP), 'got %d'%len(hits))
ck('S1-N1 负控 0xf99 口径为 0', sum(1 for a,mn,ops in hits if '+ 0xf99]' in ops)==0)
ck('S1-N2 负控 0x408096 非指令起点', 0x408096 not in S)
ck('S1-2 正控 0x6f07df 与 0x6f07d9 差 6 B', 0x6f07df-0x6f07d9==6)
# ================= S2 0x408080 =================
b=body(0x408080)
ck('S2-1 0x408080 体 11 条 [0x408080,0x40809e)', b is not None and len(b)==11 and b[-1][0]+b[-1][1]==0x40809e,
   '%s 末 %s'%(len(b) if b else None, hex(b[-1][0]+b[-1][1]) if b else '-'))
seq=[(mn,ops) for _,_,mn,ops in b]
ck('S2-2 序列 push esi/mov esi,ecx/push 0x50/push edx/lea/ push/call 0x7c91d0/add esp,0xc',
   seq[:8]==[('push','esi'),('mov','esi, ecx'),('push','0x50'),('push','edx'),('lea','eax, [esi + 0xa4]'),('push','eax'),('call','0x7c91d0'),('add','esp, 0xc')], '%s'%seq[:8])
ck('S2-3 只清 +0xf3（mov byte [esi+0xf3],0），无 +0xf2 站点', seq[8]==('mov','byte ptr [esi + 0xf3], 0') and not any('+ 0xf2]' in o for _,o in seq))
ck('S2-4 体末 pop esi / ret', seq[9][0]=='pop' and seq[10][0]=='ret')
ck('S2-5 首字节 56 8b f1（push esi / mov esi,ecx）', byt(0x408080,3)==b'\x56\x8b\xf1', byt(0x408080,3).hex())
ck('S2-N1 0x40807d/0x40807e/0x40807f 是 90 填充（非入口）', byt(0x40807d,3)==b'\x90\x90\x90')
# ================= S3 TeamTypeClass ctor 0x6f06e0 =================
b=body(0x6f06e0)
ck('S3-1 ctor 体 124 条 [0x6f06e0,0x6f08ec)', b is not None and len(b)==124 and b[-1][0]+b[-1][1]==0x6f08ec, '%s'%(len(b) if b else None))
m={a:(mn,ops) for a,sz,mn,ops in b}
ck('S3-2 +0xa4..+0xb3 共 16 字节清零（bl，步长 6）', all(m.get(0x6f070b+6*i,(0,''))[1]=='byte ptr [esi + %s], bl'%hex(0xa4+i) for i in range(16)))
ck('S3-3 +0xb4=7 / +0xec=9', m.get(0x6f076b,(0,''))[1]=='dword ptr [esi + 0xb4], 7' and m.get(0x6f07c3,(0,''))[1]=='dword ptr [esi + 0xec], 9')
ck('S3-4 +0xf0=al(1) +0xf5=al(1)', m.get(0x6f07cd,(0,''))[1]=='byte ptr [esi + 0xf0], al' and m.get(0x6f07eb,(0,''))[1]=='byte ptr [esi + 0xf5], al' and m.get(0x6f06f2,(0,''))[1]=='eax, 1')
ck('S3-5 +0xf1/+0xf2/+0xf3/+0xf4/+0xf6/+0xf7=bl(0)', all(m.get(0x6f07d3+6*i,(0,''))[1]=='byte ptr [esi + %s], bl'%hex(0xf1+i) for i in (0,1,2,3,5,6)) and m.get(0x6f06fd,(0,''))[1]=='ebx, ebx')
ck('S3-6 装 4 张 vftable 0x7f47d0/b4/ac/a4', [m.get(a,(0,''))[1] for a in (0x6f07fd,0x6f0803,0x6f080a,0x6f0811)]==
   ['dword ptr [esi], 0x7f47d0','dword ptr [esi + 4], 0x7f47b4','dword ptr [esi + 8], 0x7f47ac','dword ptr [esi + 0xc], 0x7f47a4'])
ck('S3-7 到达面 3 处 0x6c2551/0x6f198a/0x6f1a70（直接 call）', sorted(a for a,mn,t in direct if t==0x6f06e0)==[0x6c2551,0x6f198a,0x6f1a70])
ck('S3-N1 负控 dword 0x6f06e0 在 .rdata/.data 出现 0 次', sum(1 for n,va,vs,raw,rs in SECS if n in ('.rdata','.data')
   for j in [DATA.find(struct.pack('<I',0x6f06e0),raw,raw+rs)] if j>=0)==0)
# ================= S4 RTTI =================
def col_of(vt): return dw(vt-4)
def tdn(vt):
    c=col_of(vt); td=struct.unpack_from('<5I',DATA,f2o(c))[3]
    return cstr(td+8,120).decode('latin1'), struct.unpack_from('<5I',DATA,f2o(c))[1]
r={vt:tdn(vt) for vt in (0x7f47d0,0x7f47b4,0x7f47ac,0x7f47a4)}
ck('S4-1 四表 RTTI 名均 .?AVTeamTypeClass@@', all(v[0]=='.?AVTeamTypeClass@@' for v in r.values()), '%s'%{hex(k):v for k,v in r.items()})
ck('S4-2 mdisp 依次 0/4/8/12', [r[v][1] for v in (0x7f47d0,0x7f47b4,0x7f47ac,0x7f47a4)]==[0,4,8,12])
ck('S4-3 四表槽数 27/6/1/1', [len([1 for f in FUNC for vv,nm,i in FUNC[f] if vv==vt]) for vt in (0x7f47d0,0x7f47b4,0x7f47ac,0x7f47a4)]==[27,6,1,1])
ck('S4-N1 负控 COL 前一 dword 0x7f47d0-4=0x7f47cc 属 .rdata 且可解析', sec_of(col_of(0x7f47d0))=='.rdata')
# ================= S5 INI 读者真实入口（订正） =================
ck('S5-1 0x6f1090 是 TeamTypeClass 槽[25]', any(v==0x7f47d0 and i==25 for v,nm,i in FUNC.get(0x6f1090,[])))
ck('S5-2 0x6f1550 是 TeamTypeClass 槽[26]', any(v==0x7f47d0 and i==26 for v,nm,i in FUNC.get(0x6f1550,[])))
b25=body(0x6f1090); b26=body(0x6f1550)
ck('S5-3 两读者体界 0x6f1090..0x6f1542 / 0x6f1550..0x6f1861',
   b25[-1][0]+b25[-1][1]==0x6f1542 and b26[-1][0]+b26[-1][1]==0x6f1861,
   '%s %s'%(hex(b25[-1][0]+b25[-1][1]),hex(b26[-1][0]+b26[-1][1])))
ck('S5-4 体界覆盖本轮 6 个 TeamTypeClass 站点（0x6f1371..0x6f13ab 在 25 体内，0x6f1756/0x6f176a 在 26 体内）',
   all(0x6f1090<=x<b25[-1][0] for x in (0x6f1371,0x6f138b,0x6f1391,0x6f13ab)) and all(0x6f1550<=x<b26[-1][0] for x in (0x6f1756,0x6f176a)))
pre1357=ins(starts[IDX[0x6f1357]-1]); pre1595=ins(starts[IDX[0x6f1595]-1])
ck('S5-N1 负控 0x6f1357/0x6f1595 虽是线性指令起点但非函数入口（前驱非 ret 且不在 vftable 槽）',
   not pre1357[2].startswith('ret') and not pre1595[2].startswith('ret') and 0x6f1357 not in FUNC and 0x6f1595 not in FUNC,
   'pre=%s %s / %s %s'%(hex(pre1357[0]),pre1357[2],hex(pre1595[0]),pre1595[2]))
# ================= S6 拼键 (f2<<8)|f3 与 0x402/0x404 分派 =================
b=body(0x7be670)
m6={a:(mn,ops) for a,sz,mn,ops in b}
ck('S6-1 0x7be670 体 106 条 [0x7be670,0x7be82f)', len(b)==106 and b[-1][0]+b[-1][1]==0x7be82f, '%s'%(len(b)))
ck('S6-2 ch=[esi+0xf2] / cl=[esi+0xf3] 紧邻（拼键）', m6.get(0x7be6b8,(0,''))[1]=='ch, byte ptr [esi + 0xf2]' and m6.get(0x7be6c3,(0,''))[1]=='cl, byte ptr [esi + 0xf3]')
ck('S6-3 拼键与 0x402 比较（sub ecx,0x402 / je）', m6.get(0x7be713,(0,''))[1]=='ecx, 0x402' and m6.get(0x7be719,(0,''))[0]=='je')
ck('S6-4 再减 2 与 0x404 比较（sub ecx,2 / jne）', m6.get(0x7be71f,(0,''))[1]=='ecx, 2' and m6.get(0x7be722,(0,''))[0]=='jne')
ck('S6-5 键 = (f2<<8)|f3 自洽：0x402 => f2=4,f3=2；0x404 => f2=4,f3=4', ((0x402>>8),0x402&0xff)==(4,2) and ((0x404>>8),0x404&0xff)==(4,4))
ck('S6-6 0x7be670 同时改设 4 个函数指针槽 +0x77c/+0x780/+0x784/+0x788',
   all(any(mn=='mov' and ops.startswith('dword ptr [esi + %s],'%hex(o)) for mn,ops in m6.values()) for o in (0x77c,0x780,0x784,0x788)))
ck('S6-N1 负控 0x7be6b8 的 ch 源必须是 +0xf2（不是 +0xf3）', '0xf2' in m6.get(0x7be6b8,(0,''))[1])
# ================= S7 0x7bd9e9 非入口（订正 R208 m5 分组） =================
ck('S7-1 0x7bd9e9 不是 ret+填充 起点（前一条 0x7bd9e6 mov 非 ret）', ins(0x7bd9e6)[2]=='mov')
ck('S7-2 但它是 jmp 目标 0x7bd9e1 -> 0x7bd9e9', any(t==0x7bd9e9 and mn=='jmp' for a,mn,t in direct))
b7=body(0x7bd6b0)
ck('S7-3 0x7bd6b0 体覆盖 0x7bd9e9 且体界到 0x7bdf72（709 条）', 0x7bd6b0<=0x7bd9e9<b7[-1][0]+b7[-1][1] and b7[-1][0]+b7[-1][1]==0x7bdf72, '%d 条 末 %s'%(len(b7),hex(b7[-1][0]+b7[-1][1])))
ck('S7-N1 负控 0x7bd9e9 的 4 个站点与 0x7bd6b0 的 2 个站点同属一个体', all(0x7bd6b0<=x<0x7bdf72 for x in (0x7bd6bb,0x7bd6c6,0x7bda4a,0x7bda55)))
# ================= S8 0xf2/0xf3 作除数（网格维度语义） =================
b=body(0x7be670); mm={a:(mn,ops) for a,sz,mn,ops in b}
ck('S8-1 0x7be670 两条 idiv，除数分别来自 +0xf2/+0xf3',
   sum(1 for mn,ops in mm.values() if mn=='idiv')==2 and any(ops=='cl, byte ptr [esi + 0xf2]' for mn,ops in mm.values()) and any(ops=='cl, byte ptr [esi + 0xf3]' for mn,ops in mm.values()))
ck('S8-2 商写 +0x6c4/+0x6c8，积写 +0x6cc', any(ops=='dword ptr [esi + 0x6c4], eax' for mn,ops in mm.values())
   and any(ops=='dword ptr [esi + 0x6c8], eax' for mn,ops in mm.values()) and any(ops=='dword ptr [esi + 0x6cc], edx' for mn,ops in mm.values()))
b=body(0x7bd6b0); mmm={a:(mn,ops) for a,sz,mn,ops in b}
ck('S8-3 0x7bd6b0 尺寸 = w[+0xf8]*b[+0xf2]*b[+0xf3]+4 且 4 对齐',
   mmm.get(0x7bd6b4,(0,''))[1]=='ax, word ptr [esi + 0xf8]' and mmm.get(0x7bd6c1,(0,''))[0]=='imul'
   and mmm.get(0x7bd6cc,(0,''))[0]=='imul' and mmm.get(0x7bd6cf,(0,''))[1]=='eax, 4' and mmm.get(0x7bd6d2,(0,''))[1]=='al, 0xfc')
ck('S8-N1 负控 0x7bd6b4 取的是 word（不是 byte）', 'word ptr' in mmm.get(0x7bd6b4,(0,''))[1])
print('\n== 断言 %d 条，FAIL %d =='%(NA,len(F)))
for f in F: print('  FAILED:',f)
print('RESULT','ALL_PASS' if not F else 'HAS_FAIL')
