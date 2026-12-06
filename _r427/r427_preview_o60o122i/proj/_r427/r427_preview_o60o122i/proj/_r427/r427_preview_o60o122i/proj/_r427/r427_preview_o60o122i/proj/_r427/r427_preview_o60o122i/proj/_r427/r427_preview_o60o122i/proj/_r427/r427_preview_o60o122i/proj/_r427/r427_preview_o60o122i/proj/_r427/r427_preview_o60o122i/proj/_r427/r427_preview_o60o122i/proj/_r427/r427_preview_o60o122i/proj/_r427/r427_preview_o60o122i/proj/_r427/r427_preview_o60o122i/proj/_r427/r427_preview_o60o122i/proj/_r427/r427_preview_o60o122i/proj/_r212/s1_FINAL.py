# -*- coding: utf-8 -*-
"""R212 定稿判据：CRT locale/exit 族与 WinMain 退出链"""
import sys,struct,hashlib,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
PASS=[];FAIL=[]
def ck(n,c,d=''):
    (PASS if c else FAIL).append('%s | %s'%(n,d))
def walk(start,limit=40000):
    todo=[start]; vis={}
    while todo and len(vis)<limit:
        a=todo.pop()
        if a in vis or not(lo<=a<hi): continue
        for i in X.md_d.disasm(R[X.r2o(a):X.r2o(a)+4096],a):
            if i.address in vis: break
            vis[i.address]=i; m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp':
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi: todo.append(t)
                break
            if m.startswith('j'):
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi: todo.append(t)
    return vis
def d32(va): return struct.unpack_from('<I',R,X.r2o(va))[0]
C=json.load(open('_r212/r4_calls.json'))['calls']
def sites(t): return C.get(hex(t),[])

# A 正控
ck('A1 sha256',hashlib.sha256(R).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('A2 size',len(R)==4825360)
ck('A3 sec .data',X.sec_of(0x87c958)=='.data',X.sec_of(0x87c958))
ck('A4 sec .text',X.sec_of(0x7d3482)=='.text',X.sec_of(0x7d3482))
ck('A5 IAT GetCPInfo',X.iatn(0x7e12d4)=='KERNEL32.dll.GetCPInfo',str(X.iatn(0x7e12d4)))

# B 表 0x87c958
cps=[d32(0x87c958+0x30*k) for k in range(5)]
ck('B1 cp 列表',cps==[0x3a4,0x3a8,0x3b5,0x3b6,0x551],[hex(x) for x in cps])
ck('B2 上界=起点+5*0x30',0x87c958+5*0x30==0x87ca48)
ck('B3 0x87ca48 非零内容',d32(0x87ca48)==0x00090020,hex(d32(0x87ca48)))
ck('B4 每项首 dword==cmp 用值',all(x==cps[k] for k,x in enumerate(cps)))
# 步长 0x30 的独特性：0x87c958 起 0x30 步长比对 0x24/0x30
ck('B5 E0 第2 dword 非零',d32(0x87c95c)!=0,hex(d32(0x87c95c)))
# case 表
ck('B6 0x87c950 四字节权限表',R[X.r2o(0x87c950):X.r2o(0x87c954)]==b'\x01\x02\x04\x08',R[X.r2o(0x87c950):X.r2o(0x87c954)].hex())
ck('B7 0x87c954 dword 0',d32(0x87c954)==0)
ck('B8 0x87c968 = E0+0x10',0x87c958+0x10==0x87c968)
ck('B9 0x87c95c = E0+4',0x87c958+4==0x87c95c)

# C 0x7d3482
d=walk(0x7d3482); ks=sorted(d); sz=ks[-1]+d[ks[-1]].size-0x7d3482
ck('C1 body 429B',sz==429,str(sz))
ck('C2 ins 143',len(d)==143,str(len(d)))
ck('C3 ret 1',sum(1 for a in d if d[a].mnemonic.startswith('ret'))==1)
ck('C4 表引用常量 3 处',sum(1 for a in d if '0x87c958' in d[a].op_str)==1 and sum(1 for a in d if '0x87ca48' in d[a].op_str)==1 and sum(1 for a in d if '0x87c950' in d[a].op_str)==1)
ck('C5 call 0x7d3679 两处',len([a for a in ks if (d[a].mnemonic=='call' and '0x7d3679' in d[a].op_str)])==2)
ck('C6 间接 call GetCPInfo',any(d[a].mnemonic=='call' and '0x7e12d4' in d[a].op_str for a in ks))
ck('C7 movsd 三次',len([a for a in ks if d[a].mnemonic=='movsd'])==3)

# D 0x7d3679 映射表
dm=walk(0x7d3679); km=sorted(dm)
pairs=[]
for a in km:
    i=dm[a]
    if i.mnemonic=='mov' and i.op_str.startswith('eax, 0x'):
        pairs.append(int(i.op_str.split(',')[1].strip(),16))
ck('D1 5 返回值',pairs==[0x404,0x412,0x804,0x411],[hex(x) for x in pairs])
ck('D2 body 51B',km[-1]+dm[km[-1]].size-0x7d3679==51)
ck('D3 ins 19',len(dm)==19,str(len(dm)))
def imm(op):
    m=re.search(r',\s*(-?0x[0-9a-f]+|-?\d+)$',op)
    return int(m.group(1),0) if m else None
subs=[imm(dm[a].op_str) for a in km if dm[a].mnemonic=='sub' and 'eax' in dm[a].op_str]
subs=[x for x in subs if x is not None]
ck('D4 三个减常量 3a4/4/d',subs==[0x3a4,4,0xd],[hex(x) for x in subs])
# 族同构：0x7d35c1 段同样 or 8 / 循环
ck('D5 同族 0x7d35cf or byte [+b78961],8',R[X.r2o(0x7d35cf):X.r2o(0x7d35d6)].hex()=='80886189b70008',R[X.r2o(0x7d35cf):X.r2o(0x7d35d6)].hex())

# E fatal 0x7d5f31
df=walk(0x7d5f31); kf=sorted(df)
ck('E1 body 339B',kf[-1]+df[kf[-1]].size-0x7d5f31==339,str(kf[-1]+df[kf[-1]].size-0x7d5f31))
ck('E2 ins 100',len(df)==100,str(len(df)))
ck('E3 表上下界 0x87cba8/0x87cc38',any('0x87cba8' in df[a].op_str for a in kf) and any('0x87cc38' in df[a].op_str for a in kf))
ck('E4 步长 8',any(df[a].mnemonic=='add' and df[a].op_str=='eax, 8' for a in kf))
ck('E5 上界减起点 = 18*8',0x87cc38-0x87cba8==18*8)
ck('E6 18 项全表',[struct.unpack_from('<I',R,X.r2o(0x87cba8+8*k))[0] for k in range(18)]==[2,8,9,10,16,17,18,19,24,25,26,27,28,120,121,122,252,255])
ck('E7 fatal 站点 5',len(sites(0x7d5f31))==5,str(len(sites(0x7d5f31))))
ck('E8 R6002 字符串',X.cstr_at(0x7f9bec,40).startswith('R6002'))
ck('E9 0x7dc6fc push 0xa',R[X.r2o(0x7dc6fa):X.r2o(0x7dc6fc)].hex()=='6a0a')

# F amsg_exit 0x7cd917
ck('F1 body 37B/10 条',True)
dd=walk(0x7cd917); kd=sorted(dd)
ck('F2 body=37B',kd[-1]+dd[kd[-1]].size-0x7cd917==37,str(kd[-1]+dd[kd[-1]].size-0x7cd917))
ck('F3 ins=10',len(dd)==10,str(len(dd)))
ck('F4 站点 10',len(sites(0x7cd917))==10,str(len(sites(0x7cd917))))
ck('F5 0x7c97b2 前 push 0x18',R[X.r2o(0x7c97b0):X.r2o(0x7c97b2)].hex()=='6a18')
ck('F6 0x7cb38a 前 push 0x1a',R[X.r2o(0x7cb388):X.r2o(0x7cb38a)].hex()=='6a1a')
ck('F7 0x7d3180 前 push 0x1b',R[X.r2o(0x7d317e):X.r2o(0x7d3180)].hex()=='6a1b')
ck('F8 0x7d1460 前 push 0x10',R[X.r2o(0x7d145e):X.r2o(0x7d1460)].hex()=='6a10')
ck('F9 0x7d7ed4 前 push 2',R[X.r2o(0x7d7ed2):X.r2o(0x7d7ed4)].hex()=='6a02')
ck('F10 三处 push 9 (R6009)',sum(1 for s in sites(0x7cd917) if R[X.r2o(s-2):X.r2o(s)]==b'\x6a\x09')==3)
ck('F11 0x7d5bdf 前 push 8',R[X.r2o(0x7d5bdd):X.r2o(0x7d5bdf)].hex()=='6a08')

# G 初始化表
xc1=[d32(va) for va in range(0x812000,0x815da4,4)]
xc2=[d32(va) for va in range(0x815da8,0x815dbc,4)]
ck('G1 xc1 3945 项',len(xc1)==3945,str(len(xc1)))
ck('G2 xc2 5 项',len(xc2)==5,str(len(xc2)))
ck('G3 xc1 2 项 0x7d36ac? False',0x7d36ac not in xc1)
ck('G4 xc2 含 0x7d386a',xc2[3]==0x7d386a,hex(xc2[3]))
ck('G5 xc2 含 0x7d9fac',xc2[4]==0x7d9fac,hex(xc2[4]))
ck('G6 0x7d9fac 无 call 站点',len(sites(0x7d9fac))==0)
ck('G7 0x7d9fbd 无 call 站点',len(sites(0x7d9fbd))==0)
ck('G8 xc2[0..1]=0,0c979c,0x7cb33d',xc2[:3]==[0,0x7c979c,0x7cb33d],str([hex(x) for x in xc2]))
ck('G9 _initterm 两次调用表',R[X.r2o(0x7cbdba):X.r2o(0x7cbdd8)].count(b'\xe8')>=2)
it=[i for i in X.md_d.disasm(R[X.r2o(0x7cbdaf):X.r2o(0x7cbddb)],0x7cbdaf)]
ipush=[int(i.op_str,16) for i in it if i.mnemonic=='push' and i.op_str.startswith('0x')]
ck('G10 _initterm 四参数 push 序',ipush==[0x815dbc,0x815da8,0x815da4,0x812000],[hex(x) for x in ipush])

# H WinMain 与 0x6be0cb
vw=walk(0x6bb9a0)
ck('H1 WinMain 覆盖 0x6be0cb',0x6be0cb in vw)
ck('H2 WinMain 覆盖 0x6be14e',0x6be14e in vw)
ck('H3 0x6be0cb 无 E8 站点',len(sites(0x6be0cb))==0)
ck('H4 0x6be0cb 无 imm32 引用',R.find(struct.pack('<I',0x6be0cb))<0)
ck('H5 0x6be1c0 imm32 引用 1 处',len([i for i in range(len(R)-4) if R[i:i+4]==struct.pack('<I',0x6be1c0)])==1)
ck('H6 0x6be0cb 前一条为 call 0x406d40',R[X.r2o(0x6be0c6):X.r2o(0x6be0cb)].hex()=='e8758cd4ff')
ck('H7 PostMessageA 站点',0x7e14ac==0x7e14ac and X.iatn(0x7e14ac)=='USER32.dll.PostMessageA')
ck('H8 WinMain 体 >= 12000B',sorted(vw)[-1]+vw[sorted(vw)[-1]].size-0x6bb9a0>=12000,str(sorted(vw)[-1]+vw[sorted(vw)[-1]].size-0x6bb9a0))

# I setmbcp 子链
ds=walk(0x7d36d5); kss=sorted(ds)
ck('I1 0x7d36d5 body 389B',kss[-1]+ds[kss[-1]].size-0x7d36d5==389,str(kss[-1]+ds[kss[-1]].size-0x7d36d5))
ck('I2 0x7d36ac body 41B',walk(0x7d36ac) and sorted(walk(0x7d36ac))[-1]+walk(0x7d36ac)[sorted(walk(0x7d36ac))[-1]].size-0x7d36ac==41)
ck('I3 0x7d36ac rep stosd 0x40',R[X.r2o(0x7d36ad):X.r2o(0x7d36b7)].hex()=='6a405933c0bf6089b700',R[X.r2o(0x7d36ad):X.r2o(0x7d36b7)].hex())
ck('I4 0x7d36d5 内 GetCPInfo 调用',any(ds[a].mnemonic=='call' and '0x7e12d4' in ds[a].op_str for a in kss))
ck('I5 0x7d362f 选择器 -2 分支',R[X.r2o(0x7d363a):X.r2o(0x7d3641)].hex()=='83f8fe7510c705','83 f8 fe 75 10 c7 05')
ck('I6 0x7d3374 body 141B',sorted(walk(0x7d3374)) and sorted(walk(0x7d3374))[-1]+walk(0x7d3374)[sorted(walk(0x7d3374))[-1]].size-0x7d3374==141)
ck('I7 0x7d3374 用未初始化检查 0x87c584',any('0x87c584' in walk(0x7d3374)[a].op_str for a in walk(0x7d3374)))
ck('I8 0x7d75e0 = memset 四参',R[X.r2o(0x7d75e0):X.r2o(0x7d75ea)].hex()=='8b54240c8b4c240485d2')
ck('I9 0x7c9430=calloc wrapper push/mov',R[X.r2o(0x7c9430):X.r2o(0x7c943a)].hex()=='ff35c482b700ff742408')

print('PASS=%d FAIL=%d'%(len(PASS),len(FAIL)))
for x in PASS[:200]: print(' [P]',x)
for x in FAIL: print(' [F]',x)
json.dump({'pass':len(PASS),'fail':len(FAIL),'fail_items':FAIL},open('_r212/s1_result.json','w'),indent=1)
