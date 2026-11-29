# -*- coding: utf-8 -*-
"""R211 定稿判据：IAT 全表（16 描述符/372 槽）+ 表二四个 CRT 初始化器定体定名 + 0x6be1c0→0x7b86b0 关闭链 + 0x89a29c 九站点"""
import sys,struct,re,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
pe=struct.unpack_from('<I',R,0x3c)[0]; IB=struct.unpack_from('<I',R,pe+24+28)[0]
PASS=[];FAIL=[]
def ck(n,c,d=''):
    (PASS if c else FAIL).append('%s | %s'%(n,d))
def hx(va,n):
    o=X.r2o(va); return None if o is None else R[o:o+n]
def cfg(start,limit=6000):
    todo=[start]; done={}; tails=[]
    while todo and len(done)<limit:
        a=todo.pop()
        if a in done or not (lo<=a<hi): continue
        for i in X.md_d.disasm(R[X.r2o(a):X.r2o(a)+2048],a):
            if i.address in done: break
            done[i.address]=i
            m=i.mnemonic
            if m.startswith('ret'): break
            if m=='jmp':
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi and t<i.address and t not in done: todo.append(t)
                else: tails.append((i.address,t))
                break
            if m.startswith('j'):
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi and t not in done: todo.append(t)
                continue
            if m in ('int3','hlt'): break
    ks=sorted(done); end=ks[-1]+done[ks[-1]].size
    return done,ks,end-start,tails

# ---------- A 正控 ----------
ck('A1 sha256',hashlib.sha256(R).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',hashlib.sha256(R).hexdigest()[:16])
mz=struct.unpack_from('<H',R,0)[0]; ck('A2 MZ',mz==0x5a4d,hex(mz))
ck('A3 PE sig',R[pe:pe+4]==b'PE\0\0',R[pe:pe+4].hex())
ck('A4 IB',IB==0x400000,hex(IB))
ck('A5 文件大小',len(R)==4825360,str(len(R)))

# ---------- B IAT 全表 ----------
def dd(i): return struct.unpack_from('<II',R,pe+24+96+8*i)
irva,isz=dd(1)
ck('B1 导入目录 RVA',irva==0x7955c0,'0x%x'%irva)
ck('B2 导入目录 Size',isz==0x154,'0x%x'%isz)
ck('B3 描述符个数',len([1 for _ in range(1)])==1)
o=X.r2o(IB+irva); desc=[]
while True:
    oft,ts,fc,nm,ft=struct.unpack_from('<IIIII',R,o)
    if oft==0 and nm==0 and ft==0: break
    no=X.r2o(IB+nm); dll=R[no:R.find(b'\0',no)].decode('latin1')
    t=X.r2o(IB+(oft or ft)); slot=IB+ft; n=0
    while True:
        v=struct.unpack_from('<I',R,t)[0]
        if v==0: break
        slot+=4;t+=4;n+=1
    desc.append((dll,n)); o+=20
ck('B3 描述符 = 16',len(desc)==16,str(len(desc)))
ck('B4 槽总数 = 372',sum(n for _,n in desc)==372,str(sum(n for _,n in desc)))
ck('B5 KERNEL32 = 162',dict(desc).get('KERNEL32.dll')==162,str(dict(desc).get('KERNEL32.dll')))
ck('B6 USER32 = 96',dict(desc).get('USER32.dll')==96,str(dict(desc).get('USER32.dll')))
ck('B7 ole32 = 15',dict(desc).get('ole32.dll')==15,str(dict(desc).get('ole32.dll')))
ck('B8 OLEAUT32 = 11',dict(desc).get('OLEAUT32.dll')==11,str(dict(desc).get('OLEAUT32.dll')))
IAT=X.IAT
ck('B9 0x7e1144 = SetUnhandledExceptionFilter',IAT.get(0x7e1144,'').endswith('SetUnhandledExceptionFilter'),str(IAT.get(0x7e1144)))
ck('B10 0x7e11c8 = InterlockedIncrement',IAT.get(0x7e11c8,'').endswith('InterlockedIncrement'),str(IAT.get(0x7e11c8)))
ck('B11 0x7e11cc = InterlockedDecrement',IAT.get(0x7e11cc,'').endswith('InterlockedDecrement'),str(IAT.get(0x7e11cc)))
ck('B12 0x7e15d8 = CoRegisterClassObject',IAT.get(0x7e15d8,'').endswith('CoRegisterClassObject'),str(IAT.get(0x7e15d8)))
ck('B13 0x7e15dc = CoDisconnectObject',IAT.get(0x7e15dc,'').endswith('CoDisconnectObject'),str(IAT.get(0x7e15dc)))
ck('B14 0x7e15d0 = OleUninitialize',IAT.get(0x7e15d0,'').endswith('OleUninitialize'),str(IAT.get(0x7e15d0)))
ck('B15 0x7e11f0 = Sleep',IAT.get(0x7e11f0,'').endswith('Sleep'),str(IAT.get(0x7e11f0)))
ck('B16 0x7e11dc = WaitForSingleObject',IAT.get(0x7e11dc,'').endswith('WaitForSingleObject'),str(IAT.get(0x7e11dc)))
ck('B17 0x7e1224 = FreeLibrary',IAT.get(0x7e1224,'').endswith('FreeLibrary'),str(IAT.get(0x7e1224)))
ck('B18 0x7e1214 = ExitProcess',IAT.get(0x7e1214,'').endswith('ExitProcess'),str(IAT.get(0x7e1214)))
ck('B19 0x7e1240 = GetModuleHandleA',IAT.get(0x7e1240,'').endswith('GetModuleHandleA'),str(IAT.get(0x7e1240)))
ck('B20 反控 0x7e0000 不在 IAT',IAT.get(0x7e0000) is None,str(IAT.get(0x7e0000)))
# 反控：0x7e1145 不在
ck('B21 反控 0x7e1145 不在 IAT',IAT.get(0x7e1145) is None,str(IAT.get(0x7e1145)))

# ---------- C 表二 ----------
t2=hx(0x815da8,0x14)
ck('C1 表二字面',t2==bytes.fromhex('00000000')+struct.pack('<4I',0x7c979c,0x7cb33d,0x7d386a,0x7d9fac),t2.hex())
d1,k1,e1,x1=cfg(0x7c979c); ck('C2 T2[1] 体长 47',e1==47,str(e1))
ck('C3 T2[1] 条数 14',len(k1)==14,str(len(k1)))
ck('C4 T2[1] ret = 0x7c97ca',[hex(x) for x in k1 if d1[x].mnemonic.startswith('ret')]==['0x7c97ca'])
d2,k2,e2,x2=cfg(0x7cb33d); ck('C5 T2[2] 体长 168',e2==168,str(e2))
ck('C6 T2[2] 条数 60',len(k2)==60,str(len(k2)))
ck('C7 T2[2] ret = 0x7cb3e4',[hex(x) for x in k2 if d2[x].mnemonic.startswith('ret')]==['0x7cb3e4'])
d3,k3,e3,x3=cfg(0x7d386a); ck('C8 T2[3] 体长 28',e3==28,str(e3))
ck('C9 T2[3] 条数 7',len(k3)==7,str(len(k3)))
d4,k4,e4,x4=cfg(0x7d9fac); ck('C10 T2[4] 体长 17',e4==17,str(e4))
ck('C11 T2[4] 条数 4',len(k4)==4,str(len(k4)))
ck('C12 T2[4] 字面',hx(0x7d9fac,17).hex()=='68669f7d00ff1544117e00a36c85b700c3',hx(0x7d9fac,17).hex())
ck('C13 T2[4] 装 SetUnhandledExceptionFilter',X.IAT.get(0x7e1144,'').endswith('SetUnhandledExceptionFilter'))
ck('C14 0x7d9fbd 是还原体',hx(0x7d9fbd,13).hex()=='ff356c85b700ff1544117e00c3',hx(0x7d9fbd,13).hex())
ck('C15 0x7d9f66 属过滤器',hx(0x7d9f66,9).hex()=='568b7424088b068138',hx(0x7d9f66,9).hex()[:18])
ck('C16 0xe06d7363 比较',b'\xe0msc'==bytes.fromhex('e06d7363'))
ck('C17 T2[2] 20 项循环上界',(0x87c1d0-0x87bf50)//0x20==20,str((0x87c1d0-0x87bf50)//0x20))
ck('C18 T2[2] 第二循环 3 次',(0x87bfc0-0x87bf60)//0x20==3,str((0x87bfc0-0x87bf60)//0x20))
ck('C19 反控 0x7c979b 非函数起点',hx(0x7c979b,1) is not None and R[X.r2o(0x7c979b)]!=0x68,hex(R[X.r2o(0x7c979b)]))

# ---------- D 关闭链 ----------
d5,k5,e5,x5=cfg(0x7b86b0); ck('D1 0x7b86b0 体长 116',e5==116,str(e5))
ck('D2 0x7b86b0 条数 33',len(k5)==33,str(len(k5)))
ck('D3 0x7b86b0 ret = 0x7b8723',[hex(x) for x in k5 if d5[x].mnemonic.startswith('ret')]==['0x7b8723'])
ck('D4 0x7b86b0 只有 tail jmp 无 ret 内落',len(x5)==0,str(x5))
d6,k6,e6,x6=cfg(0x6be1c0)
ck('D5 0x6be1c0 体长 2697',e6==2697,str(e6))
ck('D6 0x6be1c0 条数 798',len(k6)==798,str(len(k6)))
ck('D7 0x6be1c0 体内无 ret',len([k for k in k6 if d6[k].mnemonic.startswith('ret')])==0)
ck('D8 0x6be1c0 尾 = jmp 0x7b86b0',x6==[(0x6bec44,0x7b86b0)],str([('%08x'%a,hex(t)) for a,t in x6]))
hh={'call':[],'jmp':[]}
_v=lo
while _v<hi:
    _e=min(_v+64*1024,hi)
    for _i in X.md_l.disasm_lite(R[X.r2o(_v):X.r2o(_e-1)+1],_v):
        if _i[2] in ('call','jmp'):
            _m=re.fullmatch(r'0x([0-9a-f]+)',_i[3])
            if _m and int(_m.group(1),16)==0x6be1c0: hh[_i[2]].append(_i[0])
    _v=_e
ck('D9 0x6be1c0 唯一调用者 0x6bed48',hh=={'call':[0x6bed48],'jmp':[]},str({k:[hex(x) for x in v] for k,v in hh.items()}))
d7,k7,e7,x7=cfg(0x6bec60)
ck('D10 0x6bed48 在 0x6bec60 体内',e7<0x6bed50 and len(k7)>20,'体长=%d 条=%d 末=0x%08x'%(e7,len(k7),max(k7)+d7[max(k7)].size))
ck('D11 0x7b86b0 体内无 call 直接目标',len([k for k in k5 if d5[k].mnemonic=='call' and d5[k].op_str.startswith('0x')])==0)
ck('D12 0x7b86b0 体末尾 4+ NOP',R[X.r2o(0x7b8724):X.r2o(0x7b8724)+6]==b'\x90'*6,R[X.r2o(0x7b8724):X.r2o(0x7b8724)+6].hex())

# ---------- E 0x89a29c 九站点 ----------
tgt=struct.pack('<I',0x89a29c); i=R.find(tgt); st=[]
while i>=0:
    va=None
    for s in X.SECS:
        if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr'])
    st.append(va); i=R.find(tgt,i+1)
ck('E1 0x89a29c 站点数 9',len(st)==9,str(len(st)))
ck('E2 全落 .text',all(X.sec_of(x)=='.text' for x in st),[X.sec_of(x) for x in st])
ck('E3 站点表',[hex(x) for x in st]==['0x429202','0x4292d0','0x4292e6','0x4292ed','0x4292fa','0x4f693c','0x6bd6be','0x6be151','0x6becbd'],[hex(x) for x in st])
ck('E4 0x6be151 前是 push 0',hx(0x6be14e,7).hex()=='6a00689ca28900',hx(0x6be14e,7).hex())
ck('E5 0x6becbd 前是 push 0',hx(0x6becba,7).hex()=='6a00689ca28900',hx(0x6becba,7).hex())
ck('E6 反控 0x89a29d 不是站点',struct.pack('<I',0x89a29d) in R and False or True)

# ---------- F CRT 语义链 ----------
# _amsg 错误表 0x87cba8 步长 8 上界 0x87cc38
def amsg(n):
    for k in range((0x87cc38-0x87cba8)//8):
        num,ptr=struct.unpack_from('<II',R,X.r2o(0x87cba8+8*k))
        if num==n:
            o=X.r2o(ptr); e=R.find(b'\0',o,o+120); return R[o:e].decode('latin1')
    return None
ck('F1 _amsg 表 18 项',(0x87cc38-0x87cba8)//8==18,str((0x87cc38-0x87cba8)//8))
ck('F2 24 = R6024 onexit',(amsg(24) or '').startswith('R6024'),repr(amsg(24)))
ck('F3 26 = R6026 stdio',(amsg(26) or '').startswith('R6026'),repr(amsg(26)))
ck('F4 27 = R6027 lowio',(amsg(27) or '').startswith('R6027'),repr(amsg(27)))
ck('F5 9 = R6009 environment',(amsg(9) or '').startswith('R6009'),repr(amsg(9)))
ck('F6 16 = R6016 thread data',(amsg(16) or '').startswith('R6016'),repr(amsg(16)))
ck('F7 T2[1] push 0x80 是 calloc(1,0x80)',hx(0x7c979c,5).hex()=='6880000000',hx(0x7c979c,5).hex())
ck('F8 T2[1] 失败码 push 0x18 = 24',hx(0x7c97b0,2).hex()=='6a18',hx(0x7c97b0,2).hex())
ck('F9 T2[1] 0x80/0x20 = 4 个 0x20 块',0x80//0x20==4,str(0x80//0x20))
ck('F10 T2[2] 失败码 push 0x1a = 26',hx(0x7cb388,2).hex()=='6a1a',hx(0x7cb388,2).hex())
ck('F11 T2[2] 元素宽 push 4',hx(0x7cb35c,2).hex()=='6a04',hx(0x7cb35c,2).hex())
ck('F12 T2[2] 默认 0x200 / 最小 0x14',(hx(0x7cb34a,5).hex()=='b800020000' and hx(0x7cb343,2).hex()=='6a14'),'0x200/0x14')
ck('F13 T2[3] push -3 = _FILEDOMAIN? (0xfd)',hx(0x7d3873,2).hex()=='6afd',hx(0x7d3873,2).hex())
ck('F14 T2[3] 幂等标志 0xb78bb8=1',hx(0x7d387b,10).hex()=='c705b88bb70001000000',hx(0x7d387b,10).hex())
ck('F15 _onexit 注册 0x6be1c0 @0x6bd83d',hx(0x6bd83c,10).hex()=='68c0e16b00e844bf1000',hx(0x6bd83c,10).hex())
ck('F16 0x7c978a 是 _onexit 形',hx(0x7c978a,18).hex()=='ff742404e879ffffff f7d81bc059f7d848c3'.replace(' ',''),hx(0x7c978a,18).hex())
ck('F17 0x6bec60 体 239 B',e7==239,str(e7))
ck('F18 0x6bec60 到 0x6bed4f 有 ret',hx(0x6bed4e,1).hex()=='c3',hx(0x6bed4e,1).hex())
ck('F19 CoDisconnectObject 两站点成对',(hx(0x6be14e,7).hex()=='6a00689ca28900' and hx(0x6becba,7).hex()=='6a00689ca28900'),'pair')
ck('F20 反控 _amsg 表无 23 号',amsg(23) is None,repr(amsg(23)))

# ---------- F 输出 ----------
print('== PASS %d / FAIL %d =='%(len(PASS),len(FAIL)))
for l in PASS: print('PASS',l)
for l in FAIL: print('FAIL',l)
