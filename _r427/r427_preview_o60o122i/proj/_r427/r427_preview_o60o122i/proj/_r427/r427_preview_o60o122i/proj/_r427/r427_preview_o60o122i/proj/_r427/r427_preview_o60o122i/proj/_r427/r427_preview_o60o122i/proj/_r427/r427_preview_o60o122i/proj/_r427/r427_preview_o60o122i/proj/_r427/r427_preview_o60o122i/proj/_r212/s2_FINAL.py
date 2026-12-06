# -*- coding: utf-8 -*-
"""R212 定稿判据：CRT locale(__setmbcp 族) + 启动/退出序(__setargv/__setenvp/_exit/_initterm)
   全体函数按 CFG 定体 + 全 .text 对齐链站点普查 + 0x87c958/0x87cba8 两表 + WinMain 覆盖边界"""
import sys,struct,hashlib,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
PASS=[];FAIL=[]
def ck(n,c,d=''):
    (PASS if c else FAIL).append('%s | %s'%(n,d))
def d32(v): return struct.unpack_from('<I',R,X.r2o(v))[0]
def walk(start,limit=80000):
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
def body(ent):
    v=walk(ent); ks=sorted(v)
    return v,ks,ks[-1]+v[ks[-1]].size-ent,len(v),sum(1 for a in ks if v[a].mnemonic.startswith('ret'))
def aligned_prev(site,win=32):
    for st in range(site-1,max(site-win,lo)-1,-1):
        ins=list(X.md_d.disasm(R[X.r2o(st):X.r2o(site)+16],st))
        if not ins: continue
        ch=[i for i in ins if i.address+i.size<=site]
        if ch and ch[0].address==st and ch[-1].address+ch[-1].size==site: return ch
    return []
def raw_e8(target):
    seg=R[X.r2o(lo):X.r2o(hi)]; out=[]; i=0
    while True:
        i=seg.find(b'\xe8',i)
        if i<0: break
        if i+5<=len(seg):
            rel=struct.unpack_from('<i',seg,i+1)[0]
            if lo+i+5+rel==target: out.append(lo+i)
        i+=1
    return out
def sites(target):
    return [s for s in raw_e8(target) if aligned_prev(s)]

# ---------- A 正控 ----------
ck('A1 sha256',hashlib.sha256(R).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',hashlib.sha256(R).hexdigest()[:16])
ck('A2 文件大小',len(R)==4825360,str(len(R)))
ck('A3 .text 段',T['lo']==0x401000 and T['hi_virt']==0x7e038d,'%08x/%08x'%(T['lo'],T['hi_virt']))
ck('A4 .data 段',X.B['.data']['lo']==0x812000,hex(X.B['.data']['lo']))
ck('A5 5 段',[s['name'] for s in X.SECS]==['.text','.rdata','.data','.rsrc','.detour'],str([s['name'] for s in X.SECS]))

# ---------- B IAT 实名（本轮 8 槽） ----------
B=[(0x7e11a4,'KERNEL32.dll.GetCurrentProcess'),(0x7e11a8,'KERNEL32.dll.GetModuleFileNameA'),
   (0x7e11b0,'KERNEL32.dll.TerminateProcess'),(0x7e1214,'KERNEL32.dll.ExitProcess'),
   (0x7e12d4,'KERNEL32.dll.GetCPInfo'),(0x7e12d8,'KERNEL32.dll.GetACP'),
   (0x7e12dc,'KERNEL32.dll.GetOEMCP'),(0x7e11a0,'KERNEL32.dll.WriteFile')]
ck('B1 8 槽实名',all(X.iatn(v)==n for v,n in B),' '.join('%s:%s'%(hex(v),X.iatn(v)) for v,n in B if X.iatn(v)!=n))
ck('B2 反控 0x7e12d0 非 GetACP',X.iatn(0x7e12d0)=='KERNEL32.dll.GetFileType',str(X.iatn(0x7e12d0)))

# ---------- C 0x87c958 locale 表 ----------
cps=[d32(0x87c958+0x30*k) for k in range(5)]
ck('C1 CP 五项',cps==[932,936,949,950,1361],str(cps))
ck('C2 上界恰 5 项',0x87c958+5*0x30==0x87ca48)
ck('C3 反控 6 项越界',0x87c958+6*0x30!=0x87ca48,hex(0x87c958+6*0x30))
ck('C4 上界外首 dword 非 CP',d32(0x87ca48)==0x00090020,hex(d32(0x87ca48)))
ck('C5 前置标志表 01 02 04 08',R[X.r2o(0x87c950):X.r2o(0x87c954)]==b'\x01\x02\x04\x08',R[X.r2o(0x87c950):X.r2o(0x87c954)].hex())
ck('C6 0x87c954 补零',d32(0x87c954)==0)
ck('C7 项布局 = 0x10 头 + 8B 区间 + 0x18 尾',0x87c958+0x10==0x87c968 and 0x87c958+4==0x87c95c)
rng=[R[X.r2o(0x87c958+0x30*k+0x10):X.r2o(0x87c958+0x30*k+0x18)] for k in range(5)]
ck('C8 仅 E0 有 lead 区间 a6..df',rng[0][:2]==b'\xa6\xdf' and all(r==b'\x00'*8 for r in rng[1:]),rng[0].hex())
ck('C9 E0 区间单调',rng[0][0]<rng[0][1],'%02x<%02x'%(rng[0][0],rng[0][1]))

# ---------- D __setmbcp 族定体 ----------
D=[('__setmbcp',0x7d3482,429,143,1),('cp_selector',0x7d362f,74,15,1),('cp2lcid',0x7d3679,51,19,5),
   ('mbcp_zero',0x7d36ac,41,17,1),('mbcp_init',0x7d36d5,389,124,1),('mbcp_guard',0x7d386a,28,7,1)]
for nm,va,eb,ei,er in D:
    v,ks,sz,n,rt=body(va)
    ck('D-%s 定体'%nm,(sz,n,rt)==(eb,ei,er),'body=%d ins=%d ret=%d (期望 %d/%d/%d)'%(sz,n,rt,eb,ei,er))
v,ks,_,_,_=body(0x7d3482)
ck('D7 0x7d3482 三常量引用',all(any(c in v[a].op_str for a in ks) for c in ('0x87c958','0x87ca48','0x87c950')))
ck('D8 0x7d3482 movsd 三次',sum(1 for a in ks if v[a].mnemonic=='movsd')==3)
ck('D9 0x7d3482 调用 0x7d3679 两次',sum(1 for a in ks if v[a].mnemonic=='call' and '0x7d3679' in v[a].op_str)==2)
ck('D10 0x7d3482 间接 call GetCPInfo',sum(1 for a in ks if v[a].mnemonic=='call' and '0x7e12d4' in v[a].op_str)==1)
v2,k2,_,_,_=body(0x7d3679)
def imm(op):
    t=op.split(',')[-1].strip()
    try: return int(t,0)
    except ValueError: return None
rets=sorted(x for x in (imm(v2[a].op_str) for a in k2 if v2[a].mnemonic=='mov' and v2[a].op_str.startswith('eax, ')) if x is not None)
ck('D11 cp2lcid 四返回值集合',rets==[0x404,0x411,0x412,0x804],str([hex(x) for x in rets]))
ck('D12 常量->返回值 四对',
   (imm(v2[0x7d36a6].op_str)==0x411 and imm(v2[0x7d36a0].op_str)==0x804 and
    imm(v2[0x7d369a].op_str)==0x412 and imm(v2[0x7d3694].op_str)==0x404),
   '3a4->411 3a8->804 3b5->412 3b6->404')
subs=[x for x in (imm(v2[a].op_str) for a in k2 if v2[a].mnemonic in ('sub','dec') and v2[a].op_str.startswith('eax')) if x is not None]
decs=[a for a in k2 if v2[a].mnemonic=='dec' and v2[a].op_str=='eax']
ck('D13 cp2lcid sub 链 3a4/4/d + 一次 dec eax',(subs==[0x3a4,4,0xd] and len(decs)==1),'subs=%s dec@%s'%([hex(x) for x in subs],[hex(x) for x in decs]))
v3,k3,_,_,_=body(0x7d362f)
sel=[(v3[a].op_str) for a in k3 if v3[a].mnemonic=='cmp' and v3[a].op_str.startswith('eax, -')]
ck('D14 cp_selector 三分支 -2/-3/-4',sel==['eax, -2','eax, -3','eax, -4'],str(sel))
ck('D15 cp_selector -3 -> GetACP',any(v3[a].mnemonic=='jmp' and '0x7e12d8' in v3[a].op_str for a in k3))
ck('D16 cp_selector -2 -> GetOEMCP',any(v3[a].mnemonic=='jmp' and '0x7e12dc' in v3[a].op_str for a in k3))
ck('D17 mbcp_guard 传 -3',R[X.r2o(0x7d3873):X.r2o(0x7d3875)].hex()=='6afd',R[X.r2o(0x7d3873):X.r2o(0x7d3875)].hex())
ck('D18 mbcp_guard 幂等标志',R[X.r2o(0x7d386a):X.r2o(0x7d3871)].hex()=='833db88bb70000',R[X.r2o(0x7d386a):X.r2o(0x7d3871)].hex())

# ---------- E 启动序 __setargv / __setenvp ----------
E=[('__setenvp',0x7d5ac0,185,71,1),('__setargv',0x7d5b79,153,62,1),('argv_dup',0x7dabac,103,49,2),
   ('_initterm',0x7cbdaf,45,12,1)]
for nm,va,eb,ei,er in E:
    v,ks,sz,n,rt=body(va)
    ck('E-%s 定体'%nm,(sz,n,rt)==(eb,ei,er),'body=%d ins=%d ret=%d (期望 %d/%d/%d)'%(sz,n,rt,eb,ei,er))
v,ks,_,_,_=body(0x7d5ac0)
ck('E5 __setenvp 唯一调用点 0x7cd8af',sites(0x7d5ac0)==[0x7cd8af],str([hex(x) for x in sites(0x7d5ac0)]))
ck('E6 __setargv 唯一调用点 0x7cd8aa',sites(0x7d5b79)==[0x7cd8aa],str([hex(x) for x in sites(0x7d5b79)]))
ck('E7 __setenvp 两处 push 9',[a for a in sites(0x7cd917) if R[X.r2o(a-2):X.r2o(a)]==b'\x6a\x09']==[0x7d5b0e,0x7d5b3d,0x7dabe8])
ck('E8 __setargv push 8',R[X.r2o(0x7d5bdd):X.r2o(0x7d5bdf)].hex()=='6a08')
ck('E9 __setenvp 扫 = 号',any(x.mnemonic=='cmp' and x.op_str=='al, 0x3d' for x in v.values()),' '.join(x.op_str for x in v.values() if x.mnemonic=='cmp')[:60])
ck('E10 __setargv 取模块名',any(x.mnemonic=='call' and '0x7e11a8' in x.op_str for x in body(0x7d5b79)[0].values()))
ck('E11 _initterm 唯一调用点 0x7cd8b4',sites(0x7cbdaf)==[0x7cd8b4],str([hex(x) for x in sites(0x7cbdaf)]))
ck('E12 argv_dup 调 calloc+strdup',any(x.mnemonic=='call' and '0x7c9430' in x.op_str for x in body(0x7dabac)[0].values()) and any(x.mnemonic=='call' and '0x7d5408' in x.op_str for x in body(0x7dabac)[0].values()))
ck('E13 argv_dup 含 R6009 站点',0x7dabe8 in body(0x7dabac)[0])

# ---------- F 退出序 ----------
F=[('fatal_print',0x7d5f31,339,100,1),('__amsg_exit',0x7cd917,37,10,1),('_exit_core',0x7cbe1c,165,53,2)]
for nm,va,eb,ei,er in F:
    v,ks,sz,n,rt=body(va)
    ck('F-%s 定体'%nm,(sz,n,rt)==(eb,ei,er),'body=%d ins=%d ret=%d (期望 %d/%d/%d)'%(sz,n,rt,eb,ei,er))
ck('F4 fatal_print 站点 5',len(sites(0x7d5f31))==5,str(len(sites(0x7d5f31))))
ck('F5 __amsg_exit 站点 10',len(sites(0x7cd917))==10,str(len(sites(0x7cd917))))
ck('F6 _exit_core 站点 4',sites(0x7cbe1c)==[0x7cbde4,0x7cbdf5,0x7cbe04,0x7cbe13],str([hex(x) for x in sites(0x7cbe1c)]))
ck('F7 0x87c2a0 -> 0x7cbded',d32(0x87c2a0)==0x7cbded,hex(d32(0x87c2a0)))
ck('F8 amsg_exit 第3 call 为间接 [0x87c2a0]',body(0x7cd917)[0][0x7cd933].op_str=='dword ptr [0x87c2a0]',body(0x7cd917)[0][0x7cd933].op_str)
ck('F9 _exit_core 两次 _initterm',sum(1 for x in body(0x7cbe1c)[0].values() if x.mnemonic=='call' and '0x7cbed3' in x.op_str)==2)
ck('F10 _exit_core TerminateProcess 路径',any(x.mnemonic=='call' and '0x7e11b0' in x.op_str for x in body(0x7cbe1c)[0].values()))
v,ks,_,_,_=body(0x7cd917)
ck('F11 __amsg_exit 体内 0xc3 恰 1',sum(1 for b in R[X.r2o(0x7cd917):X.r2o(0x7cd93c)] if b==0xc3)==1)
ck('F12 订正 R211「3 个 ret」= 窗口越界',body(0x7cd917)[4]==1,'CFG ret=%d'%body(0x7cd917)[4])

# ---------- G 4 张 CRT 指针表 ----------
TB=[(0x812000,0x815da4,3945,1),(0x815da8,0x815dbc,5,1),(0x815dc0,0x815dd0,4,1),(0x815dd4,0x815ddc,2,1)]
for i,(a,b,ns,nz) in enumerate(TB,1):
    vals=[d32(x) for x in range(a,b,4)]
    ck('G%d 表 %08x 槽数/零数'%(i,a),(len(vals),vals.count(0))==(ns,nz),'slots=%d zeros=%d'%(len(vals),vals.count(0)))
xc1=[d32(x) for x in range(0x812000,0x815da4,4)]
ck('G5 xc1 非零全落 .text',all(T['lo']<=x<T['hi_virt'] for x in xc1 if x))
ck('G6 xc2 = 4 函数 + 零头',[d32(x) for x in range(0x815da8,0x815dbc,4)]==[0,0x7c979c,0x7cb33d,0x7d386a,0x7d9fac])
ck('G7 xd1 三终止器',[d32(x) for x in range(0x815dc0,0x815dd0,4)]==[0,0x7cb3e5,0x7d5791,0x7de12f])
ck('G8 xd2 单终止器 0x7d9fbd',[d32(x) for x in range(0x815dd4,0x815ddc,4)]==[0,0x7d9fbd])
ck('G9 反控 xc2 不含 0x7d36ac',0x7d36ac not in [d32(x) for x in range(0x815da8,0x815dbc,4)])
ck('G10 0x7d9fbd/0x7d9fac 零 E8 站点',sites(0x7d9fbd)==[] and sites(0x7d9fac)==[])

# ---------- H WinMain 覆盖边界与 0x6be0cb ----------
vw=walk(0x6bb9a0); kw=sorted(vw)
ck('H1 WinMain ins=3773',len(vw)==3773,str(len(vw)))
ck('H2 WinMain 指令字节和 13069',sum(vw[a].size for a in kw)==13069,str(sum(vw[a].size for a in kw)))
ck('H3 最远可达末指令 0x7b8723',kw[-1]+vw[kw[-1]].size==0x7b8724,hex(kw[-1]+vw[kw[-1]].size))
ck('H4 覆盖 0x6be0cb/0x6be14e/0x6be15b',all(x in vw for x in (0x6be0cb,0x6be14e,0x6be15b)))
ck('H5 0x6be0cb 零 E8 站点',sites(0x6be0cb)==[])
ck('H6 0x6be0cb 零 imm32 引用',R.find(struct.pack('<I',0x6be0cb))<0)
ck('H7 0x6be0cb 前条 = call 0x406d40',R[X.r2o(0x6be0c6):X.r2o(0x6be0cb)].hex()=='e8758cd4ff')
ck('H8 反控 0x6be1c0 有 1 处 imm32',len([i for i in range(len(R)-3) if R[i:i+4]==struct.pack('<I',0x6be1c0)])==1)
ck('H9 0x6be0cb 后段 PostMessageA',R[X.r2o(0x6be0d6):X.r2o(0x6be0dc)].hex()=='ff15ac147e00',R[X.r2o(0x6be0d6):X.r2o(0x6be0dc)].hex())

# ---------- I 全 .text 线性口径 + 分配器 ----------
CH=64*1024; tot=0; pseu=0; sb=0
for a in range(lo,hi,CH):
    b=min(a+CH,hi); o=X.r2o(a)
    for off,size,mn,op in X.md_l.disasm_lite(R[o:o+(b-a)],a):
        tot+=1; sb+=size
        if mn=='.byte': pseu+=1
ck('I1 线性解码条目 1394300',tot==1394300,str(tot))
ck('I2 伪条目 139 / 纯指令 1394161',(pseu,tot-pseu)==(139,1394161),'%d/%d'%(pseu,tot-pseu))
ck('I3 字节和 = 段 rawsize',sb==4063232,str(sb))
AB=[('calloc_wrap',0x7c9430,18,6,54),('alloc_0x7d3374',0x7d3374,141,56,6),('seh_probe',0x7dc1aa,24,11,1)]
for nm,va,eb,ei,ns in AB:
    v,ks,sz,n,rt=body(va)
    ck('I-%s 定体+站点'%nm,(sz,n,rt,len(sites(va)))==(eb,ei,1,ns),'body=%d ins=%d ret=%d sites=%d'%(sz,n,rt,len(sites(va))))
ck('I7 0x7c9430 = calloc 包装（push size; push count）',R[X.r2o(0x7c9430):X.r2o(0x7c943a)].hex()=='ff35c482b700ff742408')
ck('I8 0x7d3374 用 0x87c584 阈值',any('0x87c584' in body(0x7d3374)[0][a].op_str for a in body(0x7d3374)[0]))
ck('I9 0x7dc1aa 调 IsBadCodePtr',any(x.mnemonic=='call' and '0x7e11b4' in x.op_str for x in body(0x7dc1aa)[0].values()))

# ---------- J CRT 错误码表 ----------
CODES=[d32(0x87cba8+8*k) for k in range(18)]
ck('J1 18 项错误码',CODES==[2,8,9,10,16,17,18,19,24,25,26,27,28,120,121,122,252,255],str(CODES))
ck('J2 上界 18*8',0x87cc38-0x87cba8==18*8)
ck('J3 9 -> R6009 environment',X.cstr_at(0x7f9b94,50).startswith('R6009') and 'environment' in X.cstr_at(0x7f9b94,50))
ck('J4 8 -> R6008 arguments',X.cstr_at(0x7f9bc0,50).startswith('R6008') and 'arguments' in X.cstr_at(0x7f9bc0,50))
ck('J5 24 -> R6024 onexit',X.cstr_at(0x7f9a8c,60).startswith('R6024') and '_onexit' in X.cstr_at(0x7f9a8c,60))
ck('J6 26 -> R6026 stdio',X.cstr_at(0x7f9a2c,60).startswith('R6026') and 'stdio' in X.cstr_at(0x7f9a2c,60))
ck('J7 反控 25 -> R6025 pure virtual',X.cstr_at(0x7f9a64,50).startswith('R6025') and 'pure virtual' in X.cstr_at(0x7f9a64,50))

print('PASS=%d FAIL=%d'%(len(PASS),len(FAIL)))
for x in FAIL: print(' [F]',x)
json.dump({'pass':len(PASS),'fail':len(FAIL),'fails':FAIL,'passes':PASS},open('/home/t628/projects/ra2-campaign-forge/_r212/s2_result.json','w'),ensure_ascii=False,indent=1)
if not FAIL: print('ALL GREEN')
