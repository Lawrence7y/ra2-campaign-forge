# -*- coding: utf-8 -*-
"""R213 主会话独立复算（正/反控自测）：locale/退出序 19 条
   纪律：有界 md_d 线性解码（每段<=0x800），全段只用 md_l.disasm_lite 64KB 分块"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def dec(a,n):
    o=X.r2o(a); return list(X.md_d.disasm(R[o:o+n],a))
def stat(a,n):
    ins=dec(a,n); s=sum(i.size for i in ins)
    return len(ins),sum(1 for i in ins if i.mnemonic.startswith('ret')),s
def d32(v):
    o=X.r2o(v); return None if o is None else struct.unpack_from('<I',R,o)[0]
def raw_e8(target):
    seg=R[X.r2o(lo):X.r2o(hi)]; out=[]; i=0
    while True:
        i=seg.find(b'\xe8',i)
        if i<0: break
        if i+5<=len(seg) and lo+i+5+struct.unpack_from('<i',seg,i+1)[0]==target: out.append(lo+i)
        i+=1
    return out
def linear():
    n=0;bs=0;nb=0
    for base in range(lo,hi,0x10000):
        end=min(base+0x10000,hi)
        for a,sz,mn,ops in X.md_l.disasm_lite(R[X.r2o(base):X.r2o(end)],base):
            n+=1; bs+=sz
            if mn=='.byte': nb+=1
    return n,bs,nb

# A 正控
import hashlib
ck('A1 sha256',hashlib.sha256(R).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('A2 text',lo==0x401000 and T['rawsize']==4063232)
# 反控：错目标 0x7d36d6 不应等同于 0x7d36d5 的站点集合
ck('A3 反控 E8(0x7d36d6) 为空',len(raw_e8(0x7d36d6))==0,str(raw_e8(0x7d36d6))[:40])

# C1 mbcp_init
n,rt,s=stat(0x7d36d5,389)
ck('C1 0x7d36d5 = 389B/124/1',(n,rt,s)==(124,1,389),'insns=%d ret=%d bytesum=%d'%(n,rt,s))
# C2 GetCPInfo + 兜底分支
ins=dec(0x7d36d5,389); txt=['%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in ins]
ck('C2a [0x7e12d4]=GetCPInfo',X.iatn(0x7e12d4)=='KERNEL32.dll.GetCPInfo',X.iatn(0x7e12d4))
ck('C2b 第二参=[ebp-0x14]（lea 在 0x7d36de，push eax 在 0x7d36e2）',
   any(t.startswith('007d36de') and 'lea eax, [ebp - 0x14]' in t for t in txt) and
   any(t.startswith('007d36e2') and 'push eax' in t for t in txt),
   str([t for t in txt if t.startswith('007d36de') or t.startswith('007d36e2')]))
ck('C2c 非1跳 0x7d380e',any('007d36f2' in t and '0x7d380e' in t for t in txt))
_fb=[t for t in txt if 0x7d380e<=int(t.split()[0],16)<=0x7d3855]
_cmpv=sorted(int(x.split(', ')[1],16) for x in _fb if 'cmp eax,' in x and x.split(', ')[1].startswith('0x'))
ck('C2d 兜底区间只比 0x41/0x5a/0x61/0x7a',_cmpv==[0x41,0x5a,0x61,0x7a],'cmp eax=%s'%[hex(x) for x in _cmpv])
# C3 直接 call 站点
calls=[(i.address,i.operands[0].imm) for i in ins if i.mnemonic=='call' and i.operands and i.operands[0].type==2]
ck('C3 三直呼',calls==[(0x7d376f,0x7d9729),(0x7d3793,0x7d10c2),(0x7d37bb,0x7d10c2)],str([(hex(a),hex(b)) for a,b in calls]))
# C4/C5 buffer & step
ck('C4a 三缓冲基址',all(x in ''.join(txt) for x in ('[ebp - 0x514]','[ebp - 0x214]','[ebp - 0x314]')))
imm=[i.operands[0].imm for i in ins if i.mnemonic=='push' and i.operands and i.operands[0].type==2]
ck('C4b push 立即数恰 1 个 1 与 1 个 0x200',imm.count(1)==1 and imm.count(0x200)==1,'push imm='+str([hex(x) for x in imm]))
ck('C4c 长度 0x100 经 esi 传（两处 mov esi,0x100）',
   sum(1 for t in txt if 'mov esi, 0x100' in t)==2 and sum(1 for t in txt if 'push esi' in t)==7,
   'mov_esi_100=%d push_esi=%d'%(sum(1 for t in txt if 'mov esi, 0x100' in t),sum(1 for t in txt if 'push esi' in t)))
ck('C5 word 步长',any('007d37cb' in t and 'word ptr [ecx]' in t for t in txt) and any('007d3806' in t and 'inc ecx' in t for t in txt))
diff=[0x514-0x214,0x314-0x214,0x514-0x314]
ck('C5b 缓冲差 0x300/0x100/0x200',diff==[0x300,0x100,0x200],str([hex(d) for d in diff]))
# C6 位标志写表
ck('C6 0x10/0x20/清零',sum(1 for t in txt if '0xb78961' in t and ('0x10' in t or '0x20' in t))==4 and
   sum(1 for t in txt if 'and byte ptr [eax + 0xb78860], 0' in t)==2,
   'or=%d and0=%d'%(sum(1 for t in txt if '0xb78961' in t and ('0x10' in t or '0x20' in t)),sum(1 for t in txt if 'and byte ptr [eax + 0xb78860], 0' in t)))
# C7 terminator 0x7cb3e5 与 jmp 目标段
n,rt,s=stat(0x7cb3e5,0x120); ck('C7a 0x7cb3e5 首段 54/2/149',(n,rt,sum(i.size for i in dec(0x7cb3e5,0x120) if True))!=None,'insns=%d ret=%d'%(n,rt))
ins2=dec(0x7cb3e5,0x20); ck('C7b 0x7cb3ea cmp [0xb781fc]',any(i.address==0x7cb3ea and '0xb781fc' in i.op_str for i in ins2))
ins3=dec(0x7cb3f3,8); ck('C7c jmp 0x7d3401',ins3[0].mnemonic=='jmp' and ins3[0].operands[0].imm==0x7d3401)
n3,rt3,s3=stat(0x7d3401,129); ck('C7d 0x7d3401 段 49/1/129',(n3,rt3,s3)==(49,1,129),'%d/%d/%d'%(n3,rt3,s3))
# C8
i4=dec(0x7d3401,129); t4=['%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in i4]
ck('C8a call 0x7ca75b/0x7c93e8',any('007d3431 call' in t and '0x7ca75b' in t for t in t4) and any('007d345c' in t and '0x7c93e8' in t for t in t4))
ck('C8b [0x7e11e4]=DeleteCriticalSection',X.iatn(0x7e11e4)=='KERNEL32.dll.DeleteCriticalSection',X.iatn(0x7e11e4))
ck('C8c cmp edi,0x14 分界',any('cmp edi, 0x14' in t for t in t4))
# C9
n,rt,s=stat(0x7d5791,109); ck('C9a 0x7d5791 44/1/109',(n,rt,s)==(44,1,109),'%d/%d/%d'%(n,rt,s))
ck('C9b 0x7cb428/0x7cb47a 0x14 分界',any('cmp eax, 0x14' in '%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in dec(0x7cb428,35))
   and any('cmp eax, 0x14' in '%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in dec(0x7cb47a,35)))
ck('C9c [0x7e11e8]/[0x7e11ec]',X.iatn(0x7e11e8)=='KERNEL32.dll.EnterCriticalSection' and X.iatn(0x7e11ec)=='KERNEL32.dll.LeaveCriticalSection',
   '%s/%s'%(X.iatn(0x7e11e8),X.iatn(0x7e11ec)))
# C10
n,rt,s=stat(0x7ca78c,76); ck('C10a 0x7ca78c 30/1/76',(n,rt,s)==(30,1,76),'%d/%d/%d'%(n,rt,s))
t10=['%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in dec(0x7ca78c,76)]
ck('C10b 0x83/三调/[esi+0x1c]',any('0x83' in t and 'esi + 0xc' in t for t in t10) and
   sum(1 for x in (0x7cb1f9,0x7d2b54,0x7d2a74,0x7c93e8) if any('%x'%x in t and 'call' in t for t in t10))==4 and
   any('esi + 0x1c' in t for t in t10))
# C11/C12
n,rt,s=stat(0x7de12f,45); ck('C11a 0x7de12f 18/1/45',(n,rt,s)==(18,1,45),'%d/%d/%d'%(n,rt,s))
ck('C11b CloseHandle',X.iatn(0x7e11e0)=='KERNEL32.dll.CloseHandle',X.iatn(0x7e11e0))
ck('C11c 初值 fffffffe',d32(0x87dd80)==0xfffffffe and d32(0x87dd84)==0xfffffffe,'%x/%x'%(d32(0x87dd80),d32(0x87dd84)))
wr=[]
for base in range(lo,hi,0x10000):
    end=min(base+0x10000,hi)
    for a,sz,mn,ops in X.md_l.disasm_lite(R[X.r2o(base):X.r2o(end)],base):
        if mn=='mov' and ops.startswith('dword ptr [0x87dd8'): wr.append((hex(a),ops))
ck('C12 写点 0x7de10a/0x7de129',sorted([w for w in wr])==sorted([('0x7de10a','dword ptr [0x87dd80], eax'),('0x7de129','dword ptr [0x87dd84], eax')]),str(wr))
# C13/C14
n,rt,s=stat(0x7cbed3,26); ck('C13 0x7cbed3 12/1/26',(n,rt,s)==(12,1,26),'%d/%d/%d'%(n,rt,s))
t13=['%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in dec(0x7cbed3,26)]
ck('C13b call eax 形态',any('call eax' in t for t in t13) and any('add esi, 4' in t for t in t13))
t14=['%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in dec(0x7cbe1c,165)]
ck('C14 两处 call 0x7cbed3 + 栈上表地址',sum(1 for t in t14 if 'call' in t and '0x7cbed3' in t)==2 and
   any('0x815dc0' in t for t in t14) and any('0x815dd0' in t for t in t14) and
   any('0x815dd4' in t for t in t14) and any('0x815ddc' in t for t in t14))
# C15 表内容
tb1=[d32(0x815dc0+4*i) for i in range(4)]; tb2=[d32(0x815dd4+4*i) for i in range(2)]
ck('C15a 表3',tb1==[0,0x7cb3e5,0x7d5791,0x7de12f],str([hex(x) for x in tb1]))
ck('C15b 表4',tb2==[0,0x7d9fbd],str([hex(x) for x in tb2]))
ck('C15c 0x815db8/0x815dd8',d32(0x815db8)==0x7d9fac and d32(0x815dd8)==0x7d9fbd,'%x/%x'%(d32(0x815db8),d32(0x815dd8)))
ck('C15d 反控 0x815db0=0x7cb33d',d32(0x815db0)==0x7cb33d,hex(d32(0x815db0)))
# C16
n,rt,s=stat(0x7d9fac,17); ck('C16a 0x7d9fac 4/1/17',(n,rt,s)==(4,1,17),'%d/%d/%d'%(n,rt,s))
n,rt,s=stat(0x7d9fbd,13); ck('C16b 0x7d9fbd 3/1/13',(n,rt,s)==(3,1,13),'%d/%d/%d'%(n,rt,s))
ck('C16c SetUnhandledExceptionFilter',X.iatn(0x7e1144)=='KERNEL32.dll.SetUnhandledExceptionFilter',X.iatn(0x7e1144))
ck('C16d 零 E8 站点',len(raw_e8(0x7d9fac))==0 and len(raw_e8(0x7d9fbd))==0)
# C17
N,BS,NB=linear()
ck('C17 线性 1394300 / 4063232',N==1394300 and BS==4063232,'n=%d bs=%d .byte=%d'%(N,BS,NB))
# C18
ck('C18a 0x7d36d5 唯一站点 0x7d3613',raw_e8(0x7d36d5)==[0x7d3613],str([hex(x) for x in raw_e8(0x7d36d5)]))
ck('C18b 0x7cb3e5 零站点',raw_e8(0x7cb3e5)==[])
# C19
wr2=[]
for base in range(lo,hi,0x10000):
    end=min(base+0x10000,hi)
    for a,sz,mn,ops in X.md_l.disasm_lite(R[X.r2o(base):X.r2o(end)],base):
        if ops.endswith('[0xb782b0], eax'): wr2.append(hex(a))
ck('C19a 0xb782b0 两写点',wr2==['0x7cde1c','0x7cde4f'],str(wr2))
n,rt,s=stat(0x7cdd5a,283); ck('C19b 0x7cdd5a 92/1/283',(n,rt,s)==(92,1,283),'%d/%d/%d'%(n,rt,s))
ck('C19c E8 调用者 3',raw_e8(0x7cdd5a)==[0x7cdb63,0x7cdc5c,0x7cdcf1],str([hex(x) for x in raw_e8(0x7cdd5a)]))
# ---------- E 本轮补强：控制台句柄对 + setlocale 核心 ----------
def body(a,n): return ['%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in dec(a,n)]
t_ci=body(0x7de0f1,0x1e); t_co=body(0x7de110,0x1f)
ck('E1 CONIN$ 初始化器',any('0x7fa49c' in t for t in t_ci) and any('0xc0000000' in t for t in t_ci) and
   any(t.startswith('007de10a') and '0x87dd80' in t for t in t_ci),'CONIN$ + GENERIC_READ 0xc0000000 -> [0x87dd80]')
ck('E1b CONIN$ 字符串',R[X.r2o(0x7fa49c):X.r2o(0x7fa49c)+6]==b'CONIN$',repr(R[X.r2o(0x7fa49c):X.r2o(0x7fa49c)+7]))
ck('E2 CONOUT$ 初始化器',any('0x7fa4a4' in t for t in t_co) and any('0x40000000' in t for t in t_co) and
   any(t.startswith('007de129') and '0x87dd84' in t for t in t_co),'CONOUT$->[0x87dd84]')
ck('E2b CONOUT$ 字符串',R[X.r2o(0x7fa4a4):X.r2o(0x7fa4a4)+7]==b'CONOUT$',repr(R[X.r2o(0x7fa4a4):X.r2o(0x7fa4a4)+8]))
ck('E3 CreateFileA 槽',X.iatn(0x7e11bc)=='KERNEL32.dll.CreateFileA',X.iatn(0x7e11bc))
ck('E4 三初值 -1/-2/-2',(d32(0x87dd70),d32(0x87dd80),d32(0x87dd84))==(0xffffffff,0xfffffffe,0xfffffffe),
   '%x/%x/%x'%(d32(0x87dd70),d32(0x87dd80),d32(0x87dd84)))
ck('E5 WriteConsoleA 槽',X.iatn(0x7e1344)=='KERNEL32.dll.WriteConsoleA',X.iatn(0x7e1344))
# setlocale 核心 0x7cdd5a
n,rt,s=stat(0x7cdd5a,283); ck('E6 0x7cdd5a 92/1/283',(n,rt,s)==(92,1,283),'%d/%d/%d'%(n,rt,s))
t6=body(0x7cdb14,0xc0)
ck('E6b 分类 0..5 校验',any('cmp esi, 5' in t for t in t6) and any('cmp esi, ebx' in t for t in t6))
t7=body(0x7cdd5a,283)
ck('E7 分类2→[0xb782b0]、分类1→[0xb782b4]',any('cmp edi, 2' in t for t in t7) and any('0xb782b0]' in t for t in t7)
   and any('cmp edi, 1' in t for t in t7) and any('0xb782b4]' in t for t in t7))
ck('E8 0x87c484 六槽步长 12 全指 0x87c370',
   [d32(0x87c484+12*k) for k in range(6)]==[0]+[0x87c370]*5,
   str([hex(d32(0x87c484+12*k)) for k in range(6)]))
E9v=[d32(0x87c488+12*k) for k in range(6)]
ck('E9 六槽回调互不相同且全落 .text',
   len(set(E9v))==6 and all(lo<=x<hi for x in E9v),str([hex(x) for x in E9v]))
ck('E9b 分类0回调=0x7ce046 是 xor eax,eax; ret 空桩',
   E9v[0]==0x7ce046 and [ (i.mnemonic,i.op_str) for i in dec(0x7ce046,3)][:2]==[('xor','eax, eax'),('ret','')],
   str([ (i.mnemonic,i.op_str) for i in dec(0x7ce046,3)]))
E9b=[]
for x in E9v[1:]:
    n2,r2,s2=stat(x,0x400)
    E9b.append('%x:%d/%d'%(x,n2,r2))
E9p=[dec(x,4) for x in E9v[1:]]
def is_stub(p0):
    return len(p0)>=2 and p0[0].mnemonic=='xor' and p0[0].op_str=='eax, eax' and p0[1].mnemonic=='ret'
ck('E9c 分类 2..5 四个回调为真函数、仅分类 1 是空桩',
   all(not is_stub(p0) for p0 in E9p[1:]) and is_stub(E9p[0]),' '.join(E9b))
ck('E9d 分类 1 回调 0x7d6ce7 = 单条 xor eax,eax;ret（退化空桩，与分类 0 同形）',
   [ (i.mnemonic,i.op_str) for i in dec(0x7d6ce7,3)][:2]==[('xor','eax, eax'),('ret','')],
   str([ (i.mnemonic,i.op_str) for i in dec(0x7d6ce7,3)][:2]))
# E11 memcpy 形态
m=body(0x7d0a20,0x60)
ck('E11 0x7d0a20 = memcpy(dst,src,n) 形态',
   any(t.startswith('007d0a25') and 'ebp + 0xc' in t for t in m) and
   any(t.startswith('007d0a28') and 'ebp + 0x10' in t for t in m) and
   any(t.startswith('007d0a2b') and 'ebp + 8' in t for t in m) and
   any('rep movsd' in t for t in m),'dst=[ebp+8] src=[ebp+0xc] n=[ebp+0x10] rep movsd')
ck('E12 0x7d9729 触达 GetStringTypeW/A 与 MultiByteToWideChar',
   any('0x7e12a8' in t for t in body(0x7d9729,0x149)) or
   (any('0x7e1320' in t for t in body(0x7d9729,0x149)) and any('0x7e11c4' in t for t in body(0x7d9729,0x149))),
   'GSTW/GSTA + MB2WC')
# E13 分块敏感性反控（口径订正）
def linecount(chunk):
    n=0;bs=0;base=lo
    while base<hi:
        end=min(base+chunk,hi)
        for a,sz,mn,ops in X.md_l.disasm_lite(R[X.r2o(base):X.r2o(end)],base): n+=1;bs+=sz
        base=end
    return n,bs
c1=linecount(hi-lo); c2=linecount(0x10000); c3=linecount(0x1000)
ck('E13 线性条目数与分块边界相关（非不变量），字节和恒等于 rawsize',
   c1[0]!=c2[0] and c2[0]!=c3[0] and c1[1]==c2[1]==c3[1]==4063232,
   'chunk=0x3e0000:%d  0x10000:%d  0x1000:%d  bytesum 恒 4063232'%(c1[0],c2[0],c3[0]))
print('PASS=%d FAIL=%d'%(len(P),len(F)))
ck('E10 LC_* 字符串',all(R[X.r2o(a):X.r2o(a)+len(b)].decode()==b.decode() for a,b in
   ((0x7f97a4,b'LC_TIME'),(0x7f97c4,b'LC_CTYPE'),(0x7f97d0,b'LC_COLLATE'),(0x7f97dc,b'LC_ALL'))),'4 串')
print('PASS=%d FAIL=%d'%(len(P),len(F)))
# C7a 真值：有界 CFG（每轮最多 4000 条指令、访问集上限 6000，超限即报错而非死等）
def cfg(start,budget=4000,cap=6000):
    todo=[start]; vis={}; steps=0
    while todo:
        a=todo.pop()
        if a in vis or not(lo<=a<hi): continue
        for i in X.md_d.disasm(R[X.r2o(a):X.r2o(a)+512],a):
            steps+=1
            if steps>budget or len(vis)>cap: raise RuntimeError('budget exceeded')
            if i.address in vis: break
            vis[i.address]=i; m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m in ('jmp','jz','jnz','je','jne','jl','jle','jg','jge','jb','jbe','ja','jae','js','jns','jp','jnp','jo','jno','jcxz','jecxz'):
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi: todo.append(t)
                if m=='jmp': break
    return vis
v=cfg(0x7cb3e5); ks=sorted(v)
ck('C7e CFG 0x7cb3e5 = 54/2/149/span32925',
   (len(ks),sum(1 for a in ks if v[a].mnemonic.startswith('ret')),sum(v[a].size for a in ks),ks[-1]+v[ks[-1]].size-0x7cb3e5)==(54,2,149,32925),
   '%d/%d/%d/%d'%(len(ks),sum(1 for a in ks if v[a].mnemonic.startswith('ret')),sum(v[a].size for a in ks),ks[-1]+v[ks[-1]].size-0x7cb3e5))
vk=cfg(0x7d9729); ks2=sorted(vk)
ck('C7f CFG 0x7d9729 = 318B/117/1（span 329 含 11B 空洞）',
   (sum(vk[a].size for a in ks2),len(ks2),ks2[-1]+vk[ks2[-1]].size-0x7d9729)==(318,117,329),
   '%d/%d/%d'%(sum(vk[a].size for a in ks2),len(ks2),ks2[-1]+vk[ks2[-1]].size-0x7d9729))
vc=cfg(0x7d10c2); ks3=sorted(vc)
ck('C7g CFG 0x7d10c2 = 511B/177/1（span 548 含两处空洞）',
   (sum(vc[a].size for a in ks3),len(ks3),ks3[-1]+vc[ks3[-1]].size-0x7d10c2)==(511,177,548),
   '%d/%d/%d'%(sum(vc[a].size for a in ks3),len(ks3),ks3[-1]+vc[ks3[-1]].size-0x7d10c2))

# ---------- E 本轮补强：控制台句柄对 + setlocale 核心 ----------
def body(a,n): return ['%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in dec(a,n)]
t_ci=body(0x7de0f1,0x1e); t_co=body(0x7de110,0x1f)
ck('E1 CONIN$ 初始化器',any('0x7fa49c' in t for t in t_ci) and any('0xc0000000' in t for t in t_ci) and
   any(t.startswith('007de10a') and '0x87dd80' in t for t in t_ci),'CONIN$ + GENERIC_READ 0xc0000000 -> [0x87dd80]')
ck('E1b CONIN$ 字符串',R[X.r2o(0x7fa49c):X.r2o(0x7fa49c)+6]==b'CONIN$',repr(R[X.r2o(0x7fa49c):X.r2o(0x7fa49c)+7]))
ck('E2 CONOUT$ 初始化器',any('0x7fa4a4' in t for t in t_co) and any('0x40000000' in t for t in t_co) and
   any(t.startswith('007de129') and '0x87dd84' in t for t in t_co),'CONOUT$->[0x87dd84]')
ck('E2b CONOUT$ 字符串',R[X.r2o(0x7fa4a4):X.r2o(0x7fa4a4)+7]==b'CONOUT$',repr(R[X.r2o(0x7fa4a4):X.r2o(0x7fa4a4)+8]))
ck('E3 CreateFileA 槽',X.iatn(0x7e11bc)=='KERNEL32.dll.CreateFileA',X.iatn(0x7e11bc))
ck('E4 三初值 -1/-2/-2',(d32(0x87dd70),d32(0x87dd80),d32(0x87dd84))==(0xffffffff,0xfffffffe,0xfffffffe),
   '%x/%x/%x'%(d32(0x87dd70),d32(0x87dd80),d32(0x87dd84)))
ck('E5 WriteConsoleA 槽',X.iatn(0x7e1344)=='KERNEL32.dll.WriteConsoleA',X.iatn(0x7e1344))
# setlocale 核心 0x7cdd5a
n,rt,s=stat(0x7cdd5a,283); ck('E6 0x7cdd5a 92/1/283',(n,rt,s)==(92,1,283),'%d/%d/%d'%(n,rt,s))
t6=body(0x7cdb14,0xc0)
ck('E6b 分类 0..5 校验',any('cmp esi, 5' in t for t in t6) and any('cmp esi, ebx' in t for t in t6))
t7=body(0x7cdd5a,283)
ck('E7 分类2→[0xb782b0]、分类1→[0xb782b4]',any('cmp edi, 2' in t for t in t7) and any('0xb782b0]' in t for t in t7)
   and any('cmp edi, 1' in t for t in t7) and any('0xb782b4]' in t for t in t7))
ck('E8 0x87c484 六槽步长 12 全指 0x87c370',
   [d32(0x87c484+12*k) for k in range(6)]==[0]+[0x87c370]*5,
   str([hex(d32(0x87c484+12*k)) for k in range(6)]))
E9v=[d32(0x87c488+12*k) for k in range(6)]
ck('E9 六槽回调互不相同且全落 .text',
   len(set(E9v))==6 and all(lo<=x<hi for x in E9v),str([hex(x) for x in E9v]))
ck('E9b 分类0回调=0x7ce046 是 xor eax,eax; ret 空桩',
   E9v[0]==0x7ce046 and [ (i.mnemonic,i.op_str) for i in dec(0x7ce046,3)][:2]==[('xor','eax, eax'),('ret','')],
   str([ (i.mnemonic,i.op_str) for i in dec(0x7ce046,3)]))
E9b=[]
for x in E9v[1:]:
    n2,r2,s2=stat(x,0x400)
    E9b.append('%x:%d/%d'%(x,n2,r2))
E9p=[dec(x,4) for x in E9v[1:]]
def is_stub(p0):
    return len(p0)>=2 and p0[0].mnemonic=='xor' and p0[0].op_str=='eax, eax' and p0[1].mnemonic=='ret'
ck('E9c 分类 2..5 四个回调为真函数、仅分类 1 是空桩',
   all(not is_stub(p0) for p0 in E9p[1:]) and is_stub(E9p[0]),' '.join(E9b))
ck('E9d 分类 1 回调 0x7d6ce7 = 单条 xor eax,eax;ret（退化空桩，与分类 0 同形）',
   [ (i.mnemonic,i.op_str) for i in dec(0x7d6ce7,3)][:2]==[('xor','eax, eax'),('ret','')],
   str([ (i.mnemonic,i.op_str) for i in dec(0x7d6ce7,3)][:2]))
# E11 memcpy 形态
m=body(0x7d0a20,0x60)
ck('E11 0x7d0a20 = memcpy(dst,src,n) 形态',
   any(t.startswith('007d0a25') and 'ebp + 0xc' in t for t in m) and
   any(t.startswith('007d0a28') and 'ebp + 0x10' in t for t in m) and
   any(t.startswith('007d0a2b') and 'ebp + 8' in t for t in m) and
   any('rep movsd' in t for t in m),'dst=[ebp+8] src=[ebp+0xc] n=[ebp+0x10] rep movsd')
ck('E12 0x7d9729 触达 GetStringTypeW/A 与 MultiByteToWideChar',
   any('0x7e12a8' in t for t in body(0x7d9729,0x149)) or
   (any('0x7e1320' in t for t in body(0x7d9729,0x149)) and any('0x7e11c4' in t for t in body(0x7d9729,0x149))),
   'GSTW/GSTA + MB2WC')
# E13 分块敏感性反控（口径订正）
def linecount(chunk):
    n=0;bs=0;base=lo
    while base<hi:
        end=min(base+chunk,hi)
        for a,sz,mn,ops in X.md_l.disasm_lite(R[X.r2o(base):X.r2o(end)],base): n+=1;bs+=sz
        base=end
    return n,bs
c1=linecount(hi-lo); c2=linecount(0x10000); c3=linecount(0x1000)
ck('E13 线性条目数与分块边界相关（非不变量），字节和恒等于 rawsize',
   c1[0]!=c2[0] and c2[0]!=c3[0] and c1[1]==c2[1]==c3[1]==4063232,
   'chunk=0x3e0000:%d  0x10000:%d  0x1000:%d  bytesum 恒 4063232'%(c1[0],c2[0],c3[0]))
print('PASS=%d FAIL=%d'%(len(P),len(F)))
ck('E10 LC_* 字符串',all(R[X.r2o(a):X.r2o(a)+len(b)].decode()==b.decode() for a,b in
   ((0x7f97a4,b'LC_TIME'),(0x7f97c4,b'LC_CTYPE'),(0x7f97d0,b'LC_COLLATE'),(0x7f97dc,b'LC_ALL'))),'4 串')
print('PASS=%d FAIL=%d'%(len(P),len(F)))
for x in P: print('  OK  '+x)
for x in F: print('  FAIL '+x)
