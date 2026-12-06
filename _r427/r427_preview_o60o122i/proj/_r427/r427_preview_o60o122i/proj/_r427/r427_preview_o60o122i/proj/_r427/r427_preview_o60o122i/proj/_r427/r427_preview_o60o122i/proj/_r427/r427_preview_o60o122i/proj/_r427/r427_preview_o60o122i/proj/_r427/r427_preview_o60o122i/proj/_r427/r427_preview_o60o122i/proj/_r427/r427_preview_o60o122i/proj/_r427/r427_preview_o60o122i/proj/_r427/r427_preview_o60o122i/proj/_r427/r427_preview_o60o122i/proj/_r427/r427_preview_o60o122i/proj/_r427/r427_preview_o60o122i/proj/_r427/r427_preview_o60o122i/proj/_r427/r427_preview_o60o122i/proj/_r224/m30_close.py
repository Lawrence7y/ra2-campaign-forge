# R224 收口：obj+0x784/0x788 注册目标 与 R223 判定的“死区”是否重合
import capstone,struct,hashlib,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
fails=[]
def chk(n,c,d=''):
    print(('PASS' if c else 'FAIL'),n,d)
    if not c: fails.append(n)
chk('S0 sha256', hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
lite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); lite.detail=False; lite.skipdata=True
LO,HI=0x7c2000,0x7c8500
TABS={0x7c6b58:4,0x7c6b38:8,0x7c7778:4,0x7c7758:8,0x7c7b3c:4,0x7c7b1c:8,0x7c7f10:4,0x7c7ef0:8}
DR=[(t,t+4*k) for t,k in TABS.items()]
def isdata(a): return any(s<=a<e for s,e in DR)
SIZE={}; WIN=[]
for (a,s,m,o) in lite.disasm_lite(buf,TVA):
    SIZE[a]=s
    if LO<=a<HI: WIN.append(a)
WINSET=set(WIN)
rel={}
i=0;n=len(buf)
while i<n-5:
    if buf[i] in (0xE8,0xE9):
        src=TVA+i; rel[src]=(src+5+struct.unpack('<i',buf[i+1:i+5])[0])&0xffffffff; i+=5; continue
    i+=1
cf=set(t for t in rel.values() if LO<=t<HI)
for t,k in TABS.items():
    for j in range(k): cf.add(struct.unpack('<I',data[f2o(t)+4*j:f2o(t)+4*j+4])[0])
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
def dec1(a):
    for i in md.disasm(data[f2o(a):f2o(a)+16],a):
        if i.id==0: return None
        return i
    return None
def reach(roots):
    seen=set(); work=list(roots)
    while work:
        a=work.pop()
        if a in seen or not (TVA<=a<TVA+TRSZ) or isdata(a) or a not in WINSET: continue
        seen.add(a); ins=dec1(a)
        if ins is None: continue
        m=ins.mnemonic; o=ins.op_str
        if m in ('ret','retn'): continue
        if m=='call':
            if a in rel: work.append(rel[a])
            work.append(a+ins.size); continue
        if m=='jmp':
            if 'dword ptr [' in o and '+0x' in o:
                base=int(o[o.rindex('+')+1:o.rindex(']')],16)
                if base in TABS:
                    for j in range(TABS[base]): work.append(struct.unpack('<I',data[f2o(base)+4*j:f2o(base)+4*j+4])[0])
                    continue
            try: work.append(int(o,16)); continue
            except: continue
        if m.startswith('j'):
            try: work.append(int(o.split()[0],16))
            except: pass
            work.append(a+ins.size); continue
        work.append(a+ins.size)
    return seen
CF=reach(cf)
S784=[0x7c3d60,0x7c6fc8,0x7c6dd6,0x7c6e94,0x7c4260,0x7c6d40,0x7bf220]
S788=[0x7c3eb0,0x7c39c0,0x7c4b80,0x7c4f90,0x7c4730,0x7c43a0,0x7c57d0,0x7c53a0,0x7bf220]
ALL=sorted(set(S784)|set(S788))
print("=== 17 个注册目标（去重）与 CFG-only 可达性 ===")
dead=[]
for t in ALL:
    r = t in CF
    if not r: dead.append(t)
    print("   0x%08x  CFG-only-reachable=%s  in-window=%s"%(t,r,LO<=t<HI))
print("\nCFG-only 不可达的注册目标: %d / %d  = %s"%(len(dead),len(ALL),[hex(x) for x in dead]))
chk('E1 存在“CFG 不可达但被注册为函数指针”的目标', len(dead)>0, str(len(dead)))
# 反控：这些是真正被 0x7bea07/0x7bea0f 间接调用的
chk('E2 间接调用点只有 2 处', sum(1 for (a,s,m,o) in lite.disasm_lite(data[f2o(0x7be000):f2o(0x7bf000)],0x7be000)
                                if m=='call' and ('+ 0x784]' in o or '+ 0x788]' in o))==2)
print()
print("=== R223 判定的“死区”与本次注册目标的重合（窗口内） ===")
R223=[0x7c5e7e,0x7c6072,0x7c6263,0x7c672a,0x7c6b68,0x7c6c79,0x7c6d3f,0x7c6e94,0x7c70c4,0x7c726a]
print("   R223 死区候选: %s"%[hex(x) for x in R223])
for x in R223:
    tag='注册目标(活)' if x in ALL else ('CFG可达' if x in CF else '仍未解释')
    print("      0x%08x  %s"%(x,tag))
print()
print("FAIL count:",len(fails),fails)
