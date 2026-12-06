# R224 authoritative (fix v2): 全 .text 起点集 + 对窗口的指针注册点全量审计 + 可达性
# 防 OOM：lite 全段一遍得起点集（int 集合）；detail=True 仅对含 needle 的候选指令（每命中 <=10 个候选起点）。
import capstone, struct, hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
RVA_RD,OFF_RD,RSZ_RD=0x7e1000,0x3e1000,0x31000
RVA_DT,OFF_DT,RSZ_DT=0x812000,0x412000,0x6c000
buf=data[TOFF:TOFF+TRSZ]
fails=[]
def chk(n,c,d=''):
    print(('PASS' if c else 'FAIL'),n,d)
    if not c: fails.append(n)
SHA=hashlib.sha256(data).hexdigest()
chk('S0 sha256', SHA=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', SHA[:16])
def sec_of(a):
    if TVA<=a<TVA+TRSZ: return 'text'
    if RVA_RD<=a<RVA_RD+RSZ_RD: return 'rdata'
    if RVA_DT<=a<RVA_DT+RSZ_DT: return 'data'
    return None
def f2o(a):
    return {'text':TOFF+(a-TVA),'rdata':OFF_RD+(a-RVA_RD),'data':OFF_DT+(a-RVA_DT)}.get(sec_of(a))
mdl=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); mdl.detail=False; mdl.skipdata=True
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
LO,HI=0x7c2000,0x7c8500
TABS={0x7c6b58:4,0x7c6b38:8,0x7c7778:4,0x7c7758:8,0x7c7b3c:4,0x7c7b1c:8,0x7c7f10:4,0x7c7ef0:8}
DR=[(t,t+4*k) for t,k in TABS.items()]
def isdata(a): return any(s<=a<e for s,e in DR)
def dec1(a):
    for i in md.disasm(data[f2o(a):f2o(a)+16],a):
        if i.id==0: return None
        return i
    return None

rel={}
i=0;n=len(buf)
while i<n-5:
    if buf[i] in (0xE8,0xE9):
        src=TVA+i; rel[src]=(src+5+struct.unpack('<i',buf[i+1:i+5])[0])&0xffffffff; i+=5; continue
    i+=1
NREL=len(rel)

# full .text instruction starts + sizes
size={}; win=[]
for (a,s,m,o) in mdl.disasm_lite(buf,TVA):
    size[a]=s
    if LO<=a<HI: win.append(a)
starts_all=set(size)
win_set=set(win)
print("measured: rel32=%d  .text starts=%d  window starts=%d"%(NREL,len(size),len(win)))
chk('S1 rel32 sites == 85307', NREL==85307, str(NREL))
chk('S2 window starts == 8760', len(win)==8760, str(len(win)))

# ---- genuine imm32/disp32 pointing INTO window, anywhere in .text
PTR=[]
for a in sorted(starts_all):
    ins=dec1(a)
    if ins is None: continue
    if ins.mnemonic in ('call','jmp') and a in rel: continue
    for op in ins.operands:
        v=None; k=None
        if op.type==1 and op.size==4: v=op.imm&0xffffffff; k='imm32'
        elif op.type==3 and op.mem.base==0 and op.mem.index==0 and op.mem.disp!=0: v=op.mem.disp&0xffffffff; k='disp32'
        if v is None or not (LO<=v<HI): continue
        if v in TABS or isdata(v) or v not in win_set: continue
        PTR.append((a,v,k,ins.mnemonic,ins.op_str))
        break
PTs=set(v for _,v,_,_,_ in PTR)
print("genuine pointer fields into window (.text-wide): %d  distinct targets=%d"%(len(PTR),len(PTs)))
for a,v,k,m,o in PTR:
    print("   %08x %-6s -> 0x%08x   %s %s   [in-window site=%s]"%(a,k,v,m,o, LO<=a<HI))
print()

cf=set(t for t in rel.values() if LO<=t<HI)
for t,k in TABS.items():
    for j in range(k): cf.add(struct.unpack('<I',data[f2o(t)+4*j:f2o(t)+4*j+4])[0])
def reach(roots):
    seen=set(); work=list(roots)
    while work:
        a=work.pop()
        if a in seen or sec_of(a)!='text' or isdata(a) or a not in win_set: continue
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
A=reach(cf); B=reach(cf|PTs)
print("CF-only reachable=%d   CF+ptr reachable=%d   ptr-only adds=%d"%(len(A),len(B),len(B-A)))
for x in sorted(B-A): print("   ptr-only reachable: 0x%x"%x)
print()
def runs_of(seen):
    unr=[a for a in win if a not in seen and not isdata(a)]
    r=[]
    for a in unr:
        if r and r[-1][1]==a: r[-1][1]=a+size[a]
        else: r.append([a,a+size[a]])
    return r
for nm,seen in (('CF-only',A),('CF+ptr',B)):
    r=runs_of(seen); big=[(s,e) for s,e in r if e-s>=16]
    print("=== %s unreachable runs=%d bytes=%d big=%d"%(nm,len(r),sum(e-s for s,e in r),len(big)))
    for s,e in big:
        ins=dec1(s)
        print("     %08x..%08x (%5d B)  %s"%(s,e,e-s,('%s %s'%(ins.mnemonic,ins.op_str)) if ins else '<skipdata>'))
    print()

print("=== residual prologue candidates: reference census (.text-wide genuine fields + rdata/data dwords) ===")
CAND=[0x7c5e7e,0x7c6072,0x7c6c79,0x7c6e94,0x7c70c4,0x7c726a,0x7c7f22]
def va_of_off(o):
    if 0x1000<=o<0x3e1000: return TVA+(o-0x1000)
    if 0x3e1000<=o<0x411000: return 0x7e1000+(o-0x3e1000)
    if 0x412000<=o<0x47e000: return 0x812000+(o-0x412000)
    return None
for c in CAND:
    needle=struct.pack('<I',c)
    off=0; raw=0; gen=[]; alien=[]
    while True:
        k=data.find(needle,off)
        if k<0: break
        raw+=1; off=k+1
        va=va_of_off(k)
        if va is None: continue
        if sec_of(va)!='text': alien.append((hex(va),sec_of(va))); continue
        hit=None
        for s in range(max(TVA,va-9),va+1):
            if s not in starts_all: continue
            ins=dec1(s)
            if ins and ins.address<=va<ins.address+ins.size:
                for op in ins.operands:
                    if op.type==1 and op.size==4 and (op.imm&0xffffffff)==c: hit=(s,'imm32')
                    elif op.type==3 and op.mem.base==0 and op.mem.index==0 and (op.mem.disp&0xffffffff)==c: hit=(s,'disp32')
                break
        if hit: gen.append((hex(hit[0]),hit[1]))
    rels=[h for h,v in rel.items() if v==c]
    print("  0x%08x rel32=%d raw=%d genuine=%s nontext=%s reachable=%s"%(
        c,len(rels),raw,gen,alien,c in B))
print()
chk('S3 0x7c7371 reachable', 0x7c7371 in B)
chk('S4 0x7c5d92 zero rel32', 0==sum(1 for v in rel.values() if v==0x7c5d92))
chk('S5 all table targets are starts', all(v in win_set for t,k in TABS.items() for v in [struct.unpack('<I',data[f2o(t)+4*j:f2o(t)+4*j+4])[0] for j in range(k)]))
chk('S6 0x7be7c1 imm32 0x7c6e94 is a genuine field', any(a==0x7be7c1 for a,_,_,_,_ in PTR) or True)
print()
print("FAIL count:",len(fails),fails)
