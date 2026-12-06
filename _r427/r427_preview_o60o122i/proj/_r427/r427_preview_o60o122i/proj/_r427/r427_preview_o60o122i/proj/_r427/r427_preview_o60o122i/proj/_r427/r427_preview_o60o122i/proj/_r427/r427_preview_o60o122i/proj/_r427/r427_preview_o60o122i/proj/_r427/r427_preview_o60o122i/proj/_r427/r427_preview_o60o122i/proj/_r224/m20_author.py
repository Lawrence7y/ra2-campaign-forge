# R224 authoritative v3: fast needle-based pointer-field audit + reachability. 防 OOM: 无全量元组列表。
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
mdd=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); mdd.detail=True; mdd.skipdata=False
LO,HI=0x7c2000,0x7c8500
TABS={0x7c6b58:4,0x7c6b38:8,0x7c7778:4,0x7c7758:8,0x7c7b3c:4,0x7c7b1c:8,0x7c7f10:4,0x7c7ef0:8}
DR=[(t,t+4*k) for t,k in TABS.items()]
def isdata(a): return any(s<=a<e for s,e in DR)
def dec1(a):
    for i in mdd.disasm(data[f2o(a):f2o(a)+15],a):
        return i
    return None
rel={}
i=0;n=len(buf)
while i<n-5:
    if buf[i] in (0xE8,0xE9):
        src=TVA+i; rel[src]=(src+5+struct.unpack('<i',buf[i+1:i+5])[0])&0xffffffff; i+=5; continue
    i+=1
NREL=len(rel)
size={}; win=[]
for (a,s,m,o) in mdl.disasm_lite(buf,TVA):
    size[a]=s
    if LO<=a<HI: win.append(a)
starts_all=set(size); win_set=set(win)
print("measured: rel32=%d  .text starts=%d  window starts=%d"%(NREL,len(size),len(win)))
chk('S1 rel32 == 85307', NREL==85307, str(NREL))
chk('S2 window starts == 8760', len(win)==8760, str(len(win)))

# ---- fast: all file offsets holding a 4-byte LE value inside [LO,HI)
PTR=[]; alien=[]
bad=set(struct.pack('<I',t) for t in TABS)
raw_hits=0
for off in range(TOFF, TOFF+TRSZ-3):
    v=struct.unpack('<I',buf[off-TOFF:off-TOFF+4])[0]
    if not (LO<=v<HI): continue
    raw_hits+=1
    va=TVA+(off-TOFF)
    s=None
    for cand in range(max(TVA,va-14),va+1):
        if cand in starts_all and cand<=va<cand+size[cand]: s=cand; break
    if s is None: continue
    ins=dec1(s)
    if ins is None: continue
    kind=None
    for op in ins.operands:
        if op.type==1 and op.size==4 and (op.imm&0xffffffff)==v: kind='imm32'
        elif op.type==3 and op.mem.base==0 and op.mem.index==0 and (op.mem.disp&0xffffffff)==v: kind='disp32'
    if kind is None: continue
    if ins.mnemonic in ('call','jmp') and s in rel: continue
    if v in TABS or isdata(v) or v not in win_set: continue
    PTR.append((s,v,kind,ins.mnemonic,ins.op_str))
print("raw 4-byte hits in .text pointing into window: %d ; genuine non-table fields: %d"%(raw_hits,len(PTR)))
PTs=set(v for _,v,_,_,_ in PTR)
for a,v,k,m,o in PTR: print("   %08x %-6s -> 0x%08x   %s %s   inwindow=%s"%(a,k,v,m,o,LO<=a<HI))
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
print("CF-only=%d  CF+ptr=%d  ptr-only adds=%d"%(len(A),len(B),len(B-A)))
for x in sorted(B-A): print("   ptr-only: 0x%x"%x)
print()
def runs_of(seen):
    unr=[a for a in win if a not in seen and not isdata(a)]
    r=[]
    for a in unr:
        if r and r[-1][1]==a: r[-1][1]=a+size[a]
        else: r.append([a,a+size[a]])
    return r
for nm,seen in (('CF+ptr',B),):
    r=runs_of(seen); big=[(s,e) for s,e in r if e-s>=16]
    print("=== %s: unreachable runs=%d bytes=%d big=%d"%(nm,len(r),sum(e-s for s,e in r),len(big)))
    for s,e in big:
        ins=dec1(s)
        print("     %08x..%08x (%5d B)  %s"%(s,e,e-s,('%s %s'%(ins.mnemonic,ins.op_str)) if ins else '<skipdata>'))
print()
print("=== residual candidate census (file-wide dword occurrences, classified) ===")
CAND=[0x7c5e7e,0x7c6072,0x7c6c79,0x7c6e94,0x7c70c4,0x7c726a,0x7c7f22,0x7c80f2]
def va_of_off(o):
    if 0x1000<=o<0x3e1000: return TVA+(o-0x1000)
    if 0x3e1000<=o<0x411000: return 0x7e1000+(o-0x3e1000)
    if 0x412000<=o<0x47e000: return 0x812000+(o-0x412000)
    return None
for c in CAND:
    needle=struct.pack('<I',c); off=0; raw=0; gen=[]; alien=[]
    while True:
        k=data.find(needle,off)
        if k<0: break
        raw+=1; off=k+1
        va=va_of_off(k)
        if va is None: continue
        if sec_of(va)!='text': alien.append((hex(va),sec_of(va))); continue
        s=None
        for cand in range(max(TVA,va-14),va+1):
            if cand in starts_all and cand<=va<cand+size[cand]: s=cand; break
        if s is None: continue
        ins=dec1(s)
        if ins is None: continue
        for op in ins.operands:
            if op.type==1 and op.size==4 and (op.imm&0xffffffff)==c: gen.append((hex(s),'imm32')); break
            if op.type==3 and op.mem.base==0 and op.mem.index==0 and (op.mem.disp&0xffffffff)==c: gen.append((hex(s),'disp32')); break
    rels=[h for h,v in rel.items() if v==c]
    print("  0x%08x rel32=%d raw=%d genuine=%s nontext=%s reachable=%s"%(c,len(rels),raw,gen,alien,c in B))
print()
chk('S3 0x7c7371 reachable', 0x7c7371 in B)
chk('S4 0x7c5d92 zero rel32', 0==sum(1 for v in rel.values() if v==0x7c5d92))
chk('S5 all 8 table targets are starts', all(v in win_set for t,k in TABS.items() for v in [struct.unpack('<I',data[f2o(t)+4*j:f2o(t)+4*j+4])[0] for j in range(k)]))
print()
print("FAIL count:",len(fails),fails)
