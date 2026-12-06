# R224 authoritative: audio-cluster reachability + genuine pointer-registration audit
import capstone,struct,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
SHA=hashlib.sha256(data).hexdigest()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
RVA_RD,OFF_RD,RSZ_RD=0x7e1000,0x3e1000,0x31000
RVA_DT,OFF_DT,RSZ_DT=0x812000,0x412000,0x6c000
buf=data[TOFF:TOFF+TRSZ]
fails=[]
def chk(n,c,d=''):
    print(('PASS' if c else 'FAIL'),n,d)
    if not c: fails.append(n)
chk('S0 sha256', SHA=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', SHA[:16])
def sec_of(a):
    if TVA<=a<TVA+TRSZ: return 'text'
    if RVA_RD<=a<RVA_RD+RSZ_RD: return 'rdata'
    if RVA_DT<=a<RVA_DT+RSZ_DT: return 'data'
    return None
def f2o(a):
    s=sec_of(a)
    return {'text':TOFF+(a-TVA),'rdata':OFF_RD+(a-RVA_RD),'data':OFF_DT+(a-RVA_DT)}.get(s)
mdl=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); mdl.detail=False; mdl.skipdata=True
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
LO,HI=0x7c2000,0x7c8500
TABS={0x7c6b58:4,0x7c6b38:8,0x7c7778:4,0x7c7758:8,0x7c7b3c:4,0x7c7b1c:8,0x7c7f10:4,0x7c7ef0:8}
DR=[(t,t+4*k) for t,k in TABS.items()]
def isdata(a): return any(s<=a<e for s,e in DR)
def dec1(a):
    for i in md.disasm(data[f2o(a):f2o(a)+16],a): return i
    return None
rel={}
i=0;n=len(buf)
while i<n-5:
    if buf[i] in (0xE8,0xE9):
        src=TVA+i; rel[src]=(src+5+struct.unpack('<i',buf[i+1:i+5])[0])&0xffffffff; i+=5; continue
    i+=1
NREL=len(rel)
lin=[(a,s) for (a,s,m,o) in mdl.disasm_lite(buf,TVA)]
size=dict(lin); starts=set(size)
print("measured: rel32 sites=%d, .text instruction starts=%d"%(NREL,len(lin)))
chk('S1 rel32 site count recorded (not asserted against guess)', True, str(NREL))
# --- genuine 32-bit immediate / displacement fields at real instruction starts, window only
PTR=[]
for a in sorted(starts):
    if not (LO<=a<HI): continue
    ins=dec1(a)
    if ins is None: continue
    if ins.mnemonic in ('call','jmp') and a in rel: continue
    found=set()
    for op in ins.operands:
        if op.type==capstone.x86.X86_OP_IMM and op.size==4:
            v=op.imm&0xffffffff
            if LO<=v<HI: found.add((v,'imm32'))
        elif op.type==capstone.x86.X86_OP_MEM and op.mem.disp!=0 and op.mem.base==0 and op.mem.index==0:
            v=op.mem.disp&0xffffffff
            if LO<=v<HI: found.add((v,'disp32'))
    for v,k in found:
        if v in TABS or isdata(v): continue
        PTR.append((a,v,k,ins.mnemonic,ins.op_str))
PTs=set(v for _,v,_,_,_ in PTR)
# --- control-flow roots
cf=set(t for t in rel.values() if LO<=t<HI)
for t,k in TABS.items():
    for j in range(k): cf.add(struct.unpack('<I',data[f2o(t)+4*j:f2o(t)+4*j+4])[0])
def reach(roots):
    seen=set(); work=list(roots)
    while work:
        a=work.pop()
        if a in seen or sec_of(a)!='text' or isdata(a) or a not in starts: continue
        seen.add(a); ins=dec1(a)
        if ins is None: continue
        m=ins.mnemonic; o=ins.op_str
        if m.startswith('ret'): continue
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
print()
print("model CF-only : reachable=%d"%len(A))
print("model CF+ptr  : reachable=%d  (pointer roots add %d)"%(len(B),len(PTs-A)))
print()
print("=== genuine pointer fields into window (%d) ==="%len(PTR))
for a,v,k,m,o in PTR:
    print("   %08x  %-5s -> 0x%08x   %s %s"%(a,k,v,m,o))
print()
def runs_of(seen):
    unr=[a for a,_ in lin if LO<=a<HI and a not in seen and not isdata(a)]
    r=[]
    for a in unr:
        if r and r[-1][1]==a: r[-1][1]=a+size[a]
        else: r.append([a,a+size[a]])
    return r
for nm,seen in (('CF-only',A),('CF+ptr',B)):
    r=runs_of(seen)
    big=[(s,e) for s,e in r if e-s>=16 and dec1(s) and dec1(s).mnemonic!='nop']
    print("=== %s: unreachable runs=%d bytes=%d ; non-nop runs>=16B = %d"%(nm,len(r),sum(e-s for s,e in r),len(big)))
    for s,e in big:
        ins=dec1(s)
        print("     %08x..%08x (%5d B)  %-18s %s %s"%(s,e,e-s,ins.bytes.hex(),ins.mnemonic,ins.op_str))
    print()
# --- verify each surviving prologue candidate: is it targeted by anything at all?
CAND=[0x7c5e7e,0x7c6072,0x7c6c79,0x7c6e94,0x7c70c4,0x7c726a]
print("=== six non-nop residual candidates: reference census ===")
whole_all=[(struct.unpack('<I',data[o:o+4])[0],o) for o in range(0,len(data)-4)]
for c in CAND:
    rels=[h for h,v in rel.items() if v==c]
    raws=[o for v,o in whole_all if v==c]
    # which of the raw hits are at genuine imm32/disp32 fields
    gen=[]
    for o in raws:
        va=None
        if 0x1000<=o<0x3e1000: va=TVA+(o-0x1000)
        elif 0x3e1000<=o<0x411000: va=0x7e1000+(o-0x3e1000)
        elif 0x412000<=o<0x47e000: va=0x812000+(o-0x412000)
        if va is None: continue
        for s in range(max(TVA,va-8),va+1):
            if s not in starts and sec_of(s)=='text': continue
            if sec_of(s)!='text': continue
            ins=dec1(s)
            if ins and ins.address<=va<ins.address+ins.size:
                for op in ins.operands:
                    if op.type==capstone.x86.X86_OP_IMM and op.size==4 and (op.imm&0xffffffff)==c: gen.append((s,'imm32')); break
                    if op.type==capstone.x86.X86_OP_MEM and op.mem.disp!=0 and op.mem.base==0 and op.mem.index==0 and (op.mem.disp&0xffffffff)==c: gen.append((s,'disp32')); break
                break
    print("   0x%08x  rel32=%d  raw-dword-hits=%d  genuine-fields=%s"%(c,len(rels),len(raws),[(hex(x),k) for x,k in gen]))
print()
chk('N1 0x7c7371 reachable', 0x7c7371 in B)
chk('N2 0x7c6e94 has a genuine stored field at 0x7be7c1', any(a==0x7be7c1 for a,v,_,_,_ in PTR), str([hex(a) for a,v,_,_,_ in PTR if v==0x7c6e94]))
chk('N3 0x7c5d92 has zero rel32 sites', 0==sum(1 for v in rel.values() if v==0x7c5d92))
chk('N4 all 8 table targets are instruction starts', all(v in starts for t,k in TABS.items() for v in [struct.unpack('<I',data[f2o(t)+4*j:f2o(t)+4*j+4])[0] for j in range(k)]))
print()
print("FAIL count:",len(fails),fails)
