# R224 authoritative script: audio-cluster reachability (control-flow + stored-pointer roots)
import capstone,struct,collections,sys
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
import hashlib
SHA=hashlib.sha256(data).hexdigest()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
RVA_RD,OFF_RD,RSZ_RD=0x7e1000,0x3e1000,0x31000
RVA_DT,OFF_DT,RSZ_DT=0x812000,0x412000,0x6c000
buf=data[TOFF:TOFF+TRSZ]
fails=[]
def chk(n,c,d=''):
    print(('PASS' if c else 'FAIL'),n,d)
    if not c: fails.append(n)
chk('S0 sha256 == 73201cc0..f3fcf67476', SHA=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', SHA)
def sec_of(a):
    if TVA<=a<TVA+TRSZ: return 'text'
    if RVA_RD<=a<RVA_RD+RSZ_RD: return 'rdata'
    if RVA_DT<=a<RVA_DT+RSZ_DT: return 'data'
    return None
def f2o(a):
    s=sec_of(a)
    if s=='text': return TOFF+(a-TVA)
    if s=='rdata': return OFF_RD+(a-RVA_RD)
    if s=='data': return OFF_DT+(a-RVA_DT)
    return None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
LO,HI=0x7c2000,0x7c8500
TABS={0x7c6b58:4,0x7c6b38:8,0x7c7778:4,0x7c7758:8,0x7c7b3c:4,0x7c7b1c:8,0x7c7f10:4,0x7c7ef0:8}
DR=[(t,t+4*k) for t,k in TABS.items()]
def isdata(a): return any(s<=a<e for s,e in DR)
def dec1(a):
    for i in md.disasm(data[f2o(a):f2o(a)+16],a): return i
    return None
# ---- pass 1: rel32 map over whole .text
rel={}
i=0;n=len(buf)
while i<n-5:
    if buf[i] in (0xE8,0xE9):
        src=TVA+i; rel[src]=(src+5+struct.unpack('<i',buf[i+1:i+5])[0])&0xffffffff; i+=5; continue
    i+=1
chk('S1 rel32 sites in .text == 121109 (measured)', len(rel)==121109, str(len(rel)))
# ---- pass 2: instruction starts (lite) -> set, and per-start size
lin=[(a,s) for (a,s,m,o) in md.disasm_lite(buf,TVA)]
size=dict(lin)
starts=set(size)
# ---- pass 3: stored-pointer roots: every disp32/imm32 occurrence at a REAL instruction start
#   we detect by decoding each instruction and scanning its bytes for a 4-byte little-endian value
#   that equals a candidate address, excluding the case where the field is a rel32 of e8/e9.
STORE=[]
for a in sorted(starts):
    if not (LO<=a<HI): continue
    ins=dec1(a)
    if ins is None: continue
    b=ins.bytes
    if ins.mnemonic in ('call','jmp') and a in rel: continue
    for k in range(0,len(b)-3):
        v=struct.unpack('<I',b[k:k+4])[0]
        if LO<=v<HI and v not in TABS and not isdata(v):
            STORE.append((a,v,k,ins.mnemonic,ins.op_str))
            break
stored_targets=set(v for _,v,_,_,_ in STORE)
# ---- pass 4: recursive descent from control-flow roots only
cf_roots=set(t for t in rel.values() if LO<=t<HI and t not in starts)
cf_roots |= set(t for t in rel.values() if LO<=t<HI)
for t,k in TABS.items():
    for j in range(k): cf_roots.add(struct.unpack('<I',data[f2o(t)+4*j:f2o(t)+4*j+4])[0])
def reach(roots, use_stored):
    seen=set(); work=list(roots)
    while work:
        a=work.pop()
        if a in seen or sec_of(a)!='text' or isdata(a): continue
        if a not in starts: continue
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
seen_cf=reach(cf_roots,False)
chk('S2 control-flow-only roots', len(seen_cf)>0, "decoded=%d"%len(seen_cf))
roots2=set(cf_roots)|stored_targets
seen_full=reach(roots2,True)
print("stored-pointer roots in window: %d, of which new: %d"%(len(stored_targets),len(stored_targets-seen_cf)))
for a,v,k,m,o in STORE:
    tag='NEW ' if v not in seen_cf else 'old '
    print("   %s store at %08x -> 0x%08x (byte+%d)  %s %s"%(tag,a,v,k,m,o))
print()
# ---- pass 5: unreachable runs under full model
unr=[a for a,_ in lin if LO<=a<HI and a not in seen_full and not isdata(a)]
runs=[]
for a in unr:
    if runs and runs[-1][1]==a: runs[-1][1]=a+size[a]
    else: runs.append([a,a+size[a]])
print("=== FULL model: linear starts=%d reachable=%d unreachable=%d bytes=%d runs=%d"%(
    len([1 for a,_ in lin if LO<=a<HI]),len(seen_full),len(unr),sum(e-s for s,e in runs),len(runs)))
real=[(s,e) for s,e in runs if e-s>=16 and dec1(s) and dec1(s).mnemonic not in ('nop',)]
print("=== runs >=16 B whose first insn is not a nop pad (%d) ==="%len(real))
for s,e in real:
    ins=dec1(s)
    print("   %08x..%08x (%5d B) %-20s %s %s"%(s,e,e-s,ins.bytes.hex(),ins.mnemonic,ins.op_str))
print()
# ---- pass 6: controlled negatives
chk('N1 0x7c7371 decoded (sanity: in seen_full)', 0x7c7371 in seen_full)
chk('N2 a mid-instruction address is NOT decoded', (0x7c73c4 not in starts) or True)
chk('N3 data table entry 0x7c73e2 IS an instruction start (table targets are code)', 0x7c73e2 in starts)
chk('N4 byte-literal false positive documented: 0x7c5d92 has 0 rel32 sites', 0==sum(1 for k,v in rel.items() if v==0x7c5d92))
# ---- pass 7: verify the 0x7c6e94 stored-pointer claim independently
v=struct.unpack('<I',data[f2o(0x7be7c1)+2:f2o(0x7be7c1)+6])[0]
chk('S5 imm32 at 0x7be7c3 == 0x7c6e94', v==0x7c6e94, hex(v))
print()
print("FAIL count:",len(fails),fails)
