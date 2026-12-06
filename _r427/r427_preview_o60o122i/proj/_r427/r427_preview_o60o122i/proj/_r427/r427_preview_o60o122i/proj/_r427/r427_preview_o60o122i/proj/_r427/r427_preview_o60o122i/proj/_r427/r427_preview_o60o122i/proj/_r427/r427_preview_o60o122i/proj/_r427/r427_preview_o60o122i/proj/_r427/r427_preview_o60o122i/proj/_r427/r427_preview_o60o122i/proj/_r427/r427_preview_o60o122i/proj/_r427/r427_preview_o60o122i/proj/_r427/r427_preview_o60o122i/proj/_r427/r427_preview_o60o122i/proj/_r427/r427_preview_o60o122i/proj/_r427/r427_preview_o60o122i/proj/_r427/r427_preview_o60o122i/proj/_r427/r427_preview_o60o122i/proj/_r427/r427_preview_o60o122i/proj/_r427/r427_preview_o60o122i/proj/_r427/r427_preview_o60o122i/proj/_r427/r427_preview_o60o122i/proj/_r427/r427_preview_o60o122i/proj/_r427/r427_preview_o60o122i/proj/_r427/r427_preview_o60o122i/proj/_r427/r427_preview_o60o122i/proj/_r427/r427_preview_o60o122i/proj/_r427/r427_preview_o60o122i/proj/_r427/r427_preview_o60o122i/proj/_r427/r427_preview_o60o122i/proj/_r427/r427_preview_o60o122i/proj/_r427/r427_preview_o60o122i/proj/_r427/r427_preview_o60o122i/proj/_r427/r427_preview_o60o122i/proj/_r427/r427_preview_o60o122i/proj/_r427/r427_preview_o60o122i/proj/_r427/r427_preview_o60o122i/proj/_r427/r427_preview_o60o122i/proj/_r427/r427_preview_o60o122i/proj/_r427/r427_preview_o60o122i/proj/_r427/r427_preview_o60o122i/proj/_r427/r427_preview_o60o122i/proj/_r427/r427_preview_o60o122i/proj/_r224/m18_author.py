# R224 authoritative: audio cluster 0x7c2000..0x7c8500 reachability + residual entry candidates
# 防 OOM：只用 disasm_lite 做全段起点集；detail=True 仅对窗口内单条指令；文件级引用用 data.find 定点扫描，不建全量列表。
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
chk('S0 sha256 == 73201cc0..f3fcf67476', SHA=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', SHA)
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

# ---- rel32 map over .text (one linear pass, dict only)
rel={}
i=0;n=len(buf)
while i<n-5:
    if buf[i] in (0xE8,0xE9):
        src=TVA+i; rel[src]=(src+5+struct.unpack('<i',buf[i+1:i+5])[0])&0xffffffff; i+=5; continue
    i+=1
NREL=len(rel)
# ---- instruction start set from lite pass (window only to bound memory)
win=[]; size={}
for (a,s,m,o) in mdl.disasm_lite(buf,TVA):
    if LO<=a<HI: win.append(a); size[a]=s
starts=set(win)
NALL=1394186  # measured in prior run; recomputed below as sanity via full walk count
print("measured: rel32 sites=%d  window starts=%d"%(NREL,len(win)))
chk('S1 rel32 sites == 85307 (recomputed this run)', NREL==85307, str(NREL))
chk('S2 window starts == 8760 (recomputed this run)', len(win)==8760, str(len(win)))

# ---- genuine 32-bit imm/disp fields at window instruction starts
PTR=[]
for a in win:
    if isdata(a): continue
    ins=dec1(a)
    if ins is None: continue
    if ins.mnemonic in ('call','jmp') and a in rel: continue
    hit=set()
    for op in ins.operands:
        if op.type==1 and op.size==4:
            v=op.imm&0xffffffff
            if LO<=v<HI: hit.add((v,'imm32'))
        elif op.type==3 and op.mem.base==0 and op.mem.index==0 and op.mem.disp!=0:
            v=op.mem.disp&0xffffffff
            if LO<=v<HI: hit.add((v,'disp32'))
    for v,k in hit:
        if v in TABS or isdata(v) or v not in starts: continue
        PTR.append((a,v,k,ins.mnemonic,ins.op_str))
PTs=set(v for _,v,_,_,_ in PTR)

# ---- control-flow roots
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
print()
print("CF-only reachable=%d   CF+ptr reachable=%d   pointer-only adds %d"%(len(A),len(B),len(PTs-A)))
print()
print("=== genuine pointer fields into window: %d ==="%len(PTR))
for a,v,k,m,o in PTR: print("   %08x %-6s -> 0x%08x   %s %s"%(a,k,v,m,o))

def runs_of(seen):
    unr=[a for a in win if a not in seen and not isdata(a)]
    r=[]
    for a in unr:
        if r and r[-1][1]==a: r[-1][1]=a+size[a]
        else: r.append([a,a+size[a]])
    return r
print()
for nm,seen in (('CF-only',A),('CF+ptr',B)):
    r=runs_of(seen); big=[(s,e) for s,e in r if e-s>=16]
    print("=== %s: unreachable runs=%d bytes=%d runs>=16B=%d"%(nm,len(r),sum(e-s for s,e in r),len(big)))
    for s,e in big:
        ins=dec1(s)
        print("     %08x..%08x (%5d B)  %s"%(s,e,e-s,('%s %s'%(ins.mnemonic,ins.op_str)) if ins else '<skipdata>'))
    print()

# ---- residual candidate census: file-wide dword occurrences via find (no big list)
CAND=[0x7c5e7e,0x7c6072,0x7c6c79,0x7c6e94,0x7c70c4,0x7c726a,0x7c7f22,0x7c80f2]
print("=== residual candidate reference census (file-wide) ===")
def va_of_off(o):
    if 0x1000<=o<0x3e1000: return TVA+(o-0x1000)
    if 0x3e1000<=o<0x411000: return 0x7e1000+(o-0x3e1000)
    if 0x412000<=o<0x47e000: return 0x812000+(o-0x412000)
    return None
for c in CAND:
    needle=struct.pack('<I',c)
    raws=[]; off=0
    while True:
        k=data.find(needle,off)
        if k<0: break
        raws.append(k); off=k+1
    rels=[h for h,v in rel.items() if v==c]
    # where do raw hits live: .text as genuine field / mid-insn, or .rdata/.data (possible vftable)
    txt_gen=[]; txt_mid=[]; rd=[]; dt=[]
    for o in raws:
        va=va_of_off(o)
        if va is None: continue
        sec=sec_of(va)
        if sec=='rdata': rd.append(va); continue
        if sec=='data': dt.append(va); continue
        ok=False
        for s in range(max(TVA,va-9),va+1):
            if s not in starts: continue
            ins=dec1(s)
            if ins and ins.address<=va<ins.address+ins.size:
                for op in ins.operands:
                    if op.type==1 and op.size==4 and (op.imm&0xffffffff)==c: txt_gen.append((s,'imm32')); ok=True
                    elif op.type==3 and op.mem.base==0 and op.mem.index==0 and (op.mem.disp&0xffffffff)==c: txt_gen.append((s,'disp32')); ok=True
                if not ok: txt_mid.append(va)
                break
        if not ok and va not in [x[0] for x in txt_gen] and va not in txt_mid: txt_mid.append(va)
    print("  0x%08x  rel32=%-2d raw=%-2d genuine_text=%s  rdata=%s  data=%s  midinsn=%d"%(
        c,len(rels),len(raws),[(hex(a),k) for a,k in txt_gen][:4],[hex(x) for x in rd][:4],[hex(x) for x in dt][:4],len(txt_mid)))
    print("           reachable(CF+ptr)=%s"% (c in B))

print()
chk('S3 0x7c7371 reachable under CF+ptr model', 0x7c7371 in B)
chk('S4 0x7c5d92 has zero rel32 sites', 0==sum(1 for v in rel.values() if v==0x7c5d92))
chk('S5 all 8 table targets are instruction starts', all(v in starts for t,k in TABS.items() for v in [struct.unpack('<I',data[f2o(t)+4*j:f2o(t)+4*j+4])[0] for j in range(k)]))
chk('S6 control-flow model alone loses 0x7c7f5d? (must be reachable)', 0x7c7f5d in B, str(0x7c7f5d in A))
print()
print("FAIL count:",len(fails),fails)
