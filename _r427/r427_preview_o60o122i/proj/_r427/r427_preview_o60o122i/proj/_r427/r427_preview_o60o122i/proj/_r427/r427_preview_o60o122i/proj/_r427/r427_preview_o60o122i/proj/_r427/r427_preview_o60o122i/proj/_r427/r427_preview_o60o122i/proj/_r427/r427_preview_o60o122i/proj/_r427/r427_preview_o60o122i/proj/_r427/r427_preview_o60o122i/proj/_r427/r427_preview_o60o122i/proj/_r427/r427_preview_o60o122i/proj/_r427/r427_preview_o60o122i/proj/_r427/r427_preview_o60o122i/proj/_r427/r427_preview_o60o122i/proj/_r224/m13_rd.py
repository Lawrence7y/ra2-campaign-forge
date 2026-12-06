import capstone,struct,collections
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
LO,HI=0x7c2000,0x7c8500
TABS={0x7c6b58:4,0x7c6b38:8,0x7c7778:4,0x7c7758:8,0x7c7b3c:4,0x7c7b1c:8,0x7c7f10:4,0x7c7ef0:8}
# data regions = union of table byte ranges + the 94-byte nop pad found at 0x7c7b1b..0x7c7b79? no: tables only
DATAREG=[]
for t,k in TABS.items(): DATAREG.append((t,t+4*k))
def isdata(a):
    if any(s<=a<e for s,e in DATAREG): return True
    # dispatch stub 6-byte 'ff 24 9d <disp32>' bodies: the disp32 inside is data-in-instruction, handled by decoding whole insn
    return False
def dec1(a):
    for i in md.disasm(data[f2o(a):f2o(a)+16],a):
        return i
    return None
# roots: external e8/e9 targets, plus table entries, plus entry 0x7c7371
ext=collections.defaultdict(list)
i=0;n=len(buf)
while i<n-5:
    b=buf[i]
    if b in (0xE8,0xE9):
        src=TVA+i; t=(src+5+struct.unpack('<i',buf[i+1:i+5])[0])&0xffffffff
        ext[t].append(src); i+=5; continue
    i+=1
roots=set(t for t in ext if LO<=t<HI and any(not(LO<=s<HI) for s in ext[t]))
for t,k in TABS.items():
    for j in range(k): roots.add(struct.unpack('<I',data[f2o(t)+4*j:f2o(t)+4*j+4])[0])
seen={}; work=list(roots); unresolved=[]; targets=collections.defaultdict(set)
while work:
    a=work.pop()
    if a in seen: continue
    if not (LO<=a<HI):
        continue
    if isdata(a):
        continue
    ins=dec1(a)
    if ins is None:
        unresolved.append(a); continue
    seen[a]=ins
    m=ins.mnemonic; o=ins.op_str
    if m.startswith('ret'): continue
    if m=='jmp':
        if 'dword ptr [' in o and '*4' in o and '+' in o:
            base=int(o[o.rindex('+')+1:o.rindex(']')],16)
            if base in TABS:
                for j in range(TABS[base]):
                    work.append(struct.unpack('<I',data[f2o(base)+4*j:f2o(base)+4*j+4])[0])
                continue
        try:
            work.append(int(o,16)); continue
        except: 
            unresolved.append(('indjmp',a,o)); continue
    if m.startswith('j'):
        try: work.append(int(o.split()[0],16))
        except: pass
        work.append(a+ins.size); continue
    work.append(a+ins.size)
print("roots=%d  decoded insns=%d  unresolved=%s"%(len(roots),len(seen),[hex(x) if isinstance(x,int) else x for x in unresolved][:6]))
# unreachable = linear-disasm starts in window not in seen
lite=list(md.disasm_lite(buf,TVA))
lin=[(a,s) for (a,s,m,o) in lite if LO<=a<HI]
unr=[a for a,s in lin if a not in seen and not isdata(a)]
print("linear starts in window=%d  unreachable=%d"%(len(lin),len(unr)))
# cluster unreachable into runs (contiguous by linear order, skipping data)
runs=[]
prev=None
for a in unr:
    if prev is not None and prev_end==a: runs[-1][1]=a+seen_size.get(a,1)
    else: runs.append([a,a+ (dict(lin).get(a,1))])
    prev=a; prev_end=runs[-1][1]
seen_size=dict(lin)
tot=0
print("unreachable runs=%d"%len(runs))
for s,e in runs:
    tot+=e-s
    if e-s>=4:
        ins=dec1(s)
        print("  %08x..%08x (%4d B)  %-16s %s %s"%(s,e,e-s,ins.bytes.hex(),ins.mnemonic,ins.op_str))
print("unreachable bytes(>=4B runs shown above), total all runs=",tot)
