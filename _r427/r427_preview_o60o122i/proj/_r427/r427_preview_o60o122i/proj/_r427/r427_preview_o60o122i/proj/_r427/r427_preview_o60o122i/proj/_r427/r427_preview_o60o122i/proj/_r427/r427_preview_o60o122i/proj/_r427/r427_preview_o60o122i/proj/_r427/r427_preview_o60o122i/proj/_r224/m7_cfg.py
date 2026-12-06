import capstone,struct,collections
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
LO,HI=0x7c2000,0x7c8500
# base instruction set in window
ins={}
for i in md.disasm(data[f2o(LO):f2o(HI)],LO):
    ins[i.address]=(i.size,i.mnemonic,i.op_str,i.bytes)
starts=sorted(ins)
sset=set(starts)
def nxt(a):
    s=ins[a][0]; n=a+s
    return n if n in sset else None
# external roots: e8/e9 rel32 from anywhere landing in [LO,HI)
ext=collections.defaultdict(list)
i=0;n=len(buf)
while i<n-5:
    b=buf[i]
    if b in (0xE8,0xE9):
        src=TVA+i; t=(src+5+struct.unpack('<i',buf[i+1:i+5])[0])&0xffffffff
        if LO<=t<HI: ext[t].append((src,'e8' if b==0xE8 else 'e9'))
        i+=5; continue
    i+=1
# JMP-table entries (8 tables in window read from .text)
tabs={0x7c6b58:4,0x7c6b38:8,0x7c7778:4,0x7c7758:8,0x7c7b3c:4,0x7c7b1c:8,0x7c7f10:4,0x7c7ef0:8}
tgt_tab=set()
for t,k in tabs.items():
    for j in range(k):
        tgt_tab.add(struct.unpack('<I',data[f2o(t)+4*j:f2o(t)+4*j+4])[0])
# all disp32-immediate dword tables referenced by "jmp dword[reg*4+imm]" inside window
for a in starts:
    m=ins[a][1]; o=ins[a][2]
    if m=='jmp' and 'dword ptr [' in o and '*4' in o:
        pass
# roots = external call/jmp targets (not from inside window) + table targets
roots=set()
for t,srcs in ext.items():
    if any(not (LO<=s<HI) for s,_ in srcs): roots.add(t)
roots |= (tgt_tab & sset)
print("roots:",len(roots),sorted(hex(x) for x in roots)[:8],"...")
# BFS
seen=set(); q=collections.deque(roots)
edges_missing=[]
while q:
    a=q.popleft()
    if a in seen: continue
    if a not in sset:
        edges_missing.append(a); continue
    seen.add(a)
    m=ins[a][1]; o=ins[a][2]
    if m=='ret' or m=='retn': continue
    if m=='jmp':
        if 'dword ptr [' in o and '*4' in o and '+' in o:
            try: base=int(o[o.rindex('+')+1:o.rindex(']')],16)
            except: base=None
            if base in tabs:
                for j in range(tabs[base]): 
                    t=struct.unpack('<I',data[f2o(base)+4*j:f2o(base)+4*j+4])[0]
                    q.append(t)
                continue
        try: q.append(int(o,16)); continue
        except: 
            continue
    if m.startswith('j'):
        try: q.append(int(o.split()[0],16))
        except: pass
        nx=nxt(a)
        if nx: q.append(nx)
        continue
    if m=='call':
        pass  # calls may not return but generally do; fallthrough
    nx=nxt(a)
    if nx: q.append(nx)
print("reachable instrs: %d / %d"%(len(seen),len(starts)))
unr=[a for a in starts if a not in seen]
# group unreachable into contiguous runs by instruction index
runs=[]
for a in unr:
    if runs and starts.index(a)==starts.index(runs[-1][1])+1: runs[-1]=(runs[-1][0],a)
    else: runs.append((a,a))
print("unreachable runs: %d"%len(runs))
tot=0
for s,e in runs:
    lo=s; hi=e+ins[e][0]; tot+=hi-lo
    print("  %08x..%08x (%4d B) first: %-14s %s %s"%(lo,hi,hi-lo,ins[s][3].hex(),ins[s][1],ins[s][2]))
print("unreachable bytes total:",tot)
print("table targets that are not instruction starts:",[hex(x) for x in tgt_tab if x not in sset])
print("missing-edge targets:",[hex(x) for x in edges_missing][:10])
