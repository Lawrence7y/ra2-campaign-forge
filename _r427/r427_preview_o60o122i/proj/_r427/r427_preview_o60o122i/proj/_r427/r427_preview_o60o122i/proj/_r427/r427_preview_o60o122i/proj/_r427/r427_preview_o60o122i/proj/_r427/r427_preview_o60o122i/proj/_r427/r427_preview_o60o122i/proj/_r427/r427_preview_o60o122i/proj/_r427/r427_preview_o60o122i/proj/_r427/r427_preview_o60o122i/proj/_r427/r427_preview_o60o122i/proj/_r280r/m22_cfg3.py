import re,struct,pefile
ROOT='/home/t628/projects/ra2-campaign-forge'; PE=ROOT+'/ra2bench/gamemd.exe'
rows=[]
for ln in open(ROOT+'/_r281_lead/insn.tsv'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    rows.append((a,p[1],p[2],p[3].strip()))
rows.sort(); IDX={r[0]:i for i,r in enumerate(rows)}
LO,HI=0x52d9a0,0x52e816
BS={r[0]:r for r in rows if LO<=r[0]<=HI}
pe=pefile.PE(PE,fast_load=True); pe.parse_data_directories()
SEC=[(s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def rd(va,n):
    for b,vs,raw,rs in SEC:
        if b<=va<b+vs:
            if (va-b)>=rs: return None
            f=open(PE,'rb'); f.seek(raw+(va-b)); d=f.read(n); f.close()
            return d if len(d)==n else None
    return None
JT=0x52eb58
tbl=[struct.unpack('<I',rd(JT+4*i,4))[0] for i in range(19)]
print("=== 0x52eb58 table 19 entries ===")
for i,t in enumerate(tbl): print("   idx%-2d esi=%-4d -> %#x"%(i,i-1,t))
def succ(a):
    r=BS[a]; m,o=r[2],r[3]
    i=IDX[a]; nxt=rows[i+1][0] if i+1<len(rows) else None
    out=[]
    if m=='ret': return out
    if m=='jmp':
        if o.startswith('dword ptr [eax*4 + 0x52eb58'): return [t for t in tbl if LO<=t<=HI]
        if re.match(r'^0x[0-9a-f]+$',o): return [int(o,16)] if LO<=int(o,16)<=HI else []
        return []
    if m.startswith('j') and re.match(r'^0x[0-9a-f]+$',o):
        t=int(o,16)
        if LO<=t<=HI: out.append(t)
        if nxt is not None and LO<=nxt<=HI: out.append(nxt)
        return out
    if nxt is not None and LO<=nxt<=HI: out.append(nxt)
    return out
seen={LO}; st=[LO]
while st:
    a=st.pop()
    for s in succ(a):
        if s not in seen: seen.add(s); st.append(s)
print()
print("=== reachable (with jump table): %d / %d ==="%(len(seen),len(BS)))
for t in (0x52db33,0x52db40,0x52dce8,0x52dd08,0x52dd10,0x52dd2a,0x52e96a,0x52dc3b):
    print("   %#x reachable=%s"%(t,t in seen))
print()
print("=== path to 0x52db40 must pass 0x52db33? ===")
st=[(LO,False)]; vis=set(); avoid=False
while st:
    a,v=st.pop()
    if a==0x52db40:
        if not v: avoid=True
        continue
    for s in succ(a):
        k=(s, v or a==0x52db33)
        if k not in vis: vis.add(k); st.append(k)
print("   exists path avoiding 0x52db33:",avoid)
print()
print("=== bit1 setter 0x52dd10 gated by 0x52dce8 test 4 (bit2)? chain ===")
for a,b,m,o in rows:
    if 0x52dce8<=a<=0x52dd12: print("   %#x %-6s %s"%(a,m,o))
