import sys,re
TSV='_r281_lead/insn.tsv'
rows=[]
with open(TSV) as f:
    for ln in f:
        p=ln.rstrip('\n').split('\t')
        if len(p)<4: continue
        try: a=int(p[0],16)
        except: continue
        rows.append((a,p[1],p[2],p[3].strip()))
rows.sort()
addr=[r[0] for r in rows]
idx={r[0]:i for i,r in enumerate(rows)}
def at(a):
    i=idx.get(a)
    return rows[i] if i is not None else None
# function start heuristic: instruction whose preceding instruction is ret/jmp/nop-padding or is a call target
calltgt={}
for a,b,m,o in rows:
    if m=='call':
        m2=re.match(r'^0x([0-9a-f]+)$',o)
        if m2: calltgt.setdefault(int(m2.group(1),16),[]).append(a)
def find_start(a):
    # walk backward to a ret followed by padding, or to a call target
    i=idx[a]
    best=None
    j=i
    while j>0:
        j-=1
        pa,pb,pm,po=rows[j]
        if pa in calltgt and pa<=a:
            return pa,'calltarget'
        if pm=='ret':
            # next insn after ret non-nop => start
            k=j+1
            while k<len(rows) and rows[k][2]=='nop': k+=1
            if k<len(rows) and rows[k][0]<=a:
                return rows[k][0],'after_ret_pad'
            return None,'ret_end'
    return None,'none'
print("== function start resolution ==")
for t in (0x52f9f0,0x52f9f2,0x52f60b,0x52f620,0x52dd08,0x52dd10):
    st,how=find_start(t)
    print("  %#x -> start %s via %s" % (t, hex(st) if st else None, how))
st,_=find_start(0x52f9f0)
print("\n== direct call sites of function containing 0x52f9f0 (%#x) ==" % st)
cs=calltgt.get(st,[])
print("  count=%d %s" % (len(cs),[hex(x) for x in cs]))
# what about 0x52f60b being a call target?
print("\n== 0x52f60b as call target / as jmp target / as imm in data ==")
print("  calltarget:",[hex(x) for x in calltgt.get(0x52f60b,[])])
jt=[ (a,o) for a,b,m,o in rows if m in ('jmp','je','jne','ja','jb','jae','jbe','js','jns','jl','jg','jle','jge','jp','jnp') and o=='0x52f60b']
print("  branch targets:",[(hex(a)) for a,o in jt])
# occurrences of immediate 0x52f60b anywhere in operands
occ=[hex(a) for a,b,m,o in rows if '0x52f60b' in o]
print("  any operand mention of 0x52f60b:",occ[:20],"count=",len(occ))
# byte scan in file for pointer value 0x52f60b little endian
data=open('ra2bench/gamemd.exe','rb').read()
pat=(0x52f60b).to_bytes(4,'little')
hits=[]
p=0
while True:
    p=data.find(pat,p)
    if p<0: break
    hits.append(p); p+=1
print("  raw file dword==0x52f60b occurrences:",[hex(h) for h in hits][:20],"count=",len(hits))
pat2=(0x52f620).to_bytes(4,'little')
hits2=[]; p=0
while True:
    p=data.find(pat2,p)
    if p<0: break
    hits2.append(p); p+=1
print("  raw file dword==0x52f620 occurrences:",[hex(h) for h in hits2][:20],"count=",len(hits2))
print("\n== negative control: 0x52f5e1 (real start of previous fn) has direct calls? ==")
st2,_=find_start(0x52f5e1)
print("  start of 0x52f5e1:",hex(st2) if st2 else None,"calls=",[hex(x) for x in calltgt.get(st2,[])])
