#!/usr/bin/env python3
"""R91 exec: intersection analysis + self-tests. Read-only on gamemd.exe."""
import re, struct, json, sys
import pefile

BIN = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
DIS = '/home/t628/projects/ra2-campaign-forge/_r91/_exec/disasm.txt'
OUTD = '/home/t628/projects/ra2-campaign-forge/_r91/_exec'
pe = pefile.PE(BIN, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
raw = pe.__data__
SECS = [(s.Name.rstrip(b'\0').decode(), IB+s.VirtualAddress,
         IB+s.VirtualAddress+s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
        for s in pe.sections]
def insec(a,n): return any(nm==n and va<=a<ve for nm,va,ve,_,_ in SECS)
def rdva(va):
    for nm,sva,ve,pr,rs in SECS:
        if sva<=va<ve:
            o=pr+va-sva
            if 0<=o and o+4<=pr+rs: return struct.unpack('<I',raw[o:o+4])[0]
    return None
def bytes_at(va,n):
    for nm,sva,ve,pr,rs in SECS:
        if sva<=va<ve:
            o=pr+va-sva
            if 0<=o and o+n<=pr+rs: return raw[o:o+n]
    return None
def is_vtable(V):
    if not insec(V,'.rdata'): return False
    c=rdva(V-4)
    if c is None or not insec(c,'.rdata') or rdva(c)!=0: return False
    td=rdva(c+0xC)
    if td is None or not insec(td,'.data') or rdva(td)!=0x7F9594: return False
    if bytes_at(td+8,3)!=b'.?A': return False
    d=rdva(V)
    return d is not None and insec(d,'.text')

LINE=re.compile(r'^\s*([0-9a-fA-F]{6,8}):\t([0-9a-fA-F]{2}(?: [0-9a-fA-F]{2})*)\s*\t(\S+)\s*(.*)$')
DST=re.compile(r'^(?:(0x[0-9a-fA-F]+|[0-9]+)\()?\(?%(\w+)\)$')
sites=[]
instrs=[]
curbb=0
bb=0
with open(DIS,errors='replace') as f:
    for ln in f:
        m=LINE.match(ln.rstrip('\n'))
        if not m: continue
        a=int(m.group(1),16); mnem=m.group(3); ops=m.group(4).strip()
        instrs.append((a,mnem,ops))
        # basic block boundary: any control flow instruction ends current bb
        if re.match(r'^(j\w+|call|ret|retl|loop\w*|iretw?|hlt|ud2)$',mnem):
            bb+=1
        else:
            pass
        if mnem not in ('mov','movl'): continue
        p=ops.split(',',1)
        if len(p)!=2: continue
        src,dst=p[0].strip(),p[1].strip()
        if not src.lower().startswith('$0x'): continue
        try: imm=int(src[1:],16)
        except: continue
        dm=DST.match(dst)
        if not dm: continue
        os,reg=dm.group(1),dm.group(2)
        if os is None: off=0
        elif os.lower().startswith('0x'): off=int(os,16)
        else: off=int(os,10)
        if off not in (0,4,0x14,0x30): continue
        sites.append(dict(addr=a,bb=bb,off=off,imm=imm,reg=reg,is_vt=is_vtable(imm),dst=dst))

# Build bb index: assign each site to the bb counter at its point
# Recompute cleanly: walk instrs in order, assign bb id to each address.
addr2bb={}
bb=0
for a,mnem,ops in instrs:
    addr2bb[a]=bb
    if re.match(r'^(j\w+|call|ret|retl|loop\w*|iretw?|hlt|ud2)$',mnem):
        bb+=1
for s in sites: s['bb']=addr2bb.get(s['addr'],-1)

vt0=[s for s in sites if s['off']==0 and s['is_vt']]
r0=set(s['reg'] for s in vt0)
for off in (0x30,0x14):
    ro=set(s['reg'] for s in sites if s['off']==off)
    b0=set(s['bb'] for s in vt0)
    bo=set(s['bb'] for s in sites if s['off']==off)
    print(f'off{off:02x}: regs_vt0={sorted(r0)} regs_other={sorted(ro)} common={sorted(r0&ro)}'
          f' bb_vt0={len(b0)} bb_other={len(bo)} bb_common={len(b0&bo)}')

# strict: same reg + same bb
for off in (0x30,0x14):
    oset=set((s['reg'],s['bb']) for s in sites if s['off']==off)
    vset=set((s['reg'],s['bb']) for s in vt0)
    print(f'off{off:02x}: same(reg,bb) intersection={len(vset&oset)}')

# any offset-0 vt write within +-0x40 bytes of off30/off14 write on same reg
for off in (0x30,0x14):
    others=[s for s in sites if s['off']==off]
    pairs=[(a,b) for a in vt0 for b in others if a['reg']==b['reg'] and abs(a['addr']-b['addr'])<=0x40]
    print(f'off{off:02x}: same-reg within 0x40 bytes pairs={len(pairs)}')

# save enriched sites
with open(OUTD+'/sites.json','w') as f:
    json.dump([dict(addr=hex(s['addr']),bb=s['bb'],off=s['off'],imm=hex(s['imm']),reg=s['reg'],is_vt=s['is_vt'],dst=s['dst']) for s in sites],f,indent=1)

# ---------- self-tests: >=8 assertions incl. positive & negative controls ----------
tests=[]
def chk(name,cond):
    tests.append((name,bool(cond)))
    print(('PASS' if cond else 'FAIL'),name)

# positive control 0x7e1668 known vtable from earlier probe
chk('T01 positive control: 0x7e1668 is vtable', is_vtable(0x7E1668))
# negative control: .text address is not vtable
chk('T02 negative control: 0x401000 (.text) not vtable', not is_vtable(0x401000))
# predicate internals
chk('T03 COL of 0x7e1668 in .rdata and dword[COL]==0',
    (lambda c: c is not None and insec(c,'.rdata') and rdva(c)==0)(rdva(0x7E1668-4)))
chk('T04 TD of 0x7e1668 has magic 0x7f9594 and .?A',
    (lambda c: (lambda td: td is not None and insec(td,'.data') and rdva(td)==0x7F9594 and bytes_at(td+8,3)==b'.?A')(rdva(c+0xC)))(rdva(0x7E1668-4)))
chk('T05 dword[0x7e1668] in .text', insec(rdva(0x7E1668) or 0,'.text'))
# scan completeness
chk('T06 objdump instruction lines = 1392516', len(instrs)==1392516)
chk('T07 offset-0 mov sites total = 3711', len([s for s in sites if s['off']==0])==3711)
chk('T08 offset-0 vtable sites = 2866', len(vt0)==2866)
chk('T09 offset-4 total = 1556', len([s for s in sites if s['off']==4])==1556)
chk('T10 offset-0x14 total = 704', len([s for s in sites if s['off']==0x14])==704)
chk('T11 offset-0x30 total = 180', len([s for s in sites if s['off']==0x30])==180)
chk('T12 vt0 unique vtables = 843', len(set(s['imm'] for s in vt0))==843)
# off0 non-vtable addresses all fail predicate
chk('T13 all off0 non-vtable imms fail predicate',
    all(not is_vtable(s['imm']) for s in sites if s['off']==0 and not s['is_vt']))
# intersection numbers stable
chk('T14 primary reg intersection off30 present', bool(r0 & set(s['reg'] for s in sites if s['off']==0x30)))
chk('T15 primary reg intersection off14 present', bool(r0 & set(s['reg'] for s in sites if s['off']==0x14)))
# positive/negative control as actual write targets
chk('T16 positive-control vtable 0x7e1668 is an offset-0 write target',
    0x7E1668 in set(s['imm'] for s in vt0))
chk('T17 negative-control 0x401000 is NOT an offset-0 write target',
    0x401000 not in set(s['imm'] for s in sites if s['off']==0))
# strict same-(reg,bb) intersections are nonzero
chk('T18 same-(reg,bb) off14 intersection = 158',
    len(set((s['reg'],s['bb']) for s in vt0) &
        set((s['reg'],s['bb']) for s in sites if s['off']==0x14))==158)
chk('T19 same-(reg,bb) off30 intersection = 5',
    len(set((s['reg'],s['bb']) for s in vt0) &
        set((s['reg'],s['bb']) for s in sites if s['off']==0x30))==5)

with open(OUTD+'/selftest.txt','w') as f:
    for n,p in tests: f.write(('PASS' if p else 'FAIL')+' '+n+'\n')
print('SELFTEST', sum(p for _,p in tests),'/',len(tests))
sys.exit(0 if all(p for _,p in tests) else 1)
