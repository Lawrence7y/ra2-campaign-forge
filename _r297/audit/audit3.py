import pefile,collections,hashlib
BIN='ra2bench/gamemd.exe'; data=open(BIN,'rb').read()
pe=pefile.PE(BIN,fast_load=True); ib=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.VirtualAddress,s.Misc_VirtualSize,s.SizeOfRawData,s.PointerToRawData,s.Name.rstrip(b'\0').decode()) for s in pe.sections]
def raw(va,n):
    r=va-ib
    for v,vs,rs,p,nm in secs:
        if v<=r<v+max(vs,rs) and r-v<rs: return data[p+r-v:p+r-v+n]
rows=[]
for line in open('_r281_lead/insn.tsv',encoding='ascii',errors='replace'):
    q=line.rstrip('\n').split('\t')
    if len(q)<4: continue
    rows.append((int(q[0],16),q[1],q[2],q[3],len(q[1])//2))
byva={r[0]:r for r in rows}
print('row_at_7c8d20', byva.get(0x7c8d20))
print('row_at_5c5990', byva.get(0x5c5990), 'row_at_5d8730', byva.get(0x5d8730), 'row_at_5d8590', byva.get(0x5d8590))
def dump(lo,hi,label):
    print('--- %s %08x..%08x ---'%(label,lo,hi))
    for r in rows:
        if lo<=r[0]<hi: print('  %08x %-16s %-8s %s'%(r[0],r[1],r[2],r[3]))
dump(0x7c8e17,0x7c8e25,'0x7c8e17 new-like')
dump(0x7c93e8,0x7c9410,'0x7c93e8 free target')
dump(0x7c8b48,0x7c8b90,'0x7c8b48 qsort-like head')
# operand decomposition for 0x7c8d20
op=[r for r in rows if '0x7c8d20' in r[3]]
kinds=collections.Counter((r[2].split()[0] if r[2] else '') for r in op)
print('operand_rows',len(op),'mnemonic_hist',dict(kinds))
print('all_operand_rows',[(hex(r[0]),r[2],r[3]) for r in op if not r[2].startswith('call')])
# callers of 0x7c8b48 and 0x7c8e25
def e8tgt(r):
    if r[2].startswith('call') and len(r[1])==10 and r[1].startswith('e8'):
        rel=int.from_bytes(bytes.fromhex(r[1][2:]),'little',signed=True); return (r[0]+5+rel)&0xffffffff
for t in (0x7c8b48,0x7c8e25,0x7cb063,0x7cd9f5,0x7cda56,0x7c93e8):
    cs=[r[0] for r in rows if e8tgt(r)==t]
    print('callers_of_%08x = %d'%(t,len(cs)), [hex(x) for x in cs[:12]])
# destructor full 0x5c5990..0x5c59e0 already have; print which free is object
print('destructor_zero_fields', [ (hex(r[0]),r[3]) for r in rows if 0x5c5990<=r[0]<0x5c59e0 and r[3].startswith('dword ptr [esi')])
print('setter0xd_sites', [(hex(r[0]),r[3]) for r in rows if 0x5d8590<=r[0]<0x5d8640 and '0xd' in r[3]])
print('setter2_0xd_sites', [(hex(r[0]),r[3]) for r in rows if 0x5d8730<=r[0]<0x5d87e0 and '0xd' in r[3]])
print('destructor_0xd', [(hex(r[0]),r[3]) for r in rows if 0x5c5990<=r[0]<0x5c59e0 and '0xd' in r[3]])
# distinct callers for 7c8d20 - duplicates?
cl=[r[0] for r in rows if e8tgt(r)==0x7c8d20]
print('7c8d20 caller rows',len(cl),'distinct',len(set(cl)))
# negative-control sanity: any instruction whose bytes contain 7c8d20 pattern but not aligned? already 4
print('negs 7c8d21/7c8b3e targets', sum(1 for r in rows if e8tgt(r)==0x7c8d21), sum(1 for r in rows if e8tgt(r)==0x7c8b3e))
