rows=[]
for line in open('_r281_lead/insn.tsv',encoding='ascii',errors='replace'):
    q=line.rstrip('\n').split('\t')
    if len(q)<4: continue
    rows.append((int(q[0],16),q[1],q[2],q[3],len(q[1])//2))
def dump(lo,hi):
    print('--- %08x..%08x ---'%(lo,hi))
    for r in rows:
        if lo<=r[0]<hi: print('  %08x %-16s %-8s %s'%(r[0],r[1],r[2],r[3]))
dump(0x5d85d3,0x5d8640)
dump(0x7c8dec,0x7c8df5)
# find int3 gaps in 7c8d20..7c8df0
print('gapcheck', [(hex(r[0]),r[1]) for r in rows if 0x7c8d20<=r[0]<0x7c8df0 and r[2]=='int3'])
print('rets', [(hex(r[0]),r[1]) for r in rows if 0x7c8d20<=r[0]<0x7c8df0 and r[2].startswith('ret')])
print('count85', sum(1 for r in rows if 0x7c8d20<=r[0]<=0x7c8def))
# who calls base setter / derived setter 0x5d8730 (for interface note)
def tgt(r):
    if r[2].startswith('call') and len(r[1])==10 and r[1].startswith('e8'):
        return (r[0]+5+int.from_bytes(bytes.fromhex(r[1][2:]),'little',signed=True))&0xffffffff
for t in (0x5d8590,0x5d8730,0x5c5990):
    print('callers_%08x'%t, [hex(r[0]) for r in rows if tgt(r)==t])
print('vcall_sites_5d8xxx', [(hex(r[0]),r[3]) for r in rows if 0x5d8590<=r[0]<0x5d87e0 and 'call dword' in r[2]+' '+r[3]])
