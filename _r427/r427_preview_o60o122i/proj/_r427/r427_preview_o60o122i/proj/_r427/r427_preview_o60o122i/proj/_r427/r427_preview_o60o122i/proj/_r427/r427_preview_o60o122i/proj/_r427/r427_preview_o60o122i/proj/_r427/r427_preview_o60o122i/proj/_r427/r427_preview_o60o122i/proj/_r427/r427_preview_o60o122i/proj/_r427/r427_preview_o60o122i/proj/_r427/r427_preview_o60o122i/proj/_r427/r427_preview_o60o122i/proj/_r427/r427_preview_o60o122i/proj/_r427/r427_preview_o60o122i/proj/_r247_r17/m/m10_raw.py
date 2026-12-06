"""R247 m10: raw dword dumps -- (A) a COL at offset 8, byte for byte, to settle whether
pTypeDescriptor is the HOST or the BASE class; (B) the 21784 anomaly; (C) the NEG BCD bytes."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
TDof={v['td']:k for k,v in [(p,c) for p,c in COLS.items()]}
# pick one host with COL at 8
cand=None
for p,c in COLS.items():
    if dd(c['mdisp'])==8 and c['name'] in ('.?AVAbstractClass@@',):
        cand=(p,c); break
p,c=cand
print('A0 COL %08x host=%s mdisp=%d'%(p,c['name'],dd(c['mdisp'])))
for i in range(6):
    print('   +%02x = %08x  %d'%(4*i, rd32(p+4*i), dd(rd32(p+4*i))))
print('A1 host TD=%08x ; base TD candidates in .rdata:'%c['td'])
# dump the BCA of the host, and the primary COL of the host
prim=[q for q in P[c['td']]['cols'] if dd(COLS[q]['mdisp'])==0]
print('   host primary COL(s):', [hex(q) for q in prim])
for q in prim:
    print('   primCOL %08x:'%q, [('%08x'%rd32(q+4*i)) for i in range(5)])
ins=0x81c000
# find INoticeSink TD by name
tbl={}
for td in CLASS: tbl[nm(td)]=td
print('A2 INoticeSink TD=%08x INoticeSource TD=%08x'%(tbl.get('.?AVINoticeSink@@',0),tbl.get('.?AVINoticeSource@@',0)))
print('A3 the COL +0xc dword is', 'the HOST' if rd32(p+0xc)==c['td'] else
      ('INoticeSink' if rd32(p+0xc)==tbl.get('.?AVINoticeSink@@') else 'other %08x'%rd32(p+0xc)))
ck('A4 pTypeDescriptor field of a subobject COL names the HOST class TD (not the base)', rd32(p+0xc)==c['td'], '%08x'%rd32(p+0xc))
# how many BYTES before the COL is the vtable? VTS
print('A5 vtable at', [hex(v) for v in VTS.get(p,[])], '; v-4 =', ['%08x'%rd32(v-4) for v in VTS.get(p,[])])
# --- the 21784 anomaly
odd=[(q,cc) for q,cc in COLS.items() if dd(cc['mdisp'])>0x1000]
q,cc=odd[0]
print('\nB0 odd COL %08x host=%s mdisp=%d(0x%x)'%(q,cc['name'],dd(cc['mdisp']),dd(cc['mdisp'])))
print('B1 raw 6 dwords:', [('%08x'%rd32(q+4*i)) for i in range(6)])
h=bcds(cc)
b=h[-1]
print('B2 last BCD raw 8 dwords at its address:')
lastb=rd32(cc['bca']+4*(cc['num']-1))
print('   bcd=%08x'%lastb, [('%08x'%rd32(lastb+4*i)) for i in range(8)])
print('   fields: pTD=%08x ncont=%d mdisp=%d(0x%x) pdisp=%d vdisp=%d attr=%d'
      %(rd32(lastb),rd32(lastb+4),dd(rd32(lastb+8)),rd32(lastb+8),dd(rd32(lastb+0xc)),dd(rd32(lastb+0x10)),rd32(lastb+0x14)))
# is mdisp a valid offset for the class? check the layout: 0x5518
print('B3 0x5518=%d ; class size unknown. neighbors:', [('%08x'%rd32(lastb+4*i)) for i in range(-1,7)])
# compare with the other 78 hosts that put INoticeSink at 8
same=[(pp,ccc) for pp,ccc in COLS.items() if ccc['name'] in ('.?AVAbstractClass@@',) and dd(ccc['mdisp'])==8]
print('B4 for comparison AbstractClass mdisp=8 record:', [(nm(rd32(bb)),dd(rd32(bb+8)),rd32(bb+0x14)) for pp,ccc in same for bb in [rd32(ccc['bca']+4*i) for i in range(ccc['num'])] if nm(rd32(bb))=='.?AVINoticeSink@@'])
# --- NEG BCD bytes
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
print('\nC0 NEG record raw bytes (first 6):')
k=0
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in NEG and k<6:
            k+=1
            print('   host %-28s bcd=%08x' % (P[X]['name'][:28], r['rec']),
                  [('%08x'%rd32(r['rec']+4*i)) for i in range(6)])
            print('      -> pTD=%s ncont=%d mdisp=%d pdisp=%d vdisp=%d attr=%d'
                  %(nm(r['ptd'])[:34], r['ncont'], dd(r['mdisp']), dd(r['pdisp']), dd(rd32(r['rec']+0x10)), r['attr']))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
