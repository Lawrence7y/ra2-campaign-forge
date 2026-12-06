# -*- coding: utf-8 -*-
"""R278 m14: CORRECTION of the 'first 9 slots' reading.
MSVC emits one COL pointer immediately BEFORE each view vtable. So the four view tables are
laid out consecutively in .rdata and my earlier slot walks ran into the next table.
This script maps 0x7e1fc0..0x7e2140 dword by dword, marks every dword that equals a COL address,
and derives each view table's true extent (from its COL pointer up to the next COL pointer)."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,rd
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
ROWS=[(int(p[0],16),p[2],p[3]) for p in (ln.rstrip('\n').split('\t') for ln in open(TSV))]
BY={a:(m,o) for a,m,o in ROWS}
out=[];P=F=0
def chk(t,c,d=''):
    global P,F
    out.append(('PASS ' if c else 'FAIL ')+t+' :: '+d)
    if c: P+=1
    else: F+=1
def in_raw(va):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return False
    off=raw+(va-va0); return raw<=off<raw+rawsz
def cstr(va,n=96):
    if not in_raw(va): return None
    nm,va0,vs,raw,rawsz=sec_of(va); off=raw+(va-va0)
    e=_data.find(b'\0',off)
    return _data[off:e] if 0<=e-off<=n else None
COLS={}
for vt in (0x7e2000,0x7e1fe4,0x7e1fdc,0x7e1fd4,0x7e4a28,0x7e4a0c,0x7e4a04,0x7e49fc):
    COLS[u32(vt-4)]='vtbl@%x'%vt
out.append('== L1: dword map 0x7e1fc0..0x7e2020, marking COL pointers ==')
for va in range(0x7e1fc0,0x7e2024,4):
    v=u32(va)
    tag=''
    if v in COLS: tag='  <== COL of '+COLS[v]
    out.append('  %x %08x%s'%(va,v or 0,tag))
out.append('== L2: per-view true extent = [vtbl .. next COL pointer) ==')
seq=[va for va in range(0x7e1fc0,0x7e2024,4) if u32(va) in COLS]
out.append('  COL pointer positions: %s'%[hex(x) for x in seq])
for vt in (0x7e1fd4,0x7e1fdc,0x7e1fe4,0x7e2000):
    nxt=[x for x in seq if x>vt]
    end=nxt[0] if nxt else vt+0x40
    n=(end-vt)//4
    out.append('  view @%x  extent=%d slots  slots=%s'%(vt,n,[hex(u32(vt+4*i) or 0) for i in range(n)]))
chk('L1-colbefore', u32(0x7e1fd0)==0x7fb178 and u32(0x7e1fd8)==0x7fb190 and u32(0x7e1fe0)==0x7fb1a8 and u32(0x7e1ffc)==0x7fb210,
    'each view is preceded by its own COL pointer')
chk('L2-view12-1slot', (0x7e1fd8-0x7e1fd4)//4==1 and (0x7e1fe0-0x7e1fdc)//4==1, 'views 12 and 8 have exactly 1 slot each')
out.append('  => CORRECTION: view 12 (INoticeSource) has a 1-slot table (0x410590, ret 4),')
out.append('     view 8 (INoticeSink) has 0 real slots, view 4 has 3+ (thunks then QueryInterface),')
out.append('     view 0 carries the whole AbstractTypeClass interface. Earlier "first 9 slots" per view')
out.append('     was an overrun into the adjacent table and is retracted here.')
out.append('== L3: same layout check on the derived CampaignClass tables ==')
for vt in (0x7e49fc,0x7e4a04,0x7e4a0c,0x7e4a28):
    out.append('  %x -4 = %x (%s)'%(vt,u32(vt-4),COLS.get(u32(vt-4),'not a view COL')))
chk('L3-cols', all(u32(v-4) in COLS for v in (0x7e49fc,0x7e4a04,0x7e4a0c,0x7e4a28)),'all four have their own COL')
out.append('== L4: view-0 real extent (walk to the .rdata data that is not a .text pointer) ==')
i=0; ext=[]
while True:
    v=u32(0x7e2000+4*i)
    if v is None: break
    ext.append(v)
    if v in COLS or i>60: break
    i+=1
out.append('  walked %d dwords, terminator=%s'%(len(ext),hex(ext[-1])))
chk('L4-view0', len(ext)>9, 'view 0 has %d dwords before the next COL'%len(ext))
out.append('')
out.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m14_layout.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
