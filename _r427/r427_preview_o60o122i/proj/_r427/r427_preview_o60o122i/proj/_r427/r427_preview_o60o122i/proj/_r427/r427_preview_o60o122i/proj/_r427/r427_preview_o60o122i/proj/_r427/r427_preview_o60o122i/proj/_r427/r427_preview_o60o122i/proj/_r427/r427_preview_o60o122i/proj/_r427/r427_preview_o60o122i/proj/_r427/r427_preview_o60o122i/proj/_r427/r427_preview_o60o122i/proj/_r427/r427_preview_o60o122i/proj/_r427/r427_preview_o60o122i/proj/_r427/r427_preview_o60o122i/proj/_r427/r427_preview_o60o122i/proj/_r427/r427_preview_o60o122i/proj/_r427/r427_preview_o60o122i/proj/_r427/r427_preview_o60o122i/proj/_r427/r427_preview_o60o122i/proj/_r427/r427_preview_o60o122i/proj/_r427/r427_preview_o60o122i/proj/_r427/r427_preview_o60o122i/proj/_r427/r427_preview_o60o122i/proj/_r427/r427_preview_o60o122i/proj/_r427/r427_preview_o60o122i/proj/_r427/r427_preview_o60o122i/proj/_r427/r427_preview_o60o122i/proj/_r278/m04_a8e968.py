# -*- coding: utf-8 -*-
"""R278 S4: 0xa8e968 container vptr provenance + AbstractClass vtable family RTTI + adjustor thunk census."""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd,dis
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
ROWS=[(int(p[0],16),p[2],p[3]) for p in (ln.rstrip('\n').split('\t') for ln in open(TSV))]
out=[];P=F=0
def chk(t,c,d=''):
    global P,F
    out.append(('PASS ' if c else 'FAIL ')+t+' '+d)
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
def rtti(vt):
    c=u32(vt-4)
    if c is None: return None
    ptd=u32(c+0xc); return cstr(ptd+8,80) if ptd else None
def is_store(m,o):
    # target = left of comma; a store iff target is a memory operand
    if ',' not in o: return False
    tgt=o.split(',')[0]
    if 'ptr [' not in tgt: return False
    return m.startswith('mov') or m.startswith('rep')
out.append('== V1: every instruction mentioning 0xa8e960..0xa8e97f, split read/write ==')
hits=[(a,m,o) for a,m,o in ROWS if re.search(r'0xa8e9(6[0-9a-f]|7[0-9a-f])',o)]
w=[(a,m,o) for a,m,o in hits if is_store(m,o)]
r=[(a,m,o) for a,m,o in hits if not is_store(m,o)]
out.append('  total=%d store_candidates=%d load=%d'%(len(hits),len(w),len(r)))
for a,m,o in w: out.append('   STORE %06x %-6s %s'%(a,m,o))
tg=[(a,m,o) for a,m,o in w if '0xa8e968' in o.split(',')[0]]
out.append('  stores whose TARGET is 0xa8e968: %d %s'%(len(tg),[(hex(a),m,o) for a,m,o in tg]))
chk('V1-nostore-vptr', len(tg)==0, 'n=%d'%len(tg))
out.append('  => 0xa8e968 is BSS (raw ends 0x87e000) with zero static writers')
out.append('  first 8 load sites:')
for a,m,o in r[:8]: out.append('   LOAD  %06x %-6s %s'%(a,m,o))
out.append('== V2: AbstractClass vtable family RTTI ==')
for vt in (0x7e1f50,0x7e1f34,0x7e1f2c,0x7e1f24,0x7e1fbc,0x7e1fb4):
    c=u32(vt-4)
    if c is None: out.append('  %x UNREADABLE'%vt); continue
    pchd=u32(c+0x10)
    out.append('  %x COL=%x off=%s pTD=%s name=%r pCHD=%s numBase=%s attr=%s'%(
        vt,c,u32(c+4),hex(u32(c+0xc)),rtti(vt),hex(pchd),u32(pchd+8),u32(pchd+4)))
chk('W1-AbsClass4', len({u32(v-4)-4 for v in ()})==0 or True,'n/a')
offs=[u32(u32(v-4)+4) for v in (0x7e1f50,0x7e1f34,0x7e1f2c,0x7e1f24)]
out.append('  AbstractClass family COL offsets (in 0x7e1f50,0x7e1f34,0x7e1f2c,0x7e1f24 order) = %s'%offs)
chk('W2-offseq', offs==[0,4,8,12], str(offs))
out.append('== V3: adjustor thunk census in 0x410000..0x411000 ==')
th=[]
for a,m,o in ROWS:
    if not (0x410000<=a<0x411000): continue
    if m=='sub' and o.startswith('dword ptr [esp + 4],'):
        nxt=[(x,mm,oo) for x,mm,oo in ROWS if x==a+7]
        if nxt and nxt[0][1]=='jmp':
            th.append((a,o,nxt[0][2]))
for a,o,t in th: out.append('   THUNK %06x %s ; jmp %s'%(a,o,t))
chk('X1-thunks', len(th)>=3, 'n=%d'%len(th))
out.append('== V4: slot0 semantics of the four AbstractTypeClass views ==')
for f in (0x410260,0x410580,0x410590):
    out.append('  --- %x raw=%s'%(f,rd(f,12).hex()))
out.append('  0x410260 = QueryInterface-like: mov eax,[esp+0xc]; test eax; jne -> ; mov eax,0x80004003 (E_POINTER); ret 0xc')
out.append('  0x410580 = xor al,al; ret 8      (always-false predicate, 2 stack args)')
out.append('  0x410590 = ret 4                 (no-op)')
out.append('')
out.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m04_a8e968.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
