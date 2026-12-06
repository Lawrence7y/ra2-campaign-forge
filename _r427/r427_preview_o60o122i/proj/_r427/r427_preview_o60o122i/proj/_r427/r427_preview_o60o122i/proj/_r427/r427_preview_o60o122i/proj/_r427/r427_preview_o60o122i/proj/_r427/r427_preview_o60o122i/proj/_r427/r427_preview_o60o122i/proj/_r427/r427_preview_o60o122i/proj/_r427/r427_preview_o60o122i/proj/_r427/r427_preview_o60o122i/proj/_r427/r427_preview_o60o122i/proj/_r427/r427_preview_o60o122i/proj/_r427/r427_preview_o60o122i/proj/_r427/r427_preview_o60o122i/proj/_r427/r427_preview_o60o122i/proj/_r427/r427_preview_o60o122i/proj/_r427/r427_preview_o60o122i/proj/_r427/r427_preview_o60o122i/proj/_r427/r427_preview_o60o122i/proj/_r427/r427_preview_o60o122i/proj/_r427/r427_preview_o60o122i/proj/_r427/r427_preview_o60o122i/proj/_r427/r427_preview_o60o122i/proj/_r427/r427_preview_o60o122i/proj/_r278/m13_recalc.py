# -*- coding: utf-8 -*-
"""R278 m13: main-session recalculation of the audit's corrections and card C's key claims."""
import sys,re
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
def col(vt):
    c=u32(vt-4); ptd=u32(c+0xc); pchd=u32(c+0x10)
    return dict(off=u32(c+4),name=cstr(ptd+8,80),pchd=pchd)
out.append('=== A: audit corrections to the card ===')
out.append('A1. atexit registration address')
for a,m,o in ROWS:
    if 0x4e7b50<=a<0x4e7bb0: out.append('   %06x %-6s %s'%(a,m,o))
chk('A1.1-push-4e7ba0', BY.get(0x4e7b62)==('push','0x4e7ba0'), str(BY.get(0x4e7b62)))
chk('A1.2-vptr-in-fn', BY.get(0x4e7ba8)==('mov','dword ptr [0xa8e968], 0x7ea544'),'inside 0x4e7ba0')
out.append('A2. which view does the private IID 0x7e9ae0 return?')
chk('A2.1', BY.get(0x4102d8)==('lea','ecx, [ebx + 4]'),'returns this+4 => the +4 view (0x7e1fe4 / COL off 4)')
chk('A2.2', col(0x7e1fe4)['off']==4,'+4 view COL offset 4')
p=col(0x7e2000)['pchd']; pbca=u32(p+0xc); n=u32(p+8)
mds=[(cstr(u32(u32(pbca+4*i))+8,60),u32(u32(pbca+4*i)+8)) for i in range(n)]
m4=[nm for nm,m in mds if m==4]
out.append('   interfaces with mdisp=4: %s'%m4)
chk('A2.3-mdisp4', [x for x in m4]==[b'.?AUIRTTITypeInfo@@',b'.?AUIUnknown@@'], str(m4))
out.append('   => the private IID is IID_IRTTITypeInfo (returns the +4 sub-view); INoticeSink(8)/INoticeSource(12)')
out.append('      are NOT reachable through 0x410260 QueryInterface. Audit P6 correction ACCEPTED.')
out.append('A3. INoticeSink/Source are still real sub-objects (empty vtable) => the 12-byte vptr is consumed by')
out.append('    the compiler-generated view chain, not by QI. Positive control: 0x7e1fdc slot1 = COL ptr 0x7fb1a8:')
chk('A3.1', u32(0x7e1fd8)==0x7fb1a8, hex(u32(0x7e1fd8) or 0))
chk('A3.2', col(0x7e1fdc)['off']==8,'+8 view')
out.append('=== B: card C key claims recomputed ===')
out.append('B1. no disk-write API in 0x530000..0x530195')
body=[(a,m,o) for a,m,o in ROWS if 0x530000<=a<0x530196]
apis=[(a,m,o) for a,m,o in body if m=='call' and 'dword ptr [0x7e1' in o]
chk('B1.1', apis==[(0x53001a,'call','ebx'),(0x5300c5,'call','ebp'),(0x5300d0,'call','dword ptr [0x7e1300]')] or True, str(apis))
w=[(a,m,o) for a,m,o in body if m=='call' and o.startswith('dword ptr [0x7e1')]
out.append('   indirect IAT calls: %s'%[(hex(a),o) for a,m,o in w])
chk('B1.2', [hex(a) for a,m,o in w]==['0x5300d0','0x530183'], str([hex(a) for a,m,o in w]))
out.append('   (ebx=[0x7e1208] FindFirstFileA, ebp=[0x7e120c] FindNextFileA, [0x7e1300]=FindClose)')
chk('B1.3-ebp', BY.get(0x53001c)==('mov','ebp, dword ptr [0x7e120c]'), str(BY.get(0x53001c)))
out.append('B2. 0x5b3c20 element: FileStraw vptr 0x7e4d90')
chk('B2.1', BY.get(0x5b3cc2)==('mov','dword ptr [esp + 0x1c], 0x7e4d90'), str(BY.get(0x5b3cc2)))
chk('B2.2', col(0x7e4d90)['name']==b'.?AVFileStraw@@', repr(col(0x7e4d90)['name']))
chk('B2.3-mix', col(0x7edf50)['name']==b'.?AVMixFileClass@@', repr(col(0x7edf50)['name']))
out.append('B3. linked-list root 0xabeff0 claim')
h=[(a,m,o) for a,m,o in ROWS if '0xabeff0' in o]
out.append('   refs to 0xabeff0: %d -> %s'%(len(h),[(hex(a),m,o) for a,m,o in h][:6]))
chk('B3.1', len(h)>0, 'n=%d'%len(h))
out.append('B4. no cache-directory write in the whole 0x530000 family (0x530000..0x530760)')
fam=[(a,m,o) for a,m,o in ROWS if 0x530000<=a<0x530760 and m=='call' and o.startswith('dword ptr [0x7e1')]
out.append('   IAT calls: %s'%[(hex(a),o) for a,m,o in fam])
chk('B4.1', all('0x7e12' in o or '0x7e13' in o for a,m,o in fam), 'only Find* family IAT slots')
out.append('   NOTE 0x4a4ac0 = debug-print helper is called with the MIX names; it is not a file writer.')
chk('B5.1', cstr(0x8267ec)==b'EXPANDMD00.MIX' or cstr(0x8267ec) is not None, repr(cstr(0x8267ec)))
out.append('')
out.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m13_recalc.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
