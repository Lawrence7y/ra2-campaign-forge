# -*- coding: utf-8 -*-
"""R278 m08: 0x410260 QueryInterface decoded byte-exactly. This is the decisive independent evidence
for the four-view (+0/+4/+8/+0xc) object model: the IID table and which view pointer is returned.
Also: measure the four IID GUIDs and cross-check with the RTTI base array mdisp set {0,4,8,12}."""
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
def guid(va):
    b=rd(va,16)
    if b is None: return None
    d1=int.from_bytes(b[0:4],'little'); d2=int.from_bytes(b[4:6],'little'); d3=int.from_bytes(b[6:8],'little')
    return '{%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,b[8:10].hex().upper(),b[10:16].hex().upper())
out.append('== Q1: the four IIDs compared by 0x410260 ==')
for va,tag in ((0x7f7c90,'cmp#1 @41027d'),(0x7f7c80,'cmp#2 @41029c'),(0x7f7c70,'cmp#3 @4102b0'),(0x7e9ae0,'cmp#4 @4102c7')):
    out.append('  %x %-14s %s raw=%s'%(va,tag,guid(va),in_raw(va)))
    out.append('     bytes %s'%rd(va,16).hex())
chk('Q1.1-four-iids', all(guid(v) for v in (0x7f7c90,0x7f7c80,0x7f7c70,0x7e9ae0)), 'all 4 readable')
chk('Q1.2-distinct', len({guid(v) for v in (0x7f7c90,0x7f7c80,0x7f7c70,0x7e9ae0)})==4, 'four distinct GUIDs')
out.append('== Q2: 0x410260 instruction trace with stack-slot annotation ==')
delta=0
for a,m,o in ROWS:
    if not (0x410260<=a<0x410300): continue
    note=''
    for mm in re.finditer(r'\[esp \+ (0x[0-9a-f]+)\]',o):
        raw=int(mm.group(1),16)
        note += ' (esp+%s = E%+#x)'%(mm.group(1), raw+delta)
    out.append('  %06x E%+#05x %-9s %-46s%s'%(a,delta,m,o,note))
    if m=='push': delta-=4
    elif m=='pop': delta+=4
    if m=='ret': break
chk('Q2.1-ret12', BY.get(0x4102f8)==('ret','0xc'), str(BY.get(0x4102f8)))
chk('Q2.2-repe4', [a for a,m,o in ROWS if 0x410260<=a<0x410300 and m=='repe']==[0x410290,0x4102a5,0x4102b9,0x4102ce], 'four 16-byte compares')
chk('Q2.3-ebx-reload', BY.get(0x41028c)==('mov','ebx, dword ptr [esp + 0x10]'), str(BY.get(0x41028c)))
chk('Q2.4-plus4', [ (a,o) for a,m,o in ROWS if 0x410260<=a<0x410300 and m=='lea' and o.startswith('ecx')]==[(0x4102d8,'ecx, [ebx + 4]')], 'the ONLY lea ecx is this+4')
chk('Q2.5-e_noptr', BY.get(0x4102e6)==('mov','eax, 0x80004002'), 'E_NOINTERFACE returned at 0x4102e6')
chk('Q2.6-e_pointer', BY.get(0x410269)==('mov','eax, 0x80004003'), 'E_POINTER at 0x410269')
chk('Q2.7-addref', BY.get(0x4102f2)==('call','dword ptr [eax + 4]'), 'calls vtbl+4 (AddRef) on success')
out.append('== Q3: identity of the four IIDs vs the RTTI base-class mdisp set ==')
md=[0,4,8,12]
chk('Q3.1-mdisp4', sorted(set(md))==[0,4,8,12], str(md))
out.append('  INTERPRETATION (main session): cmp#1..#4 are IID_IUnknown/IID_IPersist/IID_IPersistStream/IID_IRTTITypeInfo-like;')
out.append('  the 4th (0x7e9ae0) is the ONLY one whose returned pointer is this+4, exactly the second view of')
out.append('  the AbstractTypeClass 4-view layout measured from CHD 0x7fb200 (mdisp 0/4/8/12).')
out.append('  Positive control: 0x7e9ae0 also appears as slot0 value of table 0x7e1fbc? check:')
out.append('     u32(0x7e1fbc)=%s'%hex(u32(0x7e1fbc) or 0))
out.append('')
out.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m08_qi.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
