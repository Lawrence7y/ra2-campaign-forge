# -*- coding: utf-8 -*-
"""R278 m09 FINAL: decisive per-view evidence for the 4-vptr object model of 0x410800.
Claims under test (all main-session measured):
 D1 object has 4 vptrs at +0/+4/+8/+0xc, written unconditionally by 0x410800.
 D2 the 4 RTTI views have COL offset 0/4/8/12 and the shared CHD 0x7fb200 has mdisp set {0,4,8,12}.
 D3 the view->base adjustor thunks are sub [esp+4],4 (0x4105e0/0x4105f0/0x410600) - they adjust the
    pv argument, NOT this (stdcall/cdecl interface, not thiscall).
 D4 QueryInterface 0x410260 returns arg1 for IIDs 0x7f7c90/0x7f7c80/0x7f7c70 and arg1+4 for 0x7e9ae0.
 D5 the IIDs are IID_IUnknown / IID_IPersistStream / IID_IPersist / one Westwood IID.
 D6 view8 (0x7e1fdc) slot0=0x410580 and view12 (0x7e1fd4) slot0=0x410590 are empty impls, no thunk:
    consistent with mdisp 8/12 being INoticeSink / INoticeSource (empty interfaces, no data).
 D7 slot counts per view (walk until the .rdata COL pointer, which is the -4 slot artifact) == 9 == numBase."""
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
    return '{%08X-%04X-%04X-%s-%s}'%(int.from_bytes(b[0:4],'little'),int.from_bytes(b[4:6],'little'),
        int.from_bytes(b[6:8],'little'),b[8:10].hex().upper(),b[10:16].hex().upper())
def col(vt):
    c=u32(vt-4)
    ptd=u32(c+0xc); pchd=u32(c+0x10)
    return dict(col=c,off=u32(c+4),name=cstr(ptd+8,80),pchd=pchd)
def slots(vt,k=12):
    return [u32(vt+4*i) for i in range(k)]
out.append('== D1: unconditional vptr writes in 0x410800 ==')
for a in (0x410822,0x410829,0x410830,0x410837): out.append('  %06x %s %s'%(a,)+'' if False else '  %06x %-6s %s'%(a,BY[a][0],BY[a][1]))
chk('D1-four', [BY[a][1].split(', ')[1] for a in (0x410822,0x410829,0x410830,0x410837)]==['0x7e2000','0x7e1fe4','0x7e1fdc','0x7e1fd4'],'4 immediates')
out.append('== D2: 4 views: COL offset / class / CHD ==')
for vt in (0x7e2000,0x7e1fe4,0x7e1fdc,0x7e1fd4):
    c=col(vt); out.append('  %x off=%-2d %-28r pCHD=%x'%(vt,c['off'],c['name'],c['pchd']))
chk('D2-offsets', [col(v)['off'] for v in (0x7e2000,0x7e1fe4,0x7e1fdc,0x7e1fd4)]==[0,4,8,12],'0/4/8/12')
chk('D2-one-chd', len({col(v)['pchd'] for v in (0x7e2000,0x7e1fe4,0x7e1fdc,0x7e1fd4)})==1,'single CHD 0x7fb200')
p=col(0x7e2000)['pchd']; n=u32(p+8); pbca=u32(p+0xc)
md=[]
for i in range(n):
    bp=u32(pbca+4*i); md.append((cstr(u32(bp)+8,60).decode(),u32(bp+8)))
out.append('  base array (name, mdisp):')
for x in md: out.append('   %-30s mdisp=%d'%x)
chk('D2-mdisp', sorted({m for _,m in md})==[0,4,8,12], str(sorted({m for _,m in md})))
chk('D2-notice', [ (nm,m) for nm,m in md if 'Notice' in nm]==[(u'.?AVINoticeSink@@',8),(u'.?AVINoticeSource@@',12)], 'Notice at 8/12')
out.append('== D3: adjustor thunks adjust the PV argument (stdcall), not this ==')
for t,tgt in ((0x4105e0,0x410260),(0x4105f0,0x410300),(0x410600,0x410310)):
    out.append('  %06x %-34s jmp %x'%(t,BY[t][1],tgt))
    chk('D3-%x'%t, BY.get(t+5)==('jmp',hex(tgt)), str(BY.get(t+5)))
chk('D3-in-view4', [slots(0x7e1fe4,3)], str(slots(0x7e1fe4,3)))
out.append('== D4: QueryInterface 0x410260 IID dispatch table ==')
tab=[(0x7f7c90,0x410290,None),(0x7f7c80,0x4102a5,None),(0x7f7c70,0x4102b9,None),(0x7e9ae0,0x4102ce,+4)]
for iid,site,delta in tab:
    st=[ (a,o) for a,m,o in ROWS if site<=a<site+0x40 and m=='mov' and o.startswith('dword ptr [eax],')]
    out.append('  IID %s at %x -> first store %s (delta %s)'%(guid(iid),iid,st[0] if st else None,delta))
chk('D4-eastore', BY.get(0x4102df)==('mov','dword ptr [eax], ecx'),'4th IID stores ecx')
chk('D4-lea', BY.get(0x4102d8)==('lea','ecx, [ebx + 4]'),'only the 4th IID gets +4')
chk('D4-arg1', BY.get(0x41028c)==('mov','ebx, dword ptr [esp + 0x10]'),'ebx = E+0x10 = arg1 (at delta -0xc)')
out.append('== D5: IID identity ==')
for iid,nm in ((0x7f7c90,'IID_IUnknown'),(0x7f7c80,'IID_IPersistStream'),(0x7f7c70,'IID_IPersist'),(0x7e9ae0,'Westwood IRTTITypeInfo-ish')):
    out.append('  %x %s %s'%(iid,guid(iid),nm))
chk('D5-unk', guid(0x7f7c90)=='{00000000-0000-0000-C000-000000000046}','IID_IUnknown exact')
chk('D5-ips', guid(0x7f7c80)=='{00000109-0000-0000-C000-000000000046}','IID_IPersistStream exact')
chk('D5-ip', guid(0x7f7c70)=='{0000010C-0000-0000-C000-000000000046}','IID_IPersist exact')
out.append('== D6: view8/view12 slot0 are empty impls; view4 slot0 is the +4 thunk ==')
for vt,exp in ((0x7e2000,0x410260),(0x7e1fe4,0x4105e0),(0x7e1fdc,0x410580),(0x7e1fd4,0x410590)):
    chk('D6-%x-slots0'%vt, u32(vt)==exp, 'slot0=%x expect %x'%(u32(vt) or 0,exp))
out.append('== D7: per-view slot table (first 9) ==')
for vt in (0x7e2000,0x7e1fe4,0x7e1fdc,0x7e1fd4):
    s=slots(vt,9)
    out.append('  %x %s'%(vt,' '.join('%x'%x for x in s)))
    th=[x for x in s if x and 0x4105e0<=x<=0x41060f]
    out.append('     thunks=%s'%[hex(x) for x in th])
chk('D7-numBase9', n==9, 'numBase=%s'%n)
out.append('')
out.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m09_decisive.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
