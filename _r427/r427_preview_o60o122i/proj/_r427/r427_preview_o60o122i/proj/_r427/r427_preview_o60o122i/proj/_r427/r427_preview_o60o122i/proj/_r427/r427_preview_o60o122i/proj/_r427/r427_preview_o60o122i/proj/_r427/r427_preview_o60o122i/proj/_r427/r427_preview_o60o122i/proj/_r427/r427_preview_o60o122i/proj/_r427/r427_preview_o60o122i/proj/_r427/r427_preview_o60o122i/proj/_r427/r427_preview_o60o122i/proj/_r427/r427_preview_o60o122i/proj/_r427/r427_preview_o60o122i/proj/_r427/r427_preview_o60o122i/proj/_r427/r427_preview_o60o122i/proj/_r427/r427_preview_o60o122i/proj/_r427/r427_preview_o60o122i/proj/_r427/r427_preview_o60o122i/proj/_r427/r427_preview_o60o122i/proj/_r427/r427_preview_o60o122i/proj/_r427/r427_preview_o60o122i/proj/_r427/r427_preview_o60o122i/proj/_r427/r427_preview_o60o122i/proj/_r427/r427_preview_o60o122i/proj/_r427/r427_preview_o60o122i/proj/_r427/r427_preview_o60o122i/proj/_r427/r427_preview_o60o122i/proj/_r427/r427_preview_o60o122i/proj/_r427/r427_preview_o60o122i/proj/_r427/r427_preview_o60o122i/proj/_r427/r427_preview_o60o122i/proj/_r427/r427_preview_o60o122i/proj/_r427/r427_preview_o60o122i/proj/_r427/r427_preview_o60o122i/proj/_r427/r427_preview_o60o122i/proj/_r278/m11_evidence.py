# -*- coding: utf-8 -*-
"""R278 m11: consolidated final evidence set (single command, all measured).
This is the file cited by EVIDENCE.md and the four-document append."""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd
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
    c=u32(vt-4)
    if c is None: return None
    ptd=u32(c+0xc); pchd=u32(c+0x10)
    return dict(col=c,off=u32(c+4),name=cstr(ptd+8,80),pchd=pchd)
def chd(p):
    n=u32(p+8); pbca=u32(p+0xc); acc=[]
    for i in range(n or 0):
        bp=u32(pbca+4*i)
        if bp is None: break
        acc.append((cstr(u32(bp)+8,60),u32(bp+8),u32(bp+0x10)))
    return n,pbca,acc
def guid(va):
    b=rd(va,16)
    if b is None: return None
    return '{%08X-%04X-%04X-%s-%s}'%(int.from_bytes(b[0:4],'little'),int.from_bytes(b[4:6],'little'),
        int.from_bytes(b[6:8],'little'),b[8:10].hex().upper(),b[10:16].hex().upper())
out.append('### M1 CampaignClass ctor 0x410800 writes four vptrs unconditionally')
chk('M1.1', [BY[a][1] for a in (0x410822,0x410829,0x410830,0x410837)]==
    ['dword ptr [ebp], 0x7e2000','dword ptr [ebp + 4], 0x7e1fe4','dword ptr [ebp + 8], 0x7e1fdc','dword ptr [ebp + 0xc], 0x7e1fd4'],
    'offsets +0/+4/+8/+0xc')
chk('M1.2', all(BY[a][1].endswith(', 0') for a in (0x410817,0x41081a,0x41081e)),'three byte zeros at +0x24/+0x3d/+0x64')
out.append('### M2 the four views share one COL chain with offsets 0/4/8/12 and one CHD')
vts=(0x7e2000,0x7e1fe4,0x7e1fdc,0x7e1fd4)
chk('M2.1', [col(v)['off'] for v in vts]==[0,4,8,12], str([col(v)['off'] for v in vts]))
chk('M2.2', len({col(v)['pchd'] for v in vts})==1, 'single CHD %x'%col(0x7e2000)['pchd'])
n,pbca,acc=chd(col(0x7e2000)['pchd'])
chk('M2.3', n==9, 'numBase=%d pBCA=%x'%(n,pbca))
chk('M2.4', sorted({m for _,m,_ in acc})==[0,4,8,12], str(sorted({m for _,m,_ in acc})))
chk('M2.5', [(nm,m) for nm,m,_ in acc if b'Notice' in (nm or b'')]==[(b'.?AVINoticeSink@@',8),(b'.?AVINoticeSource@@',12)],'Notice at 8/12')
out.append('### M3 view 4 (+4) is reached through three stack-adjust thunks')
chk('M3.1', BY[0x4105e0]==('sub','dword ptr [esp + 4], 4') and BY[0x4105e5]==('jmp','0x410260'),'thunk -> 0x410260')
chk('M3.2', BY[0x4105f0]==('sub','dword ptr [esp + 4], 4') and BY[0x4105f5]==('jmp','0x410300'),'thunk -> 0x410300')
chk('M3.3', BY[0x410600]==('sub','dword ptr [esp + 4], 4') and BY[0x410605]==('jmp','0x410310'),'thunk -> 0x410310')
chk('M3.4', [u32(v) for v in vts]==[0x410260,0x4105e0,0x410580,0x410590],'per-view slot0')
out.append('### M4 QueryInterface 0x410260: 4 IIDs, only the 4th returns this+4')
iids=[(0x7f7c90,'IID_IUnknown'),(0x7f7c80,'IID_IPersistStream'),(0x7f7c70,'IID_IPersist'),(0x7e9ae0,'Westwood private')]
for va,tag in iids: out.append('  %x %-20s %s'%(va,tag,guid(va)))
chk('M4.1', guid(0x7f7c90)=='{00000000-0000-0000-C000-000000000046}','IUnknown exact')
chk('M4.2', guid(0x7f7c80)=='{00000109-0000-0000-C000-000000000046}','IPersistStream exact')
chk('M4.3', guid(0x7f7c70)=='{0000010C-0000-0000-C000-000000000046}','IPersist exact')
chk('M4.4', BY[0x4102d8]==('lea','ecx, [ebx + 4]'),'only the 4th IID adds 4')
chk('M4.5', BY[0x4102e6]==('mov','eax, 0x80004002') and BY[0x410269]==('mov','eax, 0x80004003'),'E_NOINTERFACE / E_POINTER')
out.append('### M5 name buffers: ctor formats, INI loads, INI saves')
chk('M5.1', cstr(0x817828)==b'%08X' and cstr(0x817830)==b'D:\\ra2mdpost\\AbsType.cpp','format + source file')
chk('M5.2', BY[0x410865]==('push','0x18') and BY[0x410882]==('mov','ecx, 6') and BY[0x4108b7][0]=='movsb','24+1 = 25 bytes -> +0x24')
chk('M5.3', BY[0x4108e2]==('mov','ecx',) if False else BY[0x4108e2]==('mov','ecx, 0xc') and BY[0x4108ed][0]=='movsb','48+1 = 49 bytes -> +0x64')
chk('M5.4', BY[0x410bac]==('push','0x817854') and cstr(0x817854)==b'Name','INI key Name')
chk('M5.5', BY[0x410bc2]==('push','0x81784c') and cstr(0x81784c)==b'UIName','INI key UIName')
chk('M5.6', BY[0x410a94]==('push','0x31') and BY[0x410aee]==('push','0x20'),'save sizes 0x31 / 0x20')
out.append('### M6 registry: 0xa8e968 is a DynamicVectorClass<AbstractTypeClass*>')
chk('M6.1', [a for a,m,o in ROWS if m=='mov' and o.split(',')[0]=='dword ptr [0xa8e968]']==[0x4e7b7d,0x4e7ba8],'exactly two vptr stores')
chk('M6.2', BY[0x4e7b7d]==('mov','dword ptr [0xa8e968], 0x7ea524'),'ctor vptr')
chk('M6.3', BY[0x4e7ba8]==('mov','dword ptr [0xa8e968], 0x7ea544'),'atexit vptr')
chk('M6.4', col(0x7ea524)['name']==b'.?AV?$DynamicVectorClass@PAVAbstractTypeClass@@@@',repr(col(0x7ea524)['name']))
chk('M6.5', in_raw(0xa8e968)==False,'registry object is BSS (raw ends 0x87e000)')
out.append('### M7 derived CampaignClass tables rewrite all four vptrs')
chk('M7.1', [BY[a][1] for a in (0x46cec6,0x46cecc,0x46ced3,0x46ceda)]==
    ['dword ptr [esi], 0x7e4a28','dword ptr [esi + 4], 0x7e4a0c','dword ptr [esi + 8], 0x7e4a04','dword ptr [esi + 0xc], 0x7e49fc'],'same four slots')
chk('M7.2', [col(v)['off'] for v in (0x7e4a28,0x7e4a0c,0x7e4a04,0x7e49fc)]==[0,4,8,12],'same offset sequence')
chk('M7.3', col(0x7e4a28)['name']==b'.?AVCampaignClass@@' and len({col(v)['pchd'] for v in (0x7e4a28,0x7e4a0c,0x7e4a04,0x7e49fc)})==1,'one CampaignClass CHD')
chk('M7.4', BY[0x46ce97]==('push','0x3a0'),'object size 0x3a0 = 928 bytes')
chk('M7.5', len([a for a,m,o in ROWS if m in ('call','jmp') and o.strip().endswith('0x410800')])==17,'17 ctor call sites')
out.append('### M8 MIX scanner: 0x530000 + 0x884d90')
chk('M8.1', cstr(0x826620)==b'ECACHE*.MIX' and cstr(0x826614)==b'ELOCAL*.MIX','two wildcards')
chk('M8.2', BY[0x530014]==('push','eax') and BY[0x530015]==('push','0x826620') and BY[0x53001a]==('call','ebx'),'FindFirstFileA via [0x7e1208]')
chk('M8.3', BY[0x53002d]==('test','dword ptr [esp + 0x10], 0x116'),'attribute filter')
chk('M8.4', BY[0x53003b]==('push','0x28') and BY[0x530055]==('call','0x5b3c20'),'0x28-byte element via 0x5b3c20')
chk('M8.5', BY[0x40d35d]==('mov','dword ptr [0x884d90], 0x7e1a44') and BY[0x40d367]==('mov','dword ptr [0x884da4], 0xa'),'vector init')
chk('M8.6', col(0x7e1a44)['name']==b'.?AV?$DynamicVectorClass@PAVMixFileClass@@@@','MixFileClass vector')
chk('M8.7', col(0x7edf50)['name']==b'.?AVMixFileClass@@','element class')
out.append('### M9 negative controls')
chk('N1', cstr(0x887734) is None,'0x887734 is BSS: no static bytes')
chk('N2', in_raw(0x87e000)==False,'raw ends exactly at 0x87e000')
chk('N3', u32(0x7e2000)==0x410260 and u32(0x7e2004)==0x410300,'view-0 slots differ from view-4 slots')
chk('N4', col(0x7e2000)['name']==col(0x7e1fd4)['name']==b'.?AVAbstractTypeClass@@','all four views name the same class')
chk('N5', guid(0x7e9ae0)!='{00000000-0000-0000-C000-000000000046}','4th IID is not IUnknown')
out.append('')
out.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m11_evidence.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
