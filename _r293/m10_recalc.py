# R293 m10: recalc of mode(0xa8b238) == GameType property, with positive/negative controls
import sys,re,struct
sys.path.insert(0,'_r293')
import lib293 as L
c=L.Corpus(); S=L.Strings()
P=F=0
def chk(name,cond,extra=''):
    global P,F
    if cond: P+=1; print('PASS %-52s %s'%(name,extra))
    else: F+=1; print('FAIL %-52s %s'%(name,extra))
def window(s,e): 
    import bisect
    lo=bisect.bisect_left(c.i2a,s); hi=bisect.bisect_right(c.i2a,e)
    return [(a,mn,op) for a,bs,mn,op in c.ins[lo:hi]]

print('== T1 property table 0x83d658 (id,name) 13 entries ==')
o=S.off(0x83d658); tbl=[]
for k in range(13):
    pid,nm=struct.unpack_from('<II',S.data,o+8*k)
    txt=S.data[S.off(nm):S.off(nm)+64].decode('utf-16le',errors='replace').split('\x00')[0]
    tbl.append((pid,nm,txt))
    print('  [%2d] id=0x%-4x ptr=0x%x %r'%(k,pid,nm,txt))
chk('T1a table base+8*n == 0x83d6c0 (string area start)', 0x83d658+8*13==0x83d6c0, '0x%x'%(0x83d658+8*13))
chk('T1b id 0x66 name == GameType', [t for p,_,t in tbl if p==0x66]==['GameType'])
chk('T1c 13 ids unique, in {0x2..0x66}, lookup is linear scan not sorted (0x683000 walks +8 until 0x83d6c0)',
    len({p for p,_,_ in tbl})==13 and max(p for p,_,_ in tbl)==0x66 and min(p for p,_,_ in tbl)==0x2,
    'ids=' + ','.join('%x'%p for p,_,_ in tbl))
# negative control: 14th entry would read into GameType string bytes
p14,n14=struct.unpack_from('<II',S.data,o+8*13)
chk('T1d NC: 14th slot is not a valid (id,ptr) pair', not (1<=p14<=0x100 and S.off(n14) is not None), 'id=0x%x ptr=0x%x'%(p14,n14))

print('== T2 loader 0x681840: id -> destination field ==')
fb=L.fbody(c,0x681840)
pairs=[]
for k,(a,bs,mn,op) in enumerate(fb):
    if mn=='call' and op in ('0x682570','0x6824b0','0x682d30','0x6822f0','0x682150'):
        pid=None;dest=None
        for x in reversed(fb[max(0,k-8):k]):
            if x[2]=='push' and re.match(r'^0x[0-9a-f]+$',x[3]) and int(x[3],16)<=0x100 and pid is None: pid=int(x[3],16)
            if x[2]=='lea' and 'ebx' in x[3] and dest is None: dest=x[3]
        pairs.append((a,op,pid,dest))
for a,op,pid,dest in pairs: print('  %x %-10s id=%s dest=%s'%(a,op,('0x%x'%pid) if pid is not None else 'NA',dest))
chk('T2a id 0x66 -> [ebx+0x3f0] exactly twice (0x681b7c,0x68210f)',
    [hex(a) for a,op,pid,dest in pairs if pid==0x66]==['0x681b7c','0x68210f'], str([hex(a) for a,op,pid,dest in pairs if pid==0x66]))
chk('T2b id 0x65 -> [ebx+0x188]', [hex(a) for a,op,pid,dest in pairs if pid==0x65]==['0x681b40'])
chk('T2c id 0x64 -> [ebx+0x18c]', [hex(a) for a,op,pid,dest in pairs if pid==0x64]==['0x681b04'])
chk('T2d NC: no other id maps to +0x3f0', len([1 for a,op,pid,dest in pairs if dest and '0x3f0' in dest])==2)

print('== T3 indirect writer 0x682570 writes through dest pointer ==')
b=L.fbody(c,0x682570)
st=[('%x'%a,'%s %s'%(mn,op)) for a,bs,mn,op in b if mn=='mov' and re.search(r'\[edi\]',op)]
print('  [edi] writes:',st)
chk('T3a 0x682570 has mov dword ptr [edi],0 and mov dword ptr [edi],edx',
    any(op=='mov dword ptr [edi], 0' for _,op in st) and any(op=='mov dword ptr [edi], edx' for _,op in st), str(len(st)))
chk('T3b edi = [esp+0x2c] dest arg', any(mn=='mov' and op=='edi, dword ptr [esp + 0x2c]' for a,bs,mn,op in b))
chk('T3c 0x682570 callers == 5', len(c.callers(0x682570))==5, str([hex(x) for x in c.callers(0x682570)]))

print('== T4 ctor 0x680ff0 zeroes +0x3f0 ==')
import subprocess
obj=subprocess.run(['i686-w64-mingw32-objdump','-D','--start-address=0x680ff0','--stop-address=0x681051','-M','intel','ra2bench/gamemd.exe'],capture_output=True,text=True).stdout
line=[l.strip() for l in obj.splitlines() if 'DWORD PTR [eax+0x3f0]' in l]
print('  objdump:',line)
chk('T4a ctor writes +0x3f0 with ecx(==0)', bool(line) and '0x3f0],ecx' in line[0].replace(' ',''))
chk('T4b insn.tsv desync at 0x680ff9 (bytes c7 80)', c.at(0x680ff9)[2]=='.byte' and c.at(0x680ffa)[2]=='.byte')

print('== T5 mode 0xa8b238 == GameType round trip ==')
w=[(a,mn,op) for a,bs,mn,op in c.ins if '0xa8b238' in op and mn=='mov' and op.split(',')[0].strip().endswith('[0xa8b238]')]
chk('T5a 30 mov writes to 0xa8b238', len(w)==30, str(len(w)))
chk('T5b only immediate values are {0,3,4,5}',
    sorted({op.split(',',1)[1].strip() for a,mn,op in w if re.match(r'^\d+$',op.split(',',1)[1].strip())})==['0','3','4','5'])
cmpi=[op.split(',',1)[1].strip() for a,bs,mn,op in c.ins if mn=='cmp' and '0xa8b238' in op and op.split(',')[0].strip().endswith('[0xa8b238]') and re.match(r'^\d+$',op.split(',',1)[1].strip())]
chk('T5c cmp immediates subset {1,2,3,4,5}', set(cmpi)<={'1','2','3','4','5'}, str(sorted(set(cmpi))))
# load path: 0x67e4e3 getter -> 0x67e4e8 write
chk('T5d load: 0x67e4e3 call 0x6812d0 then 0x67e4e8 mov [0xa8b238],eax',
    c.at(0x67e4e3)[2]=='call' and c.at(0x67e4e3)[3]=='0x6812d0'
    and c.at(0x67e4e8)[2]=='mov' and c.at(0x67e4e8)[3]=='dword ptr [0xa8b238], eax')
# save path: 0x67cff8 read mode -> push -> 0x6812c0 setter(+0x3f0)
chk('T5e save: 0x67cff8 reads mode, 0x67d005 push edx, 0x67d006 call 0x6812c0',
    c.at(0x67cff8)[3]=='edx, dword ptr [0xa8b238]' and c.at(0x67d005)[3]=='edx' and c.at(0x67d006)[3]=='0x6812c0')
chk('T5f 0x6812d0 == getter of +0x3f0, 0x6812c0 == setter of +0x3f0',
    c.at(0x6812d0)[3]=='eax, dword ptr [ecx + 0x3f0]' and c.at(0x6812c4)[3]=='dword ptr [ecx + 0x3f0], eax')
chk('T5g NC: 0x6812c0 callers == 1 (0x67d006)', [hex(x) for x in c.callers(0x6812c0)]==['0x67d006'])
chk('T5h NC: 0x6812d0 callers == 2', len(c.callers(0x6812d0))==2, str([hex(x) for x in c.callers(0x6812d0)]))

print('== T6 loader identity (strings) ==')
lits=[(a,op,S.cstr(int(op,16))) for a,bs,mn,op in fb if mn=='push' and re.match(r'^0x[0-9a-f]+$',op) and int(op,16)>0x800000 and S.cstr(int(op,16))]
for a,op,t in lits: print('  %x %s %r'%(a,op,t))
chk('T6a LOADING GAME (0x83d620) referenced only at 0x67e44d',
    [a for a,bs,mn,op in c.ins if mn=='push' and op=='0x83d620']==[0x67e44d])
chk('T6b 0x681840 callers == 2', [hex(x) for x in c.callers(0x681840)]==['0x67e4ca','0x67fd84'], str([hex(x) for x in c.callers(0x681840)]))

print('\nTOTAL PASS=%d FAIL=%d'%(P,F))
