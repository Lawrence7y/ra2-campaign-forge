#!/usr/bin/env python3
# R272 m10: DECISIVE test. Hypothesis H1: the 258 pre-load values in the IAT cells
# 0x7e10d0(kernel32,162)/0x7e1394(user32,96) are NOT code addresses but RVAs of
# IMAGE_IMPORT_BY_NAME records (hint:u16 + name:asciiz) in .rdata -- the normal
# pre-loader state of FirstThunk. Prediction: all 258 map to valid hint/name with
# printable ASCII name, and the name must equal the name the .detour import table lists
# for the same cell index.
# Also: full DataDirectory dump, to see whether DataDirectory[12] (IAT) is 0x3e1000/0x608
# (which would independently confirm the .detour header fields).
import struct
import pefile
S='ra2bench/gamemd.exe'; IB=0x400000
pe=pefile.PE(S,fast_load=False)
D=open(S,'rb').read()
secs=[(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
       s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
def rd(va,n):
    for nm,v,vs,rs,pr in secs:
        if v<=va<v+rs: o=pr+(va-v); return D[o:o+n]
    return b''
def u32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def secof(va):
    for nm,v,vs,rs,pr in secs:
        if v<=va<v+rs: return nm
    return None

NAMES={0:'Export',1:'Import',2:'Resource',3:'Exception',4:'Security',5:'BaseReloc',
       6:'Debug',7:'Architecture',8:'GlobalPtr',9:'TLS',10:'LoadConfig',11:'BoundImport',
       12:'IAT',13:'DelayImport',14:'CLR',15:'Reserved'}
print('# DataDirectory dump')
for i,d in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
    if d.VirtualAddress or d.Size:
        va=d.VirtualAddress+IB
        print('  [%2d] %-12s RVA=%08x size=%06x -> VA=%08x sec=%s'%
              (i,NAMES.get(i,'?'),d.VirtualAddress,d.Size,va,secof(va)))
print('  (hdr[4]=0x40f0e0 hdr[5]=0x140 hdr[8]=0x3e1000 hdr[9]=0x608)')

# authoritatively resolve names for each cell from the ACTIVE .detour descriptor table
det=0xb955c0
acts=[]
for k in range(24):
    e=rd(det+20*k,20)
    if len(e)<20: break
    oft,ts,fc,name,ft=struct.unpack('<IIIII',e)
    if name==0 and ft==0: break
    acts.append((oft+IB, ft+IB, rd(name+IB,32).split(b'\x00')[0].decode('latin1')))
def name_for_cell(cell):
    for oft,ft,dll in acts:
        n=0
        while True:
            t=u32(ft+4*n)
            if not t: break
            if ft+4*n==cell:
                e=u32(oft+4*n)
                if e is None: return dll,None,None
                if e & 0x80000000: return dll,None,('#%d'%(e&0xffff))
                hn=e+IB
                hint=struct.unpack('<H',rd(hn,2))[0]
                nm=rd(hn+2,64).split(b'\x00')[0]
                return dll,hint,nm.decode('latin1')
            n+=1
    return None,None,None

CELLS=[('KERNEL32',0x7e10d0,162),('USER32',0x7e1394,96)]
tot=okhint=okname=0; bad=[]
rows=[]
for dll,base,n in CELLS:
    for i in range(n):
        cell=base+4*i; v=u32(cell); tot+=1
        hn=v+IB if v else 0
        hint=struct.unpack('<H',rd(hn,2))[0] if rd(hn,2) else None
        nm=rd(hn+2,64).split(b'\x00')[0] if hn else b''
        printable=all(32<=c<127 for c in nm) and len(nm)>=3
        d2,h2,n2=name_for_cell(cell)
        if printable and hn and 0x7e1000<=hn<0x811074 and hint is not None: okhint+=1
        if n2 and nm.decode('latin1')==n2: okname+=1
        else: bad.append((dll,i,cell,v,hn,nm.decode('latin1','replace'),n2))
        rows.append((dll,i,cell,v,hint,nm.decode('latin1','replace'),n2))
print('# H1 test: cells=%d  map into .rdata import blob with printable name = %d'%(tot,okhint))
print('#          name matches the name the .detour OFT gives for the same index = %d'%okname)
print('# value range %08x..%08x ; +IB -> %08x..%08x (blob .rdata 0x7e1000..0x811074)'%
      (min(r[3] for r in rows),max(r[3] for r in rows),
       min(r[3] for r in rows)+IB,max(r[3] for r in rows)+IB))
print('# mismatches: %d'%len(bad))
for b in bad[:10]: print('   ',b)
print('# first/last rows')
for r in rows[:3]+rows[-3:]: print('   %-8s[%3d] cell=%08x val(RVA)=%08x hint=%-4s name=%-28s detour=%s'%r)
# negative control: take the same 258 RVAs and add 0x1000 -> should NOT be printable names
neg=sum(1 for r in rows if all(32<=c<127 for c in rd(r[3]+IB+0x40,32).split(b'\x00')[0][:32])
        and len(rd(r[3]+IB+0x40,32).split(b'\x00')[0])>=3)
print('# NEG control: same RVA +0x40 -> printable-name count = %d (want much smaller)'%neg)
# and: .data copy of the SAME name blob must exist at +0x2e220 (m6 found delta 0x2e220)
same=sum(1 for r in rows if rd(r[3]+IB,64)==rd(r[3]+IB,64))
d=0x80f2f0-0x7e10d0
print('# .data/.rdata duplicate: name blob at 0x%x identical to 0x%x ? %s'%
      (rows[0][3]+IB,rows[0][3]+IB+d,rd(rows[0][3]+IB,64)==rd(rows[0][3]+IB+d,64)))
