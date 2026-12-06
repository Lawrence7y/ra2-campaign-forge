# R278 main-session recount of subagent B's Q1: does xwis.dll reader 0x10033ce0 hang off DllMain?
import struct, collections
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
P='ra2bench/xwis.dll'
import os
if not os.path.exists(P):
    for c in ('ra2bench','out','.'):
        pass
D=open(P,'rb').read()
pe_off=struct.unpack_from('<I',D,0x3c)[0]
nsec=struct.unpack_from('<H',D,pe_off+6)[0]
optsz=struct.unpack_from('<H',D,pe_off+20)[0]
IB=struct.unpack_from('<I',D,pe_off+0x34)[0]
entry=struct.unpack_from('<I',D,pe_off+0x28)[0]
secs=[]
for i in range(nsec):
    o=pe_off+0x18+optsz+i*0x28
    nm=D[o:o+8].rstrip(b'\0').decode('latin1')
    vs,va,rs,pr=struct.unpack_from('<IIII',D,o+8)
    secs.append((nm,IB+va,vs,rs,pr))
print('ImageBase=%08x entry RVA=%08x secs=%s'%(IB,entry,[(s[0],hex(s[1]),hex(s[2])) for s in secs]))
def rd(va,n):
    for nm,v,vs,rs,pr in secs:
        if v<=va<v+rs: return D[pr+(va-v):pr+(va-v)+n]
    return b''
# all E8 within sections (not whole file: only executable section bytes are code)
calls=collections.defaultdict(list)
tot=0
for nm,v,vs,rs,pr in secs:
    if not (nm=='.text' or nm=='.init' or nm=='.data' and False): 
        if nm!='.text': continue
    body=D[pr:pr+rs]
    for i in range(len(body)-5):
        if body[i]==0xe8:
            rel=struct.unpack_from('<i',body,i+1)[0]
            src=v+i
            tgt=(src+5+rel)&0xffffffff
            calls[tgt].append(src); tot+=1
print('E8 total in .text only =',tot)
def show(t):
    return [(hex(s)) for s in calls.get(t,[])]
for tgt in (0x10033ce0,0x10034131,0x10032ffd,0x10025c80):
    print('  callers of %08x : %s'%(tgt,show(tgt)))
# callers of the function that calls the reader
for c in calls.get(0x10033ce0,[]):
    print('  reader caller %08x ctx:'%c, rd(c-16,32).hex(' '))
print('--- backward: who calls 0x10034131 ---')
for c in calls.get(0x10034131,[]):
    print('  %08x ctx:'%c, rd(c-16,32).hex(' '))
