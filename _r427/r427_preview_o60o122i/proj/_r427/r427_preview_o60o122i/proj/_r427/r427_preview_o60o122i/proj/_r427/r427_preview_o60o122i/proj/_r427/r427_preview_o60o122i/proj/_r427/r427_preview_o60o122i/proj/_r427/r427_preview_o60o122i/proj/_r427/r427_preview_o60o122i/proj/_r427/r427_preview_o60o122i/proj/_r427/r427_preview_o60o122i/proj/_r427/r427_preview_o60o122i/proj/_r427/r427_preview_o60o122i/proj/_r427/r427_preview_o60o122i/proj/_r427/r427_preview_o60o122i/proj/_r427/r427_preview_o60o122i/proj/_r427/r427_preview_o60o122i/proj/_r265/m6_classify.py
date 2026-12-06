import struct, pefile, bisect
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
EXE='../ra2bench/gamemd.exe'
pe=pefile.PE(EXE, fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase; data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TB,TN,TP,TR=secs[0][1],secs[0][2],secs[0][3],secs[0][4]
raw=data[TP:TP+TR]
def rd(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+vs and (va-rva)<rs:
            o=pr+(va-rva); return data[o:o+n]
    return b''
md=Cs(CS_ARCH_X86, CS_MODE_32); md.detail=False

# function starts: from objdump text (ret/int3 boundary heuristic, same as R264)
import re
pat=re.compile(r'^  ([0-9a-f]{6,8}):\t(?:[0-9a-f]{2} )+\s*\t(.*)$')
ins=[]
for ln in open('/tmp/text_r265.txt',errors='replace'):
    m=pat.match(ln)
    if m: ins.append((int(m.group(1),16), m.group(2).strip()))
ins.sort()
A=[a for a,_ in ins]; M=dict(ins)
mn=lambda t: t.split()[0] if t else ''
fs=set()
for i in range(len(ins)-1):
    if mn(ins[i][1]) in ('ret','int3','jmp'):
        j=i+1
        while j<len(ins) and mn(ins[j][1]) in ('nop','int3'): j+=1
        if j<len(ins): fs.add(ins[j][0])
fsl=sorted(fs)
def func_of(a):
    k=bisect.bisect_right(fsl,a)-1
    return fsl[k] if k>=0 else None
print('insns %d funcstarts %d'%(len(ins),len(fsl)))

def hits_of(t):
    pat4=struct.pack('<I',t); out=[]; i=0
    while True:
        i=raw.find(pat4,i)
        if i<0: break
        out.append(TB+i); i+=1
    return out

def classify(t):
    rows=[]
    for h in hits_of(t):
        code=rd(h-16,40)
        if not code: continue
        best=None
        for i in md.disasm(code,h-16):
            if i.address<=h<i.address+i.size:
                best=i; break
            if i.address>h: break
        if best is None:
            rows.append((h,None,'unaligned',None)); continue
        txt=best.mnemonic+' '+best.op_str
        hexa='%08x'%t
        # access class
        if best.mnemonic in ('mov','movzx','movsx') and best.op_str.split(',')[0].strip().startswith(('dword ptr ds:'+hexa,'word ptr ds:'+hexa,'byte ptr ds:'+hexa,'qword ptr ds:'+hexa,'ds:'+hexa)):
            cls='W'
        elif best.mnemonic in ('fstp','fst','fistp','fist'):
            cls='W'
        elif best.mnemonic in ('inc','dec','or','and','add','sub','xor') and 'ds:'+hexa in best.op_str:
            cls='RW'
        elif best.mnemonic in ('cmp','test'):
            cls='R'
        elif best.mnemonic=='lea':
            cls='ADDR'
        elif best.mnemonic=='push':
            cls='PUSH'
        else:
            cls='R'
        if best.mnemonic in ('fld','fild','fcom','fadd','fmul','fsub','fdiv'): cls='R'
        rows.append((h,best.address,'%s %s'%(best.mnemonic,best.op_str),cls))
    return rows

SLOTS=[0x87e180,0x87e250,0x87e1b8,0x87e190,0x87e1a0,0x87e1a8,0x87e1b0,0x87e238,0x87e23c,0x87e240,0x87e248,0x87e260,0x87e268,0x87e270,0x87e274,0x87e278,0x87e27c,0x87e280,0x87e288,0x87e28c,0x87e290,0x87e294,0x87e298,0x87e29c,0x87e2a0,0x87e2a4,0x87e2a8,0x87e2ac,0x87e2b0,0x87e2b4,0x87e2b8,0x87e2bc]
allrows={}
for t in SLOTS:
    r=classify(t); allrows[t]=r
    from collections import Counter
    c=Counter(x[3] for x in r)
    fns=sorted({func_of(x[0]) for x in r if x[0]})
    print('%08x n=%3d %s  funcs=%d %s'%(t,len(r),dict(c),len(fns),' '.join(('%x'%f if f else 'NA') for f in fns[:20])))
import json
json.dump({('%08x'%t):[[ '%08x'%a if a else '', ins, '%08x'%i if i else '', c] for a,i,ins,c in r] for t,r in allrows.items()}, open('m6.json','w'), indent=0)
