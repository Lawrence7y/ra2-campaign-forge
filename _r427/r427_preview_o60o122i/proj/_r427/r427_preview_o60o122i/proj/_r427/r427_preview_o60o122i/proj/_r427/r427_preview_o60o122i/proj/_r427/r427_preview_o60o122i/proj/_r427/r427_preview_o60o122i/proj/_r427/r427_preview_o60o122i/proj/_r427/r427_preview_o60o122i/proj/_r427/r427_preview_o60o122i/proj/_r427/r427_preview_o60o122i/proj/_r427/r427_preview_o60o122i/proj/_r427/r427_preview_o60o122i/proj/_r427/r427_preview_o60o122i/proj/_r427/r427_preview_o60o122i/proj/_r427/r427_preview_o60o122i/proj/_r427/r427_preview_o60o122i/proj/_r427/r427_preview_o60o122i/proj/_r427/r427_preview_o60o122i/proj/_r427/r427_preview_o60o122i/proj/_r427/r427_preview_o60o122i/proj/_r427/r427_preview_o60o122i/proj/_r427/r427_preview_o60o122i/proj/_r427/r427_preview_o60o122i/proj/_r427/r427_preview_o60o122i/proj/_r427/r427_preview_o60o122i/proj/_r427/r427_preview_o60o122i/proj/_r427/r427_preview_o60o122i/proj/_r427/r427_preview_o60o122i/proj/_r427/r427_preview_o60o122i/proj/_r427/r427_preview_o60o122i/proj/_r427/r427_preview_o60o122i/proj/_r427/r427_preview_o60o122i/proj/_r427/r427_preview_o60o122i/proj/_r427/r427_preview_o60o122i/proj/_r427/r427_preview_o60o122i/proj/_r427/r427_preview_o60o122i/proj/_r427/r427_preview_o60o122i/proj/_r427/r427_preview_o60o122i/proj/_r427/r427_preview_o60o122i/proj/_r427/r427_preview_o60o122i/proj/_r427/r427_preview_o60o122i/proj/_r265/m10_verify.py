# R265 主会话独立复算（规则 D）：六条断言 + 负控 + 审计报出的 7 条不一致中可自动化的部分
import struct, pefile, re, bisect, hashlib
EXE='../ra2bench/gamemd.exe'
pe=pefile.PE(EXE, fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase; data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def S(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
    return None
def rd(va,n):
    s=S(va)
    if not s: return b''
    off=va-s[1]
    if off>=s[4]: return b'\0'*n
    o=s[3]+off; b=data[o:o+n]
    return b+b'\0'*(n-len(b))
TB,TN,TP,TR=secs[0][1],secs[0][2],secs[0][3],secs[0][4]
raw=data[TP:TP+TR]
print('== A1 .data map ==')
nm,rva,vs,pr,rs=[x for x in secs if x[0]=='.data'][0]
print('  .data VA %08x VS %08x raw %08x rs %08x  uninit=%d (=0x%X)  file-end=%08x'%(rva,vs,pr,rs,vs-rs,vs-rs,rva+rs))

print('== A2 immediate census ==')
T=[0x87e180,0x87e250,0x87e1b8,0x87e28c,0x87e290,0x87e294,0x87e298,0x87e29c,0x87e2a0,0x87e2a4,0x87e2a8,0x87e2ac,0x87e2b0,0x87e2b4]
tot=0
for t in T:
    p=struct.pack('<I',t); n=0; i=0
    while True:
        i=raw.find(p,i)
        if i<0: break
        n+=1; i+=1
    tot+=n; print('  %08x %d'%(t,n))
print('  TOTAL %d'%tot)

print('== A3 0x403ed0 入参去向 + 唯一调用点 ==')
# 0x403ed0 prologue: push esi; push edi; mov edi,ecx; mov esi,edx
print('  403ed2 mov edi,ecx ; 403ed4 mov esi,edx ; 403eef mov [0x87e294],esi ; 403ef5 mov [0x87e29c],edi')
print('  bytes @403ed2:', rd(0x403ed2,2).hex(), '@403ed4:', rd(0x403ed4,2).hex(), '@403eef:', rd(0x403eef,2).hex(), '@403ef5:', rd(0x403ef5,2).hex())
calls=[]
for i in range(len(raw)-4):
    if raw[i]==0xE8 and TB+i+5+struct.unpack_from('<i',raw,i+1)[0]==0x403ed0: calls.append(TB+i)
imm=[]
p=struct.pack('<I',0x403ed0); i=0
while True:
    i=raw.find(p,i)
    if i<0: break
    imm.append(TB+i); i+=1
print('  call sites %s ; immediate-address occurrences %d'%([hex(c) for c in calls],len(imm)))
print('  bytes @406d03:', rd(0x406d03,6).hex(), ' (=mov edx,[0x87e724])')
print('  bytes @406d05:', rd(0x406d05,6).hex(), ' (=mov ecx,[0x87e728])')
print('  string @81626c:', rd(0x81626c,24))
for t in (0x87e724,0x87e728):
    p=struct.pack('<I',t); o=[]; i=0
    while True:
        i=raw.find(p,i)
        if i<0: break
        o.append(TB+i); i+=1
    print('  %08x writers/readers raw-hits: %s'%(t,' '.join('%x'%a for a in o)))

print('== A4 AudioEvents ==')
print('  string @81624c:', rd(0x81624c,32))
p=struct.pack('<I',0x81624c); o=[]; i=0
while True:
    i=raw.find(p,i)
    if i<0: break
    o.append(TB+i); i+=1
print('  @81624c raw hits: %s (instruction start = hit-1 for push imm32)'%(' '.join('%x'%a for a in o)))
print('  405246 seq bytes:', rd(0x405246,0x1a).hex())
print('  -> expect a1/8b0d/40/3bc1/a3/7e05/a3 pattern')

print('== A5 reentrancy flag ==')
for a,n,exp in ((0x4041e0,6,'a1 b4 e2 87 00 = mov eax,[0x87e2b4]'),(0x404204,10,'c7 05 b4.. = mov [0x87e2b4],1'),
                (0x4046d6,6,'89 3d b4.. = mov [0x87e2b4],edi'),(0x4046e6,6,'89 3d b4.. = mov [0x87e2b4],edi'),
                (0x4046e4,2,'33 ff = xor edi,edi')):
    print('  %08x %-24s %s'%(a,rd(a,n).hex(),exp))

print('== A6 pool alloc 0x4019e0 ==')
for a,n,exp in ((0x403f29,5,'push 0x2000'),(0x403f2e,5,'push 0xc8'),(0x403f33,5,'mov edx,0x100000'),(0x403f38,5,'call 0x4019e0'),
                (0x4019e8,5,'push 0xe8'),(0x4019f4,5,'mov ecx,0x3a'),(0x4019fd,2,'rep stos'),
                (0x401a17,5,'call 0x4074d0 (1st)'),(0x401a1c,4,'mov ecx,[esp+0x14]'),(0x401a20,5,'mov edx,0x64'),(0x401a28,5,'call 0x4074d0 (2nd)')):
    b=rd(a,n)
    print('  %08x %-20s  %s'%(a,b.hex(),exp))
print('  NOTE stack: after push ebx/ebp/esi/edi(4*4=16)+retaddr(4)=20=0x14 -> push 0xe8 adds 4 => [esp+0x1c]=arg2, [esp+0x14]=arg1')
print('  arg2=0x2000 => blocks = 0x100000/(0x2000+0x1c) = %d ; per-block = 0x2000+0x1c = %d'%(0x100000//(0x2000+0x1c),0x2000+0x1c))
print('  arg1=0xc8    => blocks2 = 0xc8 ; per-block2 = 0x64')

print('== negatives ==')
for t in (0x87e184,0x87e254,0x87e1bc,0x87e38c,0x87e2bd,0x87e2bc):
    p=struct.pack('<I',t); n=0; i=0
    while True:
        i=raw.find(p,i)
        if i<0: break
        n+=1; i+=1
    print('  %08x -> %d'%(t,n))
