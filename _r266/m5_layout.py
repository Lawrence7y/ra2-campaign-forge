# R266 m5: 0x78 B 子缓冲布局的间隙拟合律 + 容量表 + 正反控
import re
GAP=[(0x87e1b8,0x87e250),(0x87e250,0x87e2c0),(0x87e2c0,0x87e340),(0x87e340,0x87e3c0),(0x87e3c0,0x87e450),
     (0x87e450,0x87e4e0),(0x87e4e0,0x87e578),(0x87e578,0x87e5f8),(0x87e5f8,0x87e6a0),(0x87e6a0,0x87e724)]
OBJ=0x78
print('== gap-fit law: object size 0x78 vs next-object gaps ==')
for a,b in GAP:
    print('  %08x .. %08x gap=0x%03x  0x78 fits=%s  slack=0x%x'%(a,b,b-a,(b-a)>=OBJ,(b-a)-OBJ))
print('  all fit=',all((b-a)>=OBJ for a,b in GAP))
print('== capacity table per object (0x401000 writes 0x4000/0x64/0x2000 into +0x8 of the 3 sub-buffers; 0x4071a0 overrides) ==')
L=open('_r265/work_A/full_text.asm',errors='replace').read().split('\n')
A=[]
for l in L:
    m=re.match(r'^\s+([0-9a-f]{6,}):\t(.*)$',l)
    if m: A.append((int(m.group(1),16),m.group(2).split('\t')[-1]))
for v,mn in A:
    if 0x401000<=v<0x401076 and re.search(r'(mov\s+edx,0x|push   0x|call   0x4071a0)',mn):
        print('  %08x %s'%(v,mn))
print('== control: object size 0x80/0x90 also fits? ==')
for sz in (0x78,0x7c,0x80,0x90,0x98,0xa8):
    ok=all((b-a)>=sz for a,b in GAP)
    exact=sum(1 for a,b in GAP if (b-a)>=sz)
    print('  size 0x%02x fits_all=%s fits_count=%d/%d'%(sz,ok,exact,len(GAP)))
print('== control: 8 objects must be non-overlapping with 0x78 ==')
ok=all(GAP[i][1]<=GAP[i+1][0] for i in range(len(GAP)-1)) if False else None
print('  tail of last object 0x87e6a0+0x78 = %08x ; next global 0x87e724 slack=0x%x'%(0x87e6a0+0x78,0x87e724-(0x87e6a0+0x78)))
