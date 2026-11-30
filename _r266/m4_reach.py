# R266 m4: 槽 0 对象 0x87e2c0 的可达性（谁在 0x406c4c 覆盖槽 0）+ 反控
import re
L=open('_r265/work_A/full_text.asm',errors='replace').read().split('\n')
A=[]
for l in L:
    m=re.match(r'^\s+([0-9a-f]{6,}):\t(.*)$',l)
    if m: A.append((int(m.group(1),16),m.group(2).split('\t')[-1]))
def region(a,b):
    for v,mn in A:
        if a<=v<b: print('  %08x %s'%(v,mn))
print('== writer 0x406c4c context (0x406c3a..0x406c56) ==')
region(0x406c3a,0x406c58)
print('== what eax holds: 0x406c3a mov eax,ds:0x87e728 ; 0x406c40 add eax,0x68 ==')
print('  0x406c43 push 0x816280 ; 0x406c48 lea ecx,[esp+0x30] ; 0x406c4c mov ds:0x87e73c,eax ; then call 0x4739f0')
print('== readers of slot 0 (idx 0) with function attribution ==')
SL=0x87e73c
for v,mn in A:
    if 'ds:0x87e73c' in mn or '0x87e73c' in mn.replace('ds:',''):
        print('  %08x %s'%(v,mn))
print('== control: refs to 0x87e740 (slot 1) count ==')
print('  ',sum(1 for v,mn in A if '0x87e740' in mn))
print('== control: refs to 0x87e73c in .text after 0x406d40 (post-init consumers)? ==')
print('  ',sum(1 for v,mn in A if '0x87e73c' in mn and v>0x406d40))
