# R266 m9: 0x4071a0 (rate/cap/ms) 三参数语义 + 0x407100/0x407150 字段写入表
import re
A=[]
for l in open('_r265/work_A/full_text.asm',errors='replace'):
    m=re.match(r'^\s+([0-9a-f]{6,}):\t(.*)$',l)
    if m: A.append((int(m.group(1),16),m.group(2).split('\t')[-1].rstrip()))
R={}
for v,mn in A: R[v]=mn
print('== 0x407100 field writes ==')
for v in sorted(R):
    if 0x407100<=v<0x407142: print('  %08x %s'%(v,R[v]))
print('== 0x4071a0 (ret 0x8, pops 2 stack args) ==')
for v in sorted(R):
    if 0x4071a0<=v<0x4071c0: print('  %08x %s'%(v,R[v]))
print('== evaluate: cap=0x64, first push arg=0x3e8, second=0x0 -> [+0xc]=(0x64<<16)/0x3e8 ; [+0x10]=0x3e8 ; [+0x14]=0')
print('   (0x64<<16)=%d /1000 = %d = 0x%x'%(0x64<<16,(0x64<<16)//1000,(0x64<<16)//1000))
print('== 0x407150 ==')
for v in sorted(R):
    if 0x407150<=v<0x407160: print('  %08x %s'%(v,R[v]))
print('== 0x4071b0 getter ==')
for v in sorted(R):
    if 0x4071b0<=v<0x4071c0: print('  %08x %s'%(v,R[v]))
print('== 0x4010a0 has-data test (bit1 on 3 sub-buffers) ==')
for v in sorted(R):
    if 0x4010a0<=v<0x401100: print('  %08x %s'%(v,R[v]))
