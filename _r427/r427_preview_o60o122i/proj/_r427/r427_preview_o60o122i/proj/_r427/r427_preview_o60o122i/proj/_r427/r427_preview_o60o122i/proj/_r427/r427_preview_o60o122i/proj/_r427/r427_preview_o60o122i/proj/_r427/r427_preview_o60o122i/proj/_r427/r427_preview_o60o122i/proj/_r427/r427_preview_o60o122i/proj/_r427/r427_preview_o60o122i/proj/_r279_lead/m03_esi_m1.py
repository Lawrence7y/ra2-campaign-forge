import sys
sys.path.insert(0,'_r279')
insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:i for i,(a,b,m,o) in enumerate(insns)}
print('=== 全函数内 esi 被写成 0xffffffff / -1 的位置 ===')
for a,b,m,o in insns:
    if 0x52d999<=a<0x52e816:
        if m in ('mov','or','xor','lea','add','sub') and o.startswith('esi') and ('ffffffff' in o or '-1' in o):
            print('   %08x %-8s %s'%(a,m,o))
        if m=='or' and 'esi' in o and 'ffffffff' in o: print('   %08x OR %s'%(a,o))
print()
print('=== 0x52dca1..0x52dce1 派发前 esi 语义 ===')
for a,b,m,o in insns:
    if 0x52dca1<=a<0x52dce8: print('   %08x %-8s %s'%(a,m,o))
print()
print('=== 各 case 结尾 esi 值（case 17/18 -> 0x52e119 区）===')
for a,b,m,o in insns:
    if 0x52e119<=a<0x52e1a0: print('   %08x %-8s %s'%(a,m,o))
