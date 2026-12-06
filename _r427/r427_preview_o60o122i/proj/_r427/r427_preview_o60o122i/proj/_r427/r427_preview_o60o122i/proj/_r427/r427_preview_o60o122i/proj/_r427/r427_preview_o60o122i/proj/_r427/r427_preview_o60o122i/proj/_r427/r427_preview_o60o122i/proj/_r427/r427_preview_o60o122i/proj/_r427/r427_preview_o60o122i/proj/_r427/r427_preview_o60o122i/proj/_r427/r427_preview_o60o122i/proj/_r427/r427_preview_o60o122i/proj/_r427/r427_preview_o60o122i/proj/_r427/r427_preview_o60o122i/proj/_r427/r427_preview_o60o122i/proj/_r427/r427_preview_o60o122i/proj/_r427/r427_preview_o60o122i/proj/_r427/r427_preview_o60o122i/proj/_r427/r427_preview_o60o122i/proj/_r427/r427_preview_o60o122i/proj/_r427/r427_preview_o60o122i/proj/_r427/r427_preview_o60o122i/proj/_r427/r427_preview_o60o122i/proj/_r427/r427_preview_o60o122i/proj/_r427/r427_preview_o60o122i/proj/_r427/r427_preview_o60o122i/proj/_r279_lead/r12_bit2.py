import sys
sys.path.insert(0,'_r279')
insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:i for i,(a,b,m,o) in enumerate(insns)}
print('=== A. bit2 setter 0x52f9f2 context (0x52f9b0..0x52fa00) ===')
for a,b,m,o in insns:
    if 0x52f9b0<=a<0x52fa00: print('  %08x %-8s %s'%(a,m,o))
print()
print('=== B. 0x531cc0 (modal?) first 20 ===')
i=idx[0x531cc0]; n=0
while i<len(insns) and n<18:
    a,b,m,o=insns[i]; print('  %08x %-8s %s'%(a,m,o)); i+=1; n+=1
    if m=='ret': break
print()
print('=== C. who calls 0x52f9xx containing bit2 setter: func start ===')
def fs(a):
    i=idx[a]
    while i>0:
        if insns[i-1][2]=='ret': return insns[i][0]
        i-=1
    return None
F=fs(0x52f9f2); print('  func start=%08x'%F)
for a,b,m,o in insns:
    if m in ('call','jmp') and o=='0x%x'%F: print('   caller %08x %s'%(a,m))
print()
print('=== D. any or/inc/bts on 0xa8d5f8 anywhere (all setter candidates) ===')
for a,b,m,o in insns:
    if 'a8d5f8' in o and (m in ('or','and','xor','inc','dec','add','sub','bts','btr','not') or 'a8d5f8]' in o):
        print('  %08x %-8s %s'%(a,m,o))
