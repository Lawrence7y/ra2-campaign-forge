import sys
sys.path.insert(0,'_r279')
insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:i for i,(a,b,m,o) in enumerate(insns)}
print('=== A. writes to esi in 0x52d999..0x52dcf0 (before dispatch) ===')
for a,b,m,o in insns:
    if 0x52d999<=a<0x52dcf0 and m in ('mov','xor','lea','add','sub','or','and','inc','dec','pop') and (o.startswith('esi') or o.startswith('esi,') or ', esi' in o):
        print('  %08x %-8s %s'%(a,m,o))
print()
print('=== B. 0x52e5e3..0x52e740 ===')
for a,b,m,o in insns:
    if 0x52e5e3<=a<0x52e740: print('  %08x %-8s %s'%(a,m,o))
print()
print('=== C. callers of 0x52d999 ===')
for a,b,m,o in insns:
    if m in ('call','jmp') and o in ('0x52d999','0x52d9a0'):
        print('  %08x %s %s'%(a,m,o))
