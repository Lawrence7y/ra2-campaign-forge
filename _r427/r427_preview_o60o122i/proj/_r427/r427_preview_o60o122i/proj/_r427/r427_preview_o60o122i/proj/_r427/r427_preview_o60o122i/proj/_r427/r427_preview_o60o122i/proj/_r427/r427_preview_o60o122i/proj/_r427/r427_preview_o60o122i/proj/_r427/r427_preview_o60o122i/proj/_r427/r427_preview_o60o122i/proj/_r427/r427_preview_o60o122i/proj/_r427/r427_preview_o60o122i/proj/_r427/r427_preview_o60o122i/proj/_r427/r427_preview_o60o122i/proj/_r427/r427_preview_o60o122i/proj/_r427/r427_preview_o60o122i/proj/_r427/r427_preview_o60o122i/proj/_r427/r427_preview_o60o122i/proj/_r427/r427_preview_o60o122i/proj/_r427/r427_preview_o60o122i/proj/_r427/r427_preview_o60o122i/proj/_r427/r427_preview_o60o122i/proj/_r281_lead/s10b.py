import sys, pickle
sys.path.insert(0,'_r279')
from n_util import txt
insns=pickle.load(open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.pkl','rb'))
print('TOTAL insns', len(insns))
def show(pred,label,limit=60):
    hits=[(a,bs,m,o) for a,bs,m,o in insns if pred(a,m,o)]
    print('\n=== %s : count=%d ==='%(label,len(hits)))
    for a,bs,m,o in hits[:limit]:
        print('  0x%x  %-20s %s %s'%(a,bs.hex(),m,o))
show(lambda a,m,o: '0xb07dc8' in o or '0xb07e8' in o or '0xb07f' in o or '0xb07d' in o, 'globals 0xb07dxx/0xb07exx/0xb07fxx refs')
show(lambda a,m,o: m=='call' and o=='0x6a80a0','callers of 0x6a80a0')
print('\n=== ctx 0x6a49c0..0x6a4a40 ===')
for a,bs,m,o in insns:
    if 0x6a49c0<=a<0x6a4a40: print('  0x%x  %-20s %s %s'%(a,bs.hex(),m,o))
