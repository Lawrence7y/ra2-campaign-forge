P='_r281_lead/insn.tsv'
ins=[]
for ln in open(P,encoding='utf-8',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    ins.append((a,p[1],p[2],p[3]))
addr2i={a:i for i,(a,_,_,_) in enumerate(ins)}
import re
tgt={}
for a,bs,mn,op in ins:
    if mn in ('call','jmp') and re.match(r'^(call|jmp)\s+0x[0-9a-f]+$',op):
        t=int(op.split('0x')[1],16); tgt.setdefault(t,[]).append(a)
for s in (0x5ef4da,0x5ef233,0x5ef240,0x67e43b,0x67e4be,0x5d6130,0x67d300,0x67e72d,0x686b18,0x6812cd,0x77b29d):
    print('%x callers=%s'%(s, [hex(x) for x in tgt.get(s,[])][:8]), 'njmp' , len(tgt.get(s,[])))
def dump(s,e,lbl):
    print('---',lbl,'---')
    for a,bs,mn,op in ins:
        if s<=a<=e: print('%x\t%s'%(a,op))
dump(0x5ef4da,0x5ef520,'5ef4da prologue')
dump(0x67e4be,0x67e550,'67e4be block')
# mode==5 reads
print('=== cmp mode,5 sites ===')
for a,bs,mn,op in ins:
    if '0xa8b238' in op and op.split(',')[0].endswith('0xa8b238]'):
        print('%x\t%s'%(a,op))
