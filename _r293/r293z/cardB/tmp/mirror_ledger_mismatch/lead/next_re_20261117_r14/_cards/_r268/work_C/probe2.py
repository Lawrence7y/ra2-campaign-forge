import re,sys
DIS='/tmp/r268_text.dis'
targets={'0x4069f0','0x406a30','0x406a60','0x406a90','0x406de0','0x406bc9','0x7cbdaf','0x7cbed3','0x7c89da','0x7c8b3d','0x5b4630'}
pat=re.compile(r'^\s*([0-9a-f]+):\t(\S+)\s*(.*)$')
hit={k:{'calljmp':0,'other':0,'lines':[]} for k in targets}
nlines=0
for line in open(DIS,'r',errors='replace'):
    nlines+=1
    m=pat.match(line)
    if not m: continue
    mn,ops=m.group(2),m.group(3)
    for t in targets:
        if t not in ops: continue
        if mn in ('call','jmp','callw','ljmp','jmpw') and re.search(r'(^|[^0-9a-zA-Z_])'+t+r'($|[^0-9a-f])',ops):
            hit[t]['calljmp']+=1
        else:
            hit[t]['other']+=1
        if len(hit[t]['lines'])<8: hit[t]['lines'].append(line.rstrip())
print("DIS_LINES",nlines)
for t in targets:
    print("REF %s calljmp=%d other=%d"%(t,hit[t]['calljmp'],hit[t]['other']))
    for l in hit[t]['lines']: print("    ",l)
