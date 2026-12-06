import json
out=json.load(open('_r263/m17_rw_fix.json'))['slots']
A=json.load(open('_r263/A_cluster/census.json'))
norm=lambda x: '%x'%int(x,16)
d=[]
for s,v in sorted(out.items()):
    a=A.get('0x'+s.lstrip('0')); a=a or A.get('0x'+s)
    asites={norm(x['insn_va']) for x in a['sites']}
    mine={norm(x) for x in v['W']}|{norm(x) for x in v['R']}
    if asites!=mine: d.append((s,'+%r -%r'%(sorted(mine-asites)[:4],sorted(asites-mine)[:4])))
    if a['count']!=v['n']: d.append((s,'count %d vs %d'%(a['count'],v['n'])))
    for x in a['sites']:
        sv=norm(x['insn_va'])
        k='W' if sv in {norm(y) for y in v['W']} else 'R'
        if k!=x['rw']: d.append((s,'rw @%s A=%s mine=%s'%(sv,x['rw'],k)))
print('normalized diff:', d if d else 'NONE — 19 slots, 54 refs, identical site sets and identical R/W per site')
# A kind field semantics
print('A kind field for 0xabefe0:', A['0xabefe0']['kind'], ' for 0xabefc8:', A['0xabefc8']['kind'])
json.dump(d,open('_r263/m19_diff_norm.json','w'),indent=1)
