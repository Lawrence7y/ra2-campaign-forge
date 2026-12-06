import json
out=json.load(open('_r263/m17_rw_fix.json'))['slots']
A=json.load(open('_r263/A_cluster/census.json'))
d=[]
for s,v in sorted(out.items()):
    a=A.get('0x'+s.lstrip('0'))
    if not a: a=A.get('0x'+s)
    if not a: d.append((s,'MISSING')); continue
    if a['count']!=v['n']: d.append((s,'count A=%d mine=%d'%(a['count'],v['n'])))
    asites={x['insn_va'] for x in a['sites']}
    mine={'0x'+x for x in v['W']}|{'0x'+x for x in v['R']}
    if asites!=mine: d.append((s,'sites +%r -%r'%(sorted(mine-asites)[:3],sorted(asites-mine)[:3])))
    # rw classification agreement
    for x in a['sites']:
        sv=x['insn_va'][2:]
        k='W' if sv in v['W'] else ('R' if sv in v['R'] else None)
        if k and k!=x['rw']: d.append((s,'rw mismatch @%s A=%s mine=%s'%(x['insn_va'],x['rw'],k)))
print('diff vs A card:',d if d else 'NONE (counts, site sets and R/W labels all identical)')
# also compare A's "kind" slot-level label vs mine
for s,v in sorted(out.items()):
    a=A.get('0x'+s.lstrip('0'))
    if not a: a=A.get('0x'+s)
    if not a: continue
    mine_kind = 'R/W' if (v['W'] and v['R']) else ('W' if v['W'] else ('R' if v['R'] else '-'))
    ak = a.get('kind'); ak = ak if isinstance(ak,str) else (ak[0] if ak else None)
    if ak and ak!=mine_kind: print('  kind label diff %s A=%s mine=%s'%(s,ak,mine_kind))
json.dump(d,open('_r263/m18_diff.json','w'),indent=1)
