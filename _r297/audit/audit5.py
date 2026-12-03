import json,collections
sj=json.load(open('out/reverse/symbols.json'))
tgt={'007EE3B0':'vtable_stored_by_dtor','005D8590':'setter_base','005D8730':'setter_derived','005C5990':'dtor'}
found=collections.defaultdict(list)
for k,c in sj['classes'].items():
    for f in ('vtable_va','col_va','type_descriptor_va'):
        v=c.get(f)
        if isinstance(v,str) and v.upper() in tgt: found[tgt[v.upper()]].append((k,f))
    for i,a in enumerate(c.get('vfuncs') or []):
        if str(a).upper() in tgt: found[tgt[str(a).upper()]].append((k,'slot%d'%i))
for k in tgt.values(): print(k,'->',found[k][:10],'n=',len(found[k]))
# which class owns vtable 007EE3B0 ?
print('vtable_7ee3b0_owner',[(k,c.get('name'),c.get('vfunc_count')) for k,c in sj['classes'].items() if str(c.get('vtable_va','')).upper()=='007EE3B0'])
# any class whose vfuncs contain 0x5c59xx neighbourhood
near=[(k,i,a) for k,c in sj['classes'].items() for i,a in enumerate(c.get('vfuncs') or []) if isinstance(a,str) and 0x5C5900<=int(a,16)<=0x5C5A00]
print('vfuncs_near_5c59xx',near[:20],len(near))
print('all_vtable_vas_7ee3b0_present', any(str(c.get('vtable_va','')).upper()=='007EE3B0' for c in sj['classes'].values()))
