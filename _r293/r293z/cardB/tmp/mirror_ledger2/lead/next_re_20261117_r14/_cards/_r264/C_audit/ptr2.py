import pickle,json
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
va2i={v:i for i,(v,b,t) in enumerate(ins)}
slots=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/slots.json'))
kinds={}
for k in ('A','B','C','W'):
    for a in slots[k]: kinds.setdefault(a,[]).append(k)
def dump(va,n,label=''):
    print("--- %s %08x ---"%(label,va)); i=va2i[va]
    for k in range(n): print("%08x %s"%(ins[i+k][0],ins[i+k][2]))
dump(0x401000,90,'401000 (ctor taking 0x87e1b8)')
dump(0x4072c0,40,'4072c0')
print("taken addrs kinds:", {"%08x"%a:kinds.get(a) for a in (0x8a03d8,0xaa1070,0xabd458,0xabe368,0xb45b10,0x87e180,0x87e250,0x87e1b8)})
for a in (0x4a8918,0x4ae706,0x5452d7,0x596473,0x758bf1):
    dump(a,6,'cmp ctx')
