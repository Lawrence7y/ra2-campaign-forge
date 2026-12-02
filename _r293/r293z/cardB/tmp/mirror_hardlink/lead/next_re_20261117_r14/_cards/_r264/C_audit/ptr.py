import pickle,re,json
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
va2i={v:i for i,(v,b,t) in enumerate(ins)}
def dump(va,n):
    i=va2i[va]
    for k in range(n): print("%08x %s"%(ins[i+k][0],ins[i+k][2]))
print("=== region 0x403e90..0x404060 (record area init) ===")
dump(0x403e90,150)
