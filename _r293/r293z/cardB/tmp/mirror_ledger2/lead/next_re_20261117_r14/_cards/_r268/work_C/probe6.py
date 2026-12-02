import re,struct,pefile
DIS='/tmp/r268_text.dis'; EXE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b=open(EXE,'rb').read(); pe=pefile.PE(EXE,fast_load=True); D=0x400000
TH=0x401000+0x3df38d
def intxt(v): return 0x401000<=v<TH
pat=re.compile(r'^\s*([0-9a-f]+):\t(\S+)\s*(.*)$')
L=[]
for line in open(DIS,'r',errors='replace'):
    m=pat.match(line)
    if m: L.append((int(m.group(1),16),m.group(2),m.group(3)))
print("### whole-.data base rate (file-backed dwords 0x812000..0x87e000)")
o=0x412000; n=(0x87e000-0x812000)//4
vals=[struct.unpack_from('<I',b,o+4*i)[0] for i in range(n)]
print("  dwords=%d in_text=%d pct=%.2f%%"%(n,sum(1 for v in vals if intxt(v)),100.0*sum(1 for v in vals if intxt(v))/n))
print("\n### FIXED vslot attribution incl mnemonic")
def slots(glob):
    g='0x%x'%glob; res={}
    for i,(a,mn,ops) in enumerate(L):
        line=mn+' '+ops
        if g not in line: continue
        if re.search(r'%s[0-9a-f]'%g,line): continue
        for j in range(i,min(i+12,len(L))):
            a2,mn2,ops2=L[j]; full=mn2+' '+ops2
            r=re.search(r'\*(0x[0-9a-f]+)\(%',ops2)
            if mn2=='call' and r:
                res.setdefault(r.group(1),[]).append(hex(a)); break
            if mn2 in ('ret','jmp') and 'call' not in full: break
    return res
for g in (0x87e89c,0x87e8a0):
    d=slots(g); print("  global 0x%x: %d distinct slot offsets"%(g,len(d)))
    for k,v in sorted(d.items(),key=lambda x:int(x[0],16)): print("     slot %s  via %s"%(k,v))
print("\n### contexts of all 0x87e89c references")
refs=[i for i,(a,mn,ops) in enumerate(L) if '0x87e89c' in mn+' '+ops and not re.search(r'0x87e89c[0-9a-f]',mn+' '+ops)]
for i in refs:
    a=L[i][0]; print("  -- ref at 0x%x"%a)
    for j in range(i,min(i+14,len(L))):
        a2,mn2,ops2=L[j]; print("     %x:\t%s\t%s"%(a2,mn2,ops2))
        if mn2=='ret' or (mn2=='jmp' and a2>a): break
print("\n### live block function start search: dump 0x406a90..0x406be0")
for a,mn,ops in L:
    if 0x406a90<=a<0x406be0: print("  %x:\t%s\t%s"%(a,mn,ops))
