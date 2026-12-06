import sys
ROOT='/home/t628/projects/ra2-campaign-forge'
rows=[]
for ln in open(ROOT+'/_r281_lead/insn.tsv'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    rows.append((a,p[1],p[2],p[3].strip()))
rows.sort(); IDX={r[0]:i for i,r in enumerate(rows)}
import re
CALL={}
for a,b,m,o in rows:
    if m=='call':
        mm=re.match(r'^0x([0-9a-f]+)$',o)
        if mm: CALL.setdefault(int(mm.group(1),16),[]).append(a)
def find_start(a):
    i=IDX[a]; j=i
    while j>0:
        j-=1
        pa,pb,pm,po=rows[j]
        if pa in CALL and pa<=a: return pa
        if pm=='ret':
            k=j+1
            while k<len(rows) and rows[k][2]=='nop': k+=1
            if k<len(rows) and rows[k][0]<=a: return rows[k][0]
            return None
    return None
print("=== T1 function starts (call-target only) ===")
for t in (0x52db33,0x52dce1,0x52d9a0,0x52f620,0x52f9f0,0x52dd08):
    print("   %#x -> %s"%(t,hex(find_start(t)) if find_start(t) else None))
print()
print("=== T2 all references to 0xa8d5f8 (byte or dword) with preceding 3 insns ===")
refs=[(a,b,m,o) for a,b,m,o in rows if '0xa8d5f8' in o]
print("   total refs=%d"%len(refs))
WRITE_MN={'mov','or','and','xor','add','sub','inc','dec'}
for a,b,m,o in refs:
    i=IDX[a]
    prev=[rows[j] for j in range(max(0,i-3),i)]
    is_store = m in ('mov','or','and') and o.split(',')[0].strip().startswith(('byte','dword','word'))
    tag='WRITE' if is_store else 'read '
    print("   %s %#x %-12s %-6s %s"%(tag,a,b,m,o))
    if is_store:
        for pa,pb,pm,po in prev: print("            prev %#x %-6s %s"%(pa,pm,po))
print()
print("=== T3 0x52d9a0 range: where does it end (first ret after) ===")
end=None
for a,b,m,o in rows:
    if a>=0x52d9a0 and m=='ret': end=a; break
print("   first ret after 0x52d9a0 = %#x"%(end or 0))
print("   callers of 0x52d9a0 = %s"%[hex(x) for x in sorted(CALL.get(0x52d9a0,[]))])
print()
print("=== T4 negative control: a global never written ===")
nc=[(a,m,o) for a,b,m,o in rows if '0xa8d5a4' in o]
print("   0xa8d5a4 refs=%d %s"%(len(nc),nc[:3]))
print("=== positive control: 0xa8d60e (byte, written by 0x52f5f6) refs ===")
pc=[(hex(a),m,o) for a,b,m,o in rows if '0xa8d60e' in o]
print("   count=%d %s"%(len(pc),pc[:6]))
