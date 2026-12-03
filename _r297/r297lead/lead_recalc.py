from pathlib import Path
import json, struct, hashlib, re
import pefile
root=Path('/home/t628/projects/ra2-campaign-forge')
rows=[]
with (root/'_r281_lead/insn.tsv').open('r',encoding='utf-8',errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)>=4: rows.append(p)
idx={int(p[0],16):i for i,p in enumerate(rows)}
syms=json.loads((root/'out/reverse/symbols.json').read_text())
classes=syms['classes']
def norm(v): return str(v or '').lower().replace('0x','')
def vtname(va):
    t=f'{va:08x}'
    for name,c in classes.items():
        if norm(c.get('vtable_va'))==t: return name
    return None
def body(a):
    i=idx.get(a)
    if i is None: return None
    out=[]
    for p in rows[i:]:
        out.append(p)
        if p[2].startswith('ret'): break
    return out
def mem_dst(p):
    op=p[3]; m=p[2]
    b1=op.find('['); b2=op.find(']',b1)
    if b1<0 or b2<0: return None
    after=op[b2+1:].strip()
    if m.startswith('mov'): return op[b1:b2+1] if after.startswith(',') else None
    if m in ('inc','dec','neg','not'): return op[b1:b2+1] if after=='' else None
    if m.startswith(('add','sub','and','or','xor')): return op[b1:b2+1] if after.startswith(',') else None
    return None
ctors=[0x5c0dd0,0x5c6150,0x5ca630,0x5cb3a0,0x5c5ce0,0x5c1470]
pe=pefile.PE(str(root/'ra2bench/gamemd.exe'))
def rd(va,n): return pe.get_data(va-pe.OPTIONAL_HEADER.ImageBase,n)
print('=== T1 Six constructors: body / writes / direct calls ===')
for a in ctors:
    b=body(a)
    w=[p for p in b if mem_dst(p)]
    calls=[p for p in b if p[2].startswith('call')]
    directs=sorted({int(p[3],16) for p in calls if p[3].lower().startswith('0x')})
    vp=[]
    for p in w:
        mm=re.search(r'0x([0-9a-f]+)',p[3],re.I)
        if mm:
            v=int(mm.group(1),16)
            if 0x7e0000<=v<=0x7f0000: vp.append((p[0],p[1],hex(v),vtname(v)))
    print(f'{a:#x} insns={len(b)} writes={len(w)} calls={len(calls)} directs={len(directs)} vptr_installs={vp}')
print('=== T2 PE byte verification of vptr writes ===')
checks=[(0x5c0df8,'c70684e17e00'),(0x5c6178,'c7060ce57e00'),(0x5ca658,'c706fce67e00'),(0x5cb3c8,'c70614e87e00'),(0x5c5d08,'c70624e47e00'),(0x5c14a5,'c70670e37e00'),(0x5c14e1,'c706784e7e00'),(0x5c150b,'c706784e7e00'),(0x5c1530,'c70650e37e00'),(0x5c1540,'c7077ce27e00'),(0x5c15bc,'895c2428'),(0x5c1630,'89442428')]
npass=0
for va,exp in checks:
    got=rd(va,len(exp)//2).hex(); ok=got==exp; npass+=ok
    print(f'{"PASS" if ok else "FAIL"} {va:#x} {got} exp {exp}')
print(f'PE_PASS {npass}/{len(checks)}')
print('=== T3 Positive/negative controls ===')
for a in [0x5d86d9,0x5d7b4d,0x5d7c14]:
    i=idx[a]; p=rows[i]
    print('POS',hex(a),p[1],p[2],p[3],'mem_dst=',mem_dst(p))
i=idx[0x5d5ec7]; p=rows[i]
print('NEG',hex(0x5d5ec7),p[1],p[2],p[3],'mem_dst=',mem_dst(p))
print('=== T4 H verdict ===')
print('H2: thin five each 20 insns/1 write/1 call, install one class vtable; MPCooperative 159/26/15, installs four embedded DynamicVectorClass vtables in esi and MPCooperative vtable in edi.')
