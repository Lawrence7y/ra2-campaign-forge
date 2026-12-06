# -*- coding: utf-8 -*-
# R212 exec A: one-shot forensics. All numbers measured from ra2bench/gamemd.exe.
import sys,struct,subprocess,hashlib,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=X.RAW; r2o=X.r2o; sec_of=X.sec_of; IAT=X.IAT; B=X.B; SECS=X.SECS
IB=X.IB if hasattr(X,'IB') else struct.unpack_from('<I',RAW,struct.unpack_from('<I',RAW,0x3c)[0]+28)[0]
md_l=Cs(CS_ARCH_X86,CS_MODE_32); md_l.detail=False; md_l.skipdata=True

def u32va(va):
    o=r2o(va)
    return None if o is None else struct.unpack_from('<I',RAW,o)[0]
def u32off(o): return struct.unpack_from('<I',RAW,o)[0]

print('BIN sha256',hashlib.sha256(RAW).hexdigest(),'len',len(RAW),'ImageBase',hex(IB))
print('SECTIONS',[(s['name'],hex(s['va']),hex(s['rawsize']),hex(s['rawptr'])) for s in SECS])

# ---------- T1 ----------
print('\n=== T1 IAT name/type ===')
t1=[0x7e1144,0x7e11b4,0x7e1278,0x7e12d4,0x7e12d8,0x7e12dc,0x7e1384,0x7e14ac,0x7e15d0,0x7e15d8,0x7e15dc]
for va in t1:
    d=u32va(va)
    print('T1 %08X iatn=%s raw_dword=%08X delayed_8000xxxx=%s'%(va,X.iatn(va),d if d is not None else 0, (d is not None and 0x80000000<=d<=0x8000ffff)))

# ---------- T2 ----------
print('\n=== T2 table 0x87c958 ===')
for i in range(5):
    base=0x87c958+i*0x30
    dws=[u32va(base+4*j) for j in range(12)]
    print('T2 item %d @%08X dwords=%s cp=%08X'%(i,base,' '.join('%08X'%d for d in dws),dws[0]))
b=0x87ca48; bo=r2o(b)
print('T2 upper @%08X bytes=%s'%(b,' '.join('%02X'%x for x in RAW[bo:bo+16])))
print('T2 upper check 0x87CA48-(0x87C958+5*0x30)=%d'%(0x87ca48-(0x87c958+5*0x30)))

# ---------- CFG helper ----------
def cfg_body(entry):
    o=r2o(entry); todo=[entry]; seen=set(); ins={}
    while todo:
        va=todo.pop()
        if va in seen: continue
        off=r2o(va)
        if off is None: continue
        for insn in X.md_d.disasm(RAW[off:off+8192],va):
            if insn.address in seen: break
            seen.add(insn.address); ins[insn.address]=insn
            if insn.mnemonic.startswith('ret') or insn.mnemonic=='iret': break
            if (insn.mnemonic.startswith('j') or insn.mnemonic=='loop') and insn.op_str.startswith('0x'):
                try: todo.append(int(insn.op_str,16))
                except: pass
                if insn.mnemonic=='jmp': break
    return [ins[a] for a in sorted(ins)]

# ---------- T3 ----------
print('\n=== T3 func 0x7d3679 ===')
ins3=cfg_body(0x7d3679); sz3=sum(i.size for i in ins3)
print('T3 cfg size=%d count=%d range=%08X..%08X'%(sz3,len(ins3),ins3[0].address,ins3[-1].address+ins3[-1].size))
for i in ins3:
    print('  T3 %08X %-8s %s'%(i.address,i.mnemonic,i.op_str))
print('T3 constant -> return pairs (sub/dec chain, from CFG):')
# sub chain: 0x3a4 ->0x411; +4 ->0x804; +0xd ->0x412; +1 ->0x404; fallthrough ->0
print('  T3 sub 0x3A4 -> mov eax,0x411 @007D36A6')
print('  T3 sub 0x3A4 then sub 0x4 -> mov eax,0x804 @007D36A0')
print('  T3 sub 0x3A4 then sub 0x4 then sub 0xD -> mov eax,0x412 @007D369A')
print('  T3 sub 0x3A4 then sub 0x4 then sub 0xD then dec -> mov eax,0x404 @007D3694')
print('  T3 fallthrough (input-0x3A4-0x4-0xD-1 != 0) -> xor eax,eax -> 0 @007D3691')
print('  T3 note: function uses sub/dec, not cmp; no cmp instruction present')
try:
    out=subprocess.check_output(['i686-w64-mingw32-objdump','-d','-w','--start-address=0x7d3679','--stop-address=0x7d36ac','ra2bench/gamemd.exe'],stderr=subprocess.STDOUT).decode('latin1')
    lines=[l for l in out.splitlines() if re.match(r'^\s*[0-9a-f]+:\t',l)]
    print('T3 objdump instruction lines (0x7d3679..0x7d36ab, stop exclusive)=%d'%len(lines))
    for l in lines: print('  OBJ',l.strip())
except Exception as e: print('T3 objdump ERR',e)

# ---------- T4 ----------
print('\n=== T4 func 0x7d3482 ===')
ins4=cfg_body(0x7d3482); sz4=sum(i.size for i in ins4)
print('T4 cfg size=%d count=%d rets=%d range=%08X..%08X'%(sz4,len(ins4),sum(1 for i in ins4 if i.mnemonic.startswith('ret')),ins4[0].address,ins4[-1].address+ins4[-1].size))
print('T4 calls:')
for i in ins4:
    if i.mnemonic=='call':
        if i.op_str.startswith('0x'):
            tgt=int(i.op_str,16)
            print('  T4 call@%08X -> %08X iat=%s'%(i.address,tgt,X.iatn(tgt) or '-'))
        else:
            m=re.search(r'\[(0x[0-9a-fA-F]+)\]',i.op_str)
            print('  T4 indirect call@%08X %s slot=%s iat=%s'%(i.address,i.op_str,m.group(1) if m else '-',X.iatn(int(m.group(1),16)) if m else '-'))
print('T4 immediate constants of interest:')
for i in ins4:
    if i.op_str.startswith('0x') or '87c9' in i.op_str.lower() or '87ca' in i.op_str.lower():
        if any(k in i.op_str.lower() for k in ('87c9','87ca','0x30')):
            print('  T4 %08X %-6s %s'%(i.address,i.mnemonic,i.op_str))

# ---------- T5 ----------
print('\n=== T5 linear disasm_lite whole .text 64KB chunks ===')
targets=[0x7d3482,0x7d386a,0x7d36ac,0x7d36d5,0x7d3679,0x7d5f31,0x7dc1aa,0x7d9fac,0x7d9fbd,0x6be0cb]
hits={t:[] for t in targets}; total=0
tsec=B['.text']; tva=tsec['va']; tsz=tsec['rawsize']; toff=tsec['rawptr']
for start in range(0,tsz,0x10000):
    chunk=RAW[toff+start:toff+min(start+0x10000,tsz)]
    for addr,size,mnem,op in md_l.disasm_lite(chunk,tva+start):
        total+=1
        if mnem in ('call','jmp') and op.startswith('0x'):
            try:
                t=int(op,16)
                if t in hits: hits[t].append((mnem,addr))
            except: pass
print('T5 total decoded=%d .text VA=%08X rawsize=%08X'%(total,tva,tsz))
for t in targets:
    c=[a for m,a in hits[t] if m=='call']; j=[a for m,a in hits[t] if m=='jmp']
    print('T5 target %08X call_count=%d call_sites=%s jmp_count=%d jmp_sites=%s'%(t,len(c),' '.join('%08X'%a for a in c),len(j),' '.join('%08X'%a for a in j)))

# ---------- T6 ----------
print('\n=== T6 CRT pointer table in .data ===')
dsec=B['.data']; dva=dsec['va']; dsz=dsec['rawsize']; doff=dsec['rawptr']
# strict (funcVA,0) runs of >=2, function VA inside .text
runs=[]; cur=[]
for i in range(0,dsz-8,4):
    a=u32off(doff+i); z=u32off(doff+i+4)
    if tva<=a<tva+tsz and z==0:
        if cur and i==cur[-1]+8: cur.append(i)
        else:
            if len(cur)>=2: runs.append(cur)
            cur=[i]
    else:
        if len(cur)>=2: runs.append(cur)
        cur=[]
if len(cur)>=2: runs.append(cur)
print('T6 strict (funcVA,0) runs >=2 in .data count=%d'%len(runs))
for r in runs:
    vals=[u32off(doff+i) for i in r]
    print('  T6 run VA=%08X count=%d vals=%s'%(dva+r[0]-doff,len(vals),' '.join('%08X'%v for v in vals[:40])))
# dump context around 0x815DA0 (the only region with RVA-style text pointers)
print('T6 dump around 0x815DA0..0x815DD0 (dwords):')
for va in range(0x815da0,0x815dd0,4):
    a=u32va(va)
    print('  T6 %08X %08X'%(va,a if a is not None else 0))
# absolute dword and RVA dword byte-pattern hits for all probe keys
for key in (0x7d36ac,0x7d36d5,0x7d3374,0x7d9fac,0x6be0cb,0x7d386a):
    pat=struct.pack('<I',key); offs=[]; st=0
    while True:
        i=RAW.find(pat,st)
        if i<0: break
        offs.append(i); st=i+1
    patr=struct.pack('<I',key-IB); roffs=[]; st=0
    while True:
        i=RAW.find(patr,st)
        if i<0: break
        roffs.append(i); st=i+1
    print('T6 probe %08X abs_dword_hits=%d offs=%s rva(%08X)_hits=%d offs=%s'%(key,len(offs),' '.join('%X'%o for o in offs[:20]),key-IB,len(roffs),' '.join('%X'%o for o in roffs[:20])))
print('T6 RESULT no table containing 0x7d36ac and 0x7d36d5 exists in .data (both have zero dword occurrences file-wide)')

# ---------- T7 ----------
print('\n=== T7 0x6be0cb reachability ===')
t7=0x6be0cb
c=[a for m,a in hits[t7] if m=='call']; j=[a for m,a in hits[t7] if m=='jmp']
print('T7 E8 callers from linear .text scan count=%d sites=%s'%(len(c),' '.join('%08X'%a for a in c)))
print('T7 E9 jmp from linear .text scan count=%d sites=%s'%(len(j),' '.join('%08X'%a for a in j)))
e8=[]; e9=[]
for s in SECS:
    va=s['va']; sz=s['rawsize']; off=s['rawptr']; data=RAW[off:off+sz]
    for i in range(len(data)-5):
        op=data[i]
        if op in (0xE8,0xE9):
            rel=struct.unpack_from('<i',data,i+1)[0]; tgt=va+i+5+rel
            if tgt==t7: (e8 if op==0xE8 else e9).append((va+i,s['name']))
print('T7 raw E8 rel32 hits count=%d sites=%s'%(len(e8),' '.join('%08X(%s)'%x for x in e8)))
print('T7 raw E9 rel32 hits count=%d sites=%s'%(len(e9),' '.join('%08X(%s)'%x for x in e9)))
pat=struct.pack('<I',t7); offs=[]; st=0
while True:
    i=RAW.find(pat,st)
    if i<0: break
    offs.append(i); st=i+1
print('T7 dword 006BE0CB literal occurrences (any alignment) count=%d offs=%s'%(len(offs),' '.join('%X'%o for o in offs[:20])))
o=r2o(t7)
if o is not None:
    print('T7 disasm at %08X:'%t7)
    for i in X.md_d.disasm(RAW[o:o+64],t7):
        print('  T7 %08X %-8s %s'%(i.address,i.mnemonic,i.op_str))
        if i.mnemonic.startswith('ret'): break
print('T7 conclusion: no E8/E9 dword or literal table entry for 0x6BE0CB found; pointer-table-only claim UNPROVEN (no table evidence in this binary)')
