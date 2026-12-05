import hashlib, json, os
from collections import defaultdict
base='/home/t628/projects/ra2-campaign-forge'
tsv=base+'/_r281_lead/insn.tsv'
pe=base+'/ra2bench/gamemd.exe'
sym=base+'/out/reverse/symbols.json'
def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for chunk in iter(lambda:f.read(1<<20),b''): h.update(chunk)
    return h.hexdigest()
hashes={p:sha(p) for p in (tsv,pe,sym)}
expected={'tsv':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e','pe':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476','sym':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'}
checks=[]
def ck(name,cond,detail=''): checks.append((name,bool(cond),detail))
ck('hash_tsv',hashes[tsv]==expected['tsv'],hashes[tsv])
ck('hash_pe',hashes[pe]==expected['pe'],hashes[pe])
ck('hash_sym',hashes[sym]==expected['sym'],hashes[sym])
rows={}
calls_to_target=defaultdict(list)
rets=[]
slot_writes=[]
vptr_writes=[]
rows_total=0
with open(tsv,encoding='utf-8') as f:
    for line in f:
        rows_total+=1
        a,b,m,o=line.rstrip('\n').split('\t')
        ai=int(a,16)
        rows[ai]=(a,b,m,o)
        if m=='ret': rets.append(ai)
        if m=='call':
            tok=o.strip().replace(' ','')
            if tok.startswith('0x'):
                try: calls_to_target[int(tok,16)].append(ai)
                except ValueError: pass
        if ('0x6cc' in o or '0x734' in o) and ('mov' in m) and o.startswith('dword ptr ['):
            slot_writes.append((ai,m,o))
        if '0x7e4dd8' in o and o.startswith('dword ptr ['):
            vptr_writes.append((ai,m,o))
ck('row_count',rows_total==1392706,rows_total)
for addr in (0x665fe8,0x665ff9,0x66607d,0x66608e,0x477be0,0x477bf8): ck('present_%x'%addr,addr in rows, rows.get(addr))
for addr in (0x665fe9,0x66607e): ck('absent_%x'%addr,addr not in rows)
def strict_ret_body(entry):
    rs=[r for r in rets if r>entry]
    if not rs: return None
    return (entry,min(rs))
def in_body(addr,body):
    return body is not None and body[0]<=addr<=body[1]
body=strict_ret_body(0x665647)
ck('parent_body',body==(0x665647,0x667a26),str(body))
callers_a=calls_to_target[0x665fe8]
callers_b=calls_to_target[0x66607d]
callers=callers_a+callers_b
ck('callers_none_positive',len(callers)==0,str((callers_a,callers_b)))
ck('callers_equal_empty_sets',set(callers_a)==set(callers_b)==set(),str((callers_a,callers_b)))
ck('callers_share_none',set(callers_a).isdisjoint(callers_b),str((callers_a,callers_b)))
slot_set={0x6cc,0x734}
for c in callers:
    cb=strict_ret_body(c)
    inner_sw=[w for w in slot_writes if in_body(w[0],cb)]
    inner_calls=[x for x in calls_to_target[0x477be0] if in_body(x,cb)]
    ck('caller_%x_clean'%c,len(inner_sw)==0 and len(inner_calls)==0,str((cb,inner_sw,inner_calls)))
peers=[x for x in calls_to_target[0x477be0] if in_body(x,body)]
ck('parent_477be0_calls',len(peers)==53 and set(peers)>={0x665fe8,0x66607d},str((len(peers),peers[:3],peers[-3:])))
parent_sw=[w for w in slot_writes if in_body(w[0],body)]
ck('parent_slot_writes',any(w[0]==0x665ff9 and '0x6cc' in w[2] for w in parent_sw) and any(w[0]==0x66608e and '0x734' in w[2] for w in parent_sw),str(parent_sw))
parent_vp=[w for w in vptr_writes if in_body(w[0],body)]
ck('parent_vptr_writes_present',len(parent_vp)>0,str(parent_vp))
def esi_write(row):
    _,b,m,o=row
    if m not in ('mov','lea','pop','xchg','add','sub','and','or','xor','inc','dec','imul'): return False
    ops=[p.strip() for p in o.split(',')]
    if not ops: return False
    d=ops[0].lower()
    return d=='esi' or d=='dword ptr [esi' or d.startswith('esi ')
def between(a,b,cond):
    return [(k,rows[k]) for k in sorted(k for k in rows if a<k<b) if cond(rows[k])]
esi_a=between(0x665fe8,0x665ff9,lambda r:'esi' in r[3].lower() and esi_write(r))
esi_b=between(0x66607d,0x66608e,lambda r:'esi' in r[3].lower() and esi_write(r))
ck('esi_not_assigned_a',len(esi_a)==0,str(esi_a))
ck('esi_not_assigned_b',len(esi_b)==0,str(esi_b))
rets_between_a=[r for r in rets if 0x665fe8<r<0x665ff9]
rets_between_b=[r for r in rets if 0x66607d<r<0x66608e]
ck('no_ret_between_a',len(rets_between_a)==0,str(rets_between_a))
ck('no_ret_between_b',len(rets_between_b)==0,str(rets_between_b))
b1=bytes.fromhex(rows[0x665ff9][1]); b2=bytes.fromhex(rows[0x66608e][1])
ck('store_bytes_len',len(b1)==len(b2)==10,str((b1.hex(),b2.hex())))
ck('store_opcode_equal',b1[0]==b2[0]==0xc7,str((hex(b1[0]),hex(b2[0]))))
ck('store_modrm_is_86',b1[1]==0x86 and b2[1]==0x86,str((hex(b1[1]),hex(b2[1]))))
ck('store_modrm_equal',b1[1]==b2[1],str((hex(b1[1]),hex(b2[1]))))
ck('store_disp_differs',b1[3:7]!=b2[3:7],str((b1[3:7].hex(),b2[3:7].hex())))
ck('store_imm_equal',b1[7:]==b2[7:],str((b1[7:].hex(),b2[7:].hex())))
with open(pe,'rb') as f:
    data=f.read()
def textoff(va): return va-0x400000
for addr in (0x665fe8,0x665ff9,0x66607d,0x66608e):
    off=textoff(addr)
    anchor=data[off:off+len(rows[addr][1])//2]
    ck('pe_anchor_%x'%addr,anchor.hex()==rows[addr][1],(anchor.hex(),rows[addr][1]))
# symbols mapping, robust to 8-digit hex strings
symd=json.load(open(sym))
classes=symd['classes']
def norm(v):
    if isinstance(v,str):
        return int(v,16)
    return None
vaddr={}
for name,info in classes.items():
    if isinstance(info,dict):
        a=norm(info.get('vtable_va'))
        if a is not None: vaddr.setdefault(a,[]).append(name)
ck('sym_7e4dd8',0x7e4dd8 in vaddr,str(vaddr.get(0x7e4dd8)))
ck('sym_7e4db8',0x7e4db8 in vaddr,str(vaddr.get(0x7e4db8)))
result={'checks':checks,'pass':sum(1 for _,c,_ in checks if c),'total':len(checks),
 'callers_665fe8':callers_a,'callers_66607d':callers_b,'parent_body':body,
 'parent_peers':peers,'parent_slot_writes':parent_sw,'parent_vptr_writes':parent_vp,
 'esi_a':esi_a,'esi_b':esi_b,'store_b1':b1.hex(),'store_b2':b2.hex(),
 'sym_7e4dd8':vaddr.get(0x7e4dd8),'sym_7e4db8':vaddr.get(0x7e4db8),
 'hash':hashes}
out=base+'/_r323/lead/ruleD_recompute_u.json'
with open(out,'w',encoding='utf-8',newline='\n') as f: json.dump(result,f,indent=2,ensure_ascii=False)
print('PASS %d/%d -> %s'%(result['pass'],result['total'],out))
for n,c,d in checks:
    if not c: print('FAIL',n,d)
print('callers',callers_a,callers_b,'body',body)
print('peers',peers)
print('slot writes',parent_sw[:10],'vptr',parent_vp[:10])
print('symbols 7e4dd8',vaddr.get(0x7e4dd8),'7e4db8',vaddr.get(0x7e4db8))
