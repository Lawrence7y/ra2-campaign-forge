#!/usr/bin/env python3
"""R304 lead independent recompute, one streaming TSV pass plus bounded PE reads."""
import re, hashlib, pefile, collections
BASEDIR="/home/t628/projects/ra2-campaign-forge/"
TSV=BASEDIR+"_r281_lead/insn.tsv"
EXE=BASEDIR+"ra2bench/gamemd.exe"
pe=pefile.PE(EXE); RAW=pe.__data__; BASE=pe.OPTIONAL_HEADER.ImageBase
SECS=[(s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
def rb(va,n):
    r=va-BASE
    for v,sz,ptr in SECS:
        if v<=r<v+sz:
            o=ptr+r-v
            if 0<=o<len(RAW): return RAW[o:o+n]
    return None
def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
CK=[]
def ck(name,ok,detail=''):
    CK.append((name,bool(ok),detail)); print(('PASS' if ok else 'FAIL'),name,detail)
# PE anchors for card A call sites and card B store sites
anchors=[('A_cmpcall_7c9745',0x7c9745,'e8'),('A_cmpcall_7daaba',0x7daaba,'e8'),('A_cmpcall_7daae2',0x7daae2,'e8'),('A_reentry_7cfbdf',0x7cfbdf,'e8'),
         ('B_store_410174',0x410174,'c74008'),('B_store_41017b',0x41017b,'c7400c'),('B_store_4101c2',0x4101c2,'c74008'),('B_store_4101c9',0x4101c9,'c7400c'),('B_store_5be9bd',0x5be9bd,'c786'),('B_store_6cfe3c',0x6cfe3c,'c707')]
for name,va,hx in anchors:
    got=rb(va,len(hx)//2)
    ck(name,got is not None and got.hex()==hx,got.hex() if got else 'UNMAPPED')
# verify rel32 target from PE bytes at each E8 anchor
for va in [0x7c9745,0x7daaba,0x7daae2,0x7cfbdf]:
    b=rb(va,5)
    if b and b[0]==0xe8:
        import struct
        tgt=va+5+struct.unpack('<i',b[1:5])[0]
        exp=0x7d0f45 if va!=0x7cfbdf else 0x7cfe1c
        ck('PE_rel32_%x'%va,tgt==exp,'target=%x exp=%x'%(tgt,exp))
    else: ck('PE_rel32_%x'%va,False,'no e8')
# compute rel32 from TSV byte column independently and cross-check PE bytes
rows=[]; n=0; tsv_hash=sha(TSV); pe_hash=sha(EXE)
calls_to={0x7d0f45:[],0x7cfe1c:[]}; edges={a:0 for a in [0x410174,0x41017b,0x4101c2,0x4101c9,0x5be9bd,0x6cfe3c]}
fake_calls={0x7d0f46:0,0x7cfe1d:0}; fake_edges={a:0 for a in [0x410175,0x5be9be,0x6cfe3d]}
store_rows={}; all_bytes_mismatch=[]
import struct
with open(TSV,'rb') as f:
    for raw in f:
        n+=1
        p=raw.rstrip(b'\r\n').decode('utf-8','replace').split('\t')
        if len(p)<4: continue
        try: a=int(p[0],16); bb=bytes.fromhex(p[1])
        except ValueError: continue
        m,ops=p[2],p[3]
        if m in ('call','jmp') and ops.startswith('0x') and len(bb)>=5 and bb[0] in (0xe8,0xe9):
            try:
                tgt=a+len(bb)+struct.unpack('<i',bb[1:5])[0]
            except Exception: tgt=None
            if tgt is not None:
                if tgt in calls_to and m=='call': calls_to[tgt].append((a,bb.hex(),m,ops))
                if tgt in edges: edges[tgt]+=1
                if tgt in fake_calls and m=='call': fake_calls[tgt]+=1
                if tgt in fake_edges: fake_edges[tgt]+=1
        if a in edges or a in fake_edges:
            store_rows[a]=(bb.hex(),m,ops)
        if a in (0x7c9745,0x7daaba,0x7daae2,0x7cfbdf):
            rows.append((a,bb.hex(),m,ops))
ck('tsv_rows_1392706',n==1392706,str(n))
ck('pe_sha',pe_hash=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',pe_hash[:16])
ck('tsv_sha',tsv_hash=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',tsv_hash[:16])
for a in [0x7c9745,0x7daaba,0x7daae2,0x7cfbdf]:
    hits=[r for r in rows if r[0]==a]
    ck('TSV_callrow_%x'%a,len(hits)==1 and hits[0][1].startswith('e8') and hits[0][2]=='call',str(hits))
ck('comparator_3_calls',len(calls_to[0x7d0f45])==3,str([x[0] for x in calls_to[0x7d0f45]]))
ck('comparator_callers_exact',sorted(x[0] for x in calls_to[0x7d0f45])==[0x7c9745,0x7daaba,0x7daae2],str(sorted(x[0] for x in calls_to[0x7d0f45])))
ck('builder_reentry_count',len(calls_to[0x7cfe1c])>=1,str([x[0] for x in calls_to[0x7cfe1c]]))
ck('builder_reentry_at_7cfbdf',0x7cfbdf in [x[0] for x in calls_to[0x7cfe1c]],str([x[0] for x in calls_to[0x7cfe1c]]))
ck('fake_comparator_zero',fake_calls[0x7d0f46]==0,str(fake_calls[0x7d0f46]))
ck('fake_builder_zero',fake_calls[0x7cfe1d]==0,str(fake_calls[0x7cfe1d]))
for a in [0x410174,0x41017b,0x4101c2,0x4101c9,0x5be9bd,0x6cfe3c]:
    ck('store_row_present_%x'%a,a in store_rows and store_rows[a][1] in ('mov','mov dword'),str(store_rows.get(a)))
for a in [0x410175,0x5be9be,0x6cfe3d]:
    ck('fake_edge_zero_%x'%a,fake_edges[a]==0,str(fake_edges[a]))
print('EDGE_COUNTS', {hex(k):v for k,v in edges.items()})
print('BUILDER_CALLS', [hex(x[0]) for x in calls_to[0x7cfe1c]])
print('CHECKS',len(CK),'PASS',sum(1 for _,ok,_ in CK if ok))
