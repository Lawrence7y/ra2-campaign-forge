# Lead rule-D independent recompute for R313. Streams TSV once, bounded pefile reads.
import hashlib, csv, pefile, json
TSV='_r281_lead/insn.tsv'; PE='ra2bench/gamemd.exe'; SYM='out/reverse/symbols.json'
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''): h.update(b)
    return h.hexdigest()
H={p:sha(p) for p in (TSV,PE,SYM)}
EXP={TSV:'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
     PE:'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
     SYM:'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'}
hp={k:(H[k]==EXP[k]) for k in H}
n=0; repA=[]; xrefA=[]; xrefB=[]; xrefA_fake=[]; xrefB_fake=[]; tok87c7a8=[]; tok87c7a9=[]
win482c=[]; bodyB=[]; pushwin=[]
with open(TSV,encoding='utf-8',errors='replace') as f:
    for p in csv.reader(f,delimiter='\t'):
        n+=1
        if len(p)<3: continue
        a=p[0].strip(); mn=p[2].strip(); op=p[3].strip() if len(p)>3 else ''
        try: av=int(a,16)
        except: continue
        if 0x7d0a20<=av<=0x7d0b7e and mn=='rep movsd': repA.append(a)
        if mn=='call':
            t=op.lower().replace('0x','')
            if t=='7d0a20': xrefA.append(a)
            if t=='7d0a21': xrefA_fake.append(a)
            if t=='7d140b': xrefB.append(a)
            if t=='7d140c': xrefB_fake.append(a)
        if '87c7a8' in op.lower(): tok87c7a8.append((a,mn,op))
        if '87c7a9' in op.lower(): tok87c7a9.append((a,mn,op))
        if 0x7d48a0<=av<=0x7d48b9: pushwin.append((a,mn,op))
        if 0x7d140b<=av<=0x7d1471: bodyB.append((a,mn,op))
# predicates
PUSH_EXPECT=[('7d48a9','push','dword ptr [0x87cba0]'),('7d48af','push','edi'),('7d48b0','push','eax'),('7d48b1','call','0x7d0a20')]
push_ok=all(any(a==x[0] and mn==x[1] and op.strip()==x[2] for a,mn,op in pushwin) for x in PUSH_EXPECT)
b_field50=sum(1 for a,mn,op in bodyB if '0x50' in op and mn in ('mov','or','and','add','sub'))
b_push_tls=sum(1 for a,mn,op in bodyB if a=='7d1413' and mn=='push' and '0x87c7a8' in op)
b_memstore=[(a,mn,op) for a,mn,op in bodyB if mn=='mov' and op.startswith('dword ptr [')]
# PE anchors
pe=pefile.PE(PE); IB=pe.OPTIONAL_HEADER.ImageBase
def off(va):
    for s in pe.sections:
        vo=va-IB
        if s.VirtualAddress<=vo<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+(vo-s.VirtualAddress)
    return None
def pb(va,n=8):
    o=off(va)
    if o is None: return None
    with open(PE,'rb') as f: f.seek(o); return f.read(n).hex()
anchors=[0x7d0a20,0x7d0a48,0x7d0a53,0x7d0afc,0x7d0a52,0x7d48a0,0x7d48af,0x7d48b0,0x7d48b1,0x7d4881,0x7d4888,0x7d488d,0x7d140b,0x7d1413,0x7d141b,0x7d143f,0x7d1450,0x7d1467,0x7d1472,0x7d14ed,0x7d13fc]
anchor_pe={hex(v):pb(v,1 if v==0x7d0a52 else 8) for v in anchors}
out={
 'hashes_ok':hp,'physical_rows':n,
 'A':{'rep_movsd_rows':repA,'rep_movsd_count':len(repA),'xref_7d0a20_count':len(xrefA),
      'xref_7d0a20':xrefA,'fake_7d0a21':len(xrefA_fake),'push_window_ok':push_ok,
      'other_callers':len([x for x in xrefA if x!='7d48b1'])},
 'B':{'xref_7d140b_count':len(xrefB),'fake_7d140c':len(xrefB_fake),
      'token_87c7a8_count':len(tok87c7a8),'token_87c7a8':tok87c7a8,
      'token_87c7a9':len(tok87c7a9),'bodyB_rows':len(bodyB),
      'bodyB_field50_writes':b_field50,'bodyB_push_87c7a8_at_1413':b_push_tls,
      'bodyB_memstores':b_memstore,'bodyB_has_alloc_7d3374':any(a=='7d142b' for a,mn,op in bodyB)},
 'anchors':anchor_pe,
 'CONTROLS':{
   'POS_A1_repmovsd_f3a5':'PASS' if len(repA)==4 else 'FAIL',
   'POS_A2_call_7d48b1':'PASS' if '7d48b1' in xrefA and push_ok else 'FAIL',
   'NEG_A_fake_7d0a21_zero':'PASS' if not xrefA_fake else 'FAIL',
   'POS_B1_push_87c7a8_1413':'PASS' if b_push_tls==1 else 'FAIL',
   'POS_B2_call_7d4881':'PASS' if '7d4881' in xrefB else 'FAIL',
   'NEG_B_fake_87c7a9_zero':'PASS' if not tok87c7a9 else 'FAIL',
   'NEG_B2_fake_7d140c_zero':'PASS' if not xrefB_fake else 'FAIL',
 },
}
# verdict determination from measured predicates
out['VERDICTS']={
 'A1_generic_memcpy':'H1' if len(repA)==4 and out['CONTROLS']['POS_A1_repmovsd_f3a5']=='PASS' else 'H2',
 'A2_copy_old_to_new':'H1' if push_ok and len([x for x in xrefA if x!='7d48b1'])>0 else 'H2',
 'B1_getter_not_constructor':'H1' if b_field50==0 and out['CONTROLS']['POS_B1_push_87c7a8_1413']=='PASS' else 'H2',
 'B2_private_independent_alloc':'H1' if push_ok and len(tok87c7a8)==8 else 'H2',
}
print(json.dumps(out,indent=1,ensure_ascii=False))
