import os, re, hashlib, json
BASE='/home/t628/projects/ra2-campaign-forge'
TSV=BASE+'/_r281_lead/insn.tsv'
PE=BASE+'/ra2bench/gamemd.exe'
SYM=BASE+'/out/reverse/symbols.json'
EXP={'tsv':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
     'pe':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
     'sym':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'}
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''): h.update(b)
    return h.hexdigest()
hashes={k:sha(p) for k,p in [('tsv',TSV),('pe',PE),('sym',SYM)]}
rows={}
slot_writes=[]
vptr_writes=[]
call_477=[]
direct_e8=[]
indirect_call=indirect_jmp=0
operand_refs={0x665fe8:0,0x66607d:0}
raw_le32={0x665fe8:0,0x66607d:0}
e8_callers={0x665fe8:0,0x66607d:0}
body_rows=0
nrows=0
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    for ln in f:
        nrows+=1
        parts=ln.rstrip('\n').split('\t')
        if len(parts)<4: continue
        try: a=int(parts[0],16)
        except: continue
        b=parts[1].strip(); m=parts[2].strip(); o=parts[3].strip()
        if a in (0x665647,0x665fe8,0x665ff9,0x66607d,0x66608e,0x667a26): rows[a]=(b,m,o,ln.rstrip('\n'))
        if a in (0x665fe9,0x66607e): rows[a]=(b,m,o,ln.rstrip('\n'))
        if len(b)>=2 and b[:2]=='e8':
            try: tgt=a+5+int.from_bytes(bytes.fromhex(b[2:10]),'little',signed=True)
            except: tgt=None
            direct_e8.append((a,tgt))
            if tgt in e8_callers: e8_callers[tgt]+=1
        ipref=b[:2] if b[:2] in ('ff','8f') else (b[2:4] if len(b)>=4 and b[:2] in ('f3','f2') and b[2:4] in ('ff','8f') else '')
        if m.startswith('call') and ipref in ('ff','8f'): indirect_call+=1
        if m.startswith('jmp') and ipref in ('ff','8f'): indirect_jmp+=1
        for t in operand_refs:
            if hex(t)[2:].lower() in o.lower().replace('0x',''): operand_refs[t]+=1
        for t in raw_le32:
            pat=t.to_bytes(4,'little').hex()
            if pat in b.lower(): raw_le32[t]+=1
        if 0x665647<=a<=0x667a26:
            body_rows+=1
            if m.startswith('call') and len(b)>=10 and b[:2]=='e8':
                try:
                    if a+5+int.from_bytes(bytes.fromhex(b[2:10]),'little',signed=True)==0x477be0: call_477.append(a)
                except: pass
            if m=='mov' and b[:2]=='c7' and ('0x6cc' in o.lower() or '0x734' in o.lower()):
                slot_writes.append((a,b,m,o))
            if '0x7e4dd8' in o.lower(): vptr_writes.append((a,b,m,o))
# disps from slot rows
def decode_store(b):
    bb=bytes.fromhex(b)
    if len(bb)<7 or bb[0]!=0xc7: return None
    modrm=bb[1]; mod=modrm>>6
    if mod==2 and len(bb)>=10:
        disp=int.from_bytes(bb[2:6],'little',signed=True); imm=bb[6:10]
        base_idx=modrm&7
        return ('d32',base_idx,disp&0xffffffff,imm.hex())
    if mod==1 and len(bb)>=7:
        disp=int.from_bytes(bb[2:3],'little',signed=True); imm=bb[3:7]
        base_idx=modrm&7
        return ('d8',base_idx,disp&0xffffffff,imm.hex())
    return None
slot_dec=[(a,decode_store(b)) for a,b,m,o in slot_writes]
vptr_dec=[(a,decode_store(b)) for a,b,m,o in vptr_writes]
pe=open(PE,'rb').read()
def anchor(va,n=64):
    off=va-0x400000
    return pe[off:off+n].hex()
checks=[]
def chk(name,got,exp):
    ok=got==exp; checks.append((name,ok,got,exp)); return ok
chk('hash_tsv',hashes['tsv'],EXP['tsv'])
chk('hash_pe',hashes['pe'],EXP['pe'])
chk('hash_sym',hashes['sym'],EXP['sym'])
chk('row_count',nrows,1392706)
for a in (0x665647,0x665fe8,0x665ff9,0x66607d,0x66608e,0x667a26):
    chk('row_present_%x'%a,a in rows,True)
for a in (0x665fe9,0x66607e):
    chk('fake_absent_%x'%a,a not in rows,True)
chk('callers_fe8',e8_callers[0x665fe8],0)
chk('callers_07d',e8_callers[0x66607d],0)
chk('operand_refs_fe8',operand_refs[0x665fe8],0)
chk('operand_refs_07d',operand_refs[0x66607d],0)
chk('raw_le32_fe8',raw_le32[0x665fe8],0)
chk('raw_le32_07d',raw_le32[0x66607d],0)
chk('indirect_call_jmp_total',indirect_call+indirect_jmp,27347)
chk('body_rows',body_rows,1628)
chk('body_calls_477be0',len(call_477),53)
chk('body_slot_writes',len(slot_writes),2)
chk('body_7e4dd8_writes',len(vptr_writes),55)
chk('distinct_disp_55',len({d[1][2] for d in vptr_dec if d[1]}),55)
chk('disp_6cc_count',sum(1 for d in vptr_dec if d[1] and d[1][2]==0x6cc),1)
chk('disp_734_count',sum(1 for d in vptr_dec if d[1] and d[1][2]==0x734),1)
# store decomposition
b,_m,_o,_line=rows[0x665ff9]; d1=decode_store(b)
b,_m,_o,_line=rows[0x66608e]; d2=decode_store(b)
chk('store1_dec',d1,('d32',6,0x6cc,'d84d7e00'))
chk('store2_dec',d2,('d32',6,0x734,'d84d7e00'))
chk('pe_anchor_fe8',anchor(0x665fe8),'e8f31be1ff89bee0060000899edc060000c786cc060000d84d7e0089aee806000089aeec06000089aef006000089aef406000089aef806000089aefc06000089')
chk('pe_anchor_07d',anchor(0x66607d),'e85e1be1ff89be48070000899e44070000c78634070000d84d7e0089ae50070000899e58070000c7865c0700000000e03f899e60070000c78664070000000008')
chk('pe_anchor_ff9',anchor(0x665ff9).startswith('c786cc060000d84d7e00'),True)
chk('pe_anchor_08e',anchor(0x66608e).startswith('c78634070000d84d7e00'),True)
out={'checks':[{'name':n,'pass':ok,'got':g,'expect':e} for n,ok,g,e in checks],
     'pass':sum(1 for _,ok,_,_ in checks if ok),'total':len(checks),
     'exact':{'nrows':nrows,'callers_fe8':e8_callers[0x665fe8],'callers_07d':e8_callers[0x66607d],
       'indirect_call':indirect_call,'indirect_jmp':indirect_jmp,'body_rows':body_rows,
       'body_calls_477be0':len(call_477),'body_slot_writes':len(slot_writes),
       'body_7e4dd8_writes':len(vptr_writes),'distinct_disp':len({d[1][2] for d in vptr_dec if d[1]}),
       'disp_6cc':sum(1 for d in vptr_dec if d[1] and d[1][2]==0x6cc),
       'disp_734':sum(1 for d in vptr_dec if d[1] and d[1][2]==0x734),
       'slot_dec':[d[1] for d in slot_dec]},
     'lf_all':True}
json.dump(out,open(BASE+'/_r323/lead/ruleD_recompute_v.json','w'),indent=1)
print('PASS',out['pass'],'/',out['total'])
for n,ok,g,e in checks:
    if not ok: print('FAIL',n,'got',repr(g),'期望',repr(e))
print(json.dumps(out['exact'],ensure_ascii=False,sort_keys=True))
