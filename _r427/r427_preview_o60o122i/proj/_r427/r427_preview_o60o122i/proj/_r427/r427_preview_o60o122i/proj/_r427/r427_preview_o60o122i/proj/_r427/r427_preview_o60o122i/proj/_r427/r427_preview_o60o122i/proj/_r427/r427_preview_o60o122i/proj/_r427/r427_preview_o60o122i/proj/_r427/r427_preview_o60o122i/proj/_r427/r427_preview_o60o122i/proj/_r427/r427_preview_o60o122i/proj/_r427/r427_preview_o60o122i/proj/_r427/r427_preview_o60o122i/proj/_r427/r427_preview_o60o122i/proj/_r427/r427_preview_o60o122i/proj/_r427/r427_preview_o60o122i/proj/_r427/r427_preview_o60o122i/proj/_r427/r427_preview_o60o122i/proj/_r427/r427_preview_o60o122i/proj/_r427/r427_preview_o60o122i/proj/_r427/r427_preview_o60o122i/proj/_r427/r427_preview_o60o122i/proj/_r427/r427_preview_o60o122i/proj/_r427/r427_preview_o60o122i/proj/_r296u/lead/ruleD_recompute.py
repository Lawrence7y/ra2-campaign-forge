#!/usr/bin/env python3
"""R296U lead rule-D recompute: single streaming pass, no capstone, no whole-text detail."""
import hashlib, sys
try:
    import pefile
except Exception as e:
    print('PEFILE_MISSING', e); sys.exit(2)

ROOT='/home/t628/projects/ra2-campaign-forge'
TSV=ROOT+'/_r281_lead/insn.tsv'
PE=ROOT+'/ra2bench/gamemd.exe'
UD=ROOT+'/_r296u'
EXP_TSV='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
R=[]
def rec(n,c,d=''):
    R.append((n,bool(c),d)); print('%-38s %s %s'%(n,'PASS' if c else 'FAIL',d))

def sha(b): return hashlib.sha256(b).hexdigest()

# ---- single streaming pass: hash + decode + body windows ----
h=hashlib.sha256(); rows=0; decoded=0; e8n=0; e9n=0
T={0x7c9442:[],0x7c9443:[],0x7c8b3d:[],0x7c8b3e:[],0x7c8e17:[]}
body_a=[]; body_free=[]; body_thunk=[]
with open(TSV,'rb') as f:
    for raw in f:
        h.update(raw); rows+=1
        p=raw.decode('utf-8','replace').rstrip('\r\n').split('\t')
        if len(p)<3: continue
        try: addr=int(p[0],16)
        except ValueError: continue
        bs=p[1]; mn=p[2]; ops=p[3] if len(p)>3 else ''
        cell=(addr,bs,mn,ops)
        if 0x7c9442<=addr<=0x7c946d: body_a.append(cell)
        if 0x7c8b3d<=addr<=0x7c8b47: body_free.append(cell)
        if 0x7c8e17<=addr<=0x7c8e24: body_thunk.append(cell)
        if len(bs)==10 and bs[:2] in ('e8','e9'):
            decoded+=1
            if bs[:2]=='e8': e8n+=1
            else: e9n+=1
            disp=int.from_bytes(bytes.fromhex(bs[2:]),'little',signed=True)
            tgt=(addr+5+disp)&0xffffffff
            if tgt in T: T[tgt].append((addr,bs,mn))
tsv_sha=h.hexdigest()
pe_b=open(PE,'rb').read(); pe_sha=sha(pe_b)
rec('TSV_sha',tsv_sha==EXP_TSV,tsv_sha)
rec('TSV_rows',rows==1392706,str(rows))
rec('PE_sha',pe_sha==EXP_PE,pe_sha)
rec('E8E9_decoded_total',decoded==71538,'total=%d e8=%d e9=%d'%(decoded,e8n,e9n))

# ---- card A: bridge call sites ----
ha=[(a,b) for a,b,_ in T[0x7c9442]]
rec('A_bridge_hit_count',len(ha)==2,str(ha))
rec('A_bridge_hit_exact',ha==[(0x7c8e1d,'e820060000'),(0x7c943a,'e803000000')],str(ha))
rec('A_fake_target_zero',len(T[0x7c9443])==0,str(len(T[0x7c9443])))

# ---- card A: bridge body ----
rec('A_body_row_count',len(body_a)==16,str(len(body_a)))
rec('A_body_first_last_ret',bool(body_a and body_a[0][0]==0x7c9442 and body_a[-1][0]==0x7c946d and body_a[-1][1]=='c3' and body_a[-1][2]=='ret'),str(body_a[-1] if body_a else None))
body_calls=[(a,ops) for a,bs,mn,ops in body_a if bs[:2]=='e8']
rec('A_body_direct_calls',sorted(body_calls)==sorted([(0x7c944d,'0x7c946e'),(0x7c9461,'0x7d06e8')]),str(body_calls))
rec('A_body_indirect_zero',sum(1 for a,bs,mn,ops in body_a if mn in ('call','jmp') and bs[:2]!='e8' and bs[:2]!='e9')==0)
sp4=sum(1 for a,bs,mn,ops in body_a if '[esp + 4]' in ops); sp8=sum(1 for a,bs,mn,ops in body_a if '[esp + 8]' in ops)
rec('A_body_stack_refs',sp4==3 and sp8==1,'esp4=%d esp8=%d'%(sp4,sp8))

# ---- card B: caller sets and bodies ----
b3=[a for a,_,_ in T[0x7c8b3d]]; b17=[a for a,_,_ in T[0x7c8e17]]
rec('B_free_hits',len(b3)==4498 and len(set(b3))==4498,'hits=%d distinct=%d'%(len(b3),len(set(b3))))
rec('B_free_fake_zero',len(T[0x7c8b3e])==0,str(len(T[0x7c8b3e])))
rec('B_thunk_hits',len(b17)==2832 and len(set(b17))==2832,'hits=%d distinct=%d'%(len(b17),len(set(b17))))
rec('B_caller_overlap_zero',len(set(b3)&set(b17))==0,str(len(set(b3)&set(b17))))
rec('B_bridge_hits_match_A',[a for a,_,_ in T[0x7c9442]]==[0x7c8e1d,0x7c943a])
rec('B_body_free',len(body_free)==4 and body_free[0][0]==0x7c8b3d and body_free[-1][2]=='ret' and any(bs[:2]=='e8' and ops=='0x7c93e8' for _,bs,_,ops in body_free),str(body_free))
rec('B_body_thunk',len(body_thunk)==6 and body_thunk[-1][2]=='ret' and any(bs[:2]=='e8' and ops=='0x7c9442' for _,bs,_,ops in body_thunk),str(body_thunk))

# ---- PE anchors ----
p=pefile.PE(PE); base=p.OPTIONAL_HEADER.ImageBase
def vb(va,n):
    rva=va-base
    off=p.get_offset_from_rva(rva)
    return pe_b[off:off+n].hex()
EXP_ANCH={0x7c9442:'837c2404e07722ff742404e81c000000',
          0x7c941f:'566a00ff359c8bb700ff157c127e005e',
          0x7c945d:'ff742404e88272000085c05975de33c0',
          0x7c8b3d:'ff742404e8a208000059c3558bec81ec',
          0x7c8e17:'6a01ff742408e8200600005959c3558b'}
for va,exp in EXP_ANCH.items():
    got=vb(va,16); plus=vb(va+1,16)
    rec('PE_anchor_%08x'%va,got==exp and plus!=got,'got=%s plus1=%s'%(got,plus))

# ---- artifact hygiene and hashes ----
for lbl,rel in [('A_result','cardA/result.txt'),('A_sum','cardA/SUMMARY_A.md'),('A_script','cardA/evidence.py'),
                ('B_result','cardB/result.txt'),('B_sum','cardB/SUMMARY_B.md'),('B_script','cardB/evidence.py'),
                ('audit','audit/audit_out.txt')]:
    b=open(UD+'/'+rel,'rb').read()
    rec(lbl+'_LF_only',b'\r' not in b,'CR=%d bytes=%d sha=%s'%(b.count(b'\r'),len(b),sha(b)[:16]))
    rec(lbl+'_no_backtick',b'`' not in b,'BT=%d'%b.count(b'`'))

def bodyhash(path,skip):
    d=open(path,'rb').read()
    lines=d.split(b'\n')
    if lines and lines[-1]==b'': lines=lines[:-1]
    return sha(b''.join(x+b'\n' for x in lines[:-skip]))
rec('A_result_body_sha',bodyhash(UD+'/cardA/result.txt',1)=='64e52ed9ab8cfb6b11500495247083cae498ac4b13404a4cfb87a6cffe6d4bcb',bodyhash(UD+'/cardA/result.txt',1))
rec('B_result_body_sha',bodyhash(UD+'/cardB/result.txt',1)=='47b3701fb6abbf212e50db59ce649e25e7f6806f1ced5b0bbf20aa9e73b9855f',bodyhash(UD+'/cardB/result.txt',1))
sa=open(UD+'/cardA/SUMMARY_A.md','r',encoding='utf-8').read()
sb=open(UD+'/cardB/SUMMARY_B.md','r',encoding='utf-8').read()
rec('A_summary_turns',('80' in sa) and ('12' in sa),'A turn string present')
rec('B_summary_turns',('80' in sb) and ('13' in sb),'B turn string present')

print('TOTAL',len(R),'PASS',sum(1 for _,c,_ in R if c),'FAIL',sum(1 for _,c,_ in R if not c))
