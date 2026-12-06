#!/usr/bin/env python3
"""R346 lead-side independent recomputation. Single pass over TSV and PE."""
import hashlib, os, struct, re, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
TSV=ROOT+'/_r281_lead/insn.tsv'
PEP=ROOT+'/ra2bench/gamemd.exe'
EXP_TSV='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
ok=[]; bad=[]
def chk(label,cond):
    (ok if cond else bad).append(label)
    print(('PASS ' if cond else 'FAIL ')+label)
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        while True:
            b=f.read(1<<20)
            if not b: break
            h.update(b)
    return h.hexdigest()
tsv_sha=sha(TSV); pe_sha=sha(PEP)
chk('TSV hash',tsv_sha==EXP_TSV)
chk('PE hash',pe_sha==EXP_PE)
pe=open(PEP,'rb').read()
# parse section table
peoff=struct.unpack_from('<I',pe,0x3c)[0]
assert pe[peoff:peoff+4]==b'PE\0\0'
nsec=struct.unpack_from('<H',pe,peoff+6)[0]
optsz=struct.unpack_from('<H',pe,peoff+20)[0]
imagebase=struct.unpack_from('<I',pe,peoff+24+28)[0]
sects=[]
for i in range(nsec):
    o=peoff+24+optsz+40*i
    name=pe[o:o+8].rstrip(b'\0').decode()
    vs,va,rs,pr=struct.unpack_from('<IIII',pe,o+8)
    sects.append((name,va,vs,pr,rs))
chk('image base',imagebase==0x400000)
def va2off(va):
    rva=va-imagebase
    for name,sva,vs,pr,rs in sects:
        if sva<=rva<sva+max(vs,rs):
            return pr+(rva-sva)
    return None
# load corpus rows once: dict by address, and list of (addr,int(hex,16),operands)
rows={}; refs={k:[] for k in (0xb78b88,0xb78b90,0xb78b98)}
refs_iat={k:[] for k in (0x7e1278,0x7e127c,0x7e1288,0x7e1290,0x7e1298,0x7e1190)}
nlines=nfail=0
hexpat=re.compile(r'0x([0-9a-fA-F]+)')
with open(TSV,encoding='utf-8',errors='replace') as f:
    for line in f:
        nlines+=1
        p=line.rstrip('\n').split('\t')
        if len(p)<4:
            nfail+=1; continue
        try: addr=int(p[0],16); raw=bytes.fromhex(p[1])
        except Exception:
            nfail+=1; continue
        rows[addr]=(p[1],p[2],p[3])
        for g in refs:
            if ('%x'%g) in p[3].lower(): refs[g].append(addr)
        for g in refs_iat:
            if ('%x'%g) in p[3].lower(): refs_iat[g].append(addr)
chk('TSV rows',nlines==1392706 and nfail==0)
print('TSV_ROWS=%d FAILS=%d'%(nlines,nfail))
# anchors from prior rounds and current question
anchors={
 0x7c9484:'e88a660000',
 0x7cfb13:'',
 0x7d02e2:'ff1590127e00',
 0x7d034f:'ff157c127e00',
 0x7cf78c:'ff1578127e00',
 0x7cf794:'a3988bb700',
 0x7cf6c2:'ff1598127e00',
 0x7cf6ca:'a39c8bb700',
 0x7cd868:'e8441e0000',
 0x7cf6d1:'e8a9000000',
}
for addr,exp in anchors.items():
    if not exp: continue
    present=addr in rows and rows[addr][0].lower()==exp
    off=va2off(addr)
    peb=pe[off:off+len(bytes.fromhex(exp))].hex() if off is not None else ''
    chk('anchor %x TSV+PE'%addr,present and peb==exp)
# E8 target census for key entries
def dec_target(src):
    if src not in rows: return None
    b=rows[src][0]
    if len(b)<10 or b[:2]!='e8': return None
    rel=struct.unpack('<i',bytes.fromhex(b[2:10]))[0]
    return (src+5+rel)&0xffffffff
for target in (0x7cf7e8,0x7cfb13,0x7cf6b1,0x7cf77f):
    hits=[a for a in rows if dec_target(a)==target]
    print('E8_TARGET_%x=%s'%(target,[hex(x) for x in sorted(hits)]))
# negative controls
fake=[0x7c9485,0x7cfb14,0x7d02bf,0x7d02c6]
for a in fake:
    chk('fake target %x zero E8'%a, all(dec_target(x)!=a for x in rows))
# print global refs in candidate bodies
for g,addrs in refs.items():
    print('GLOBAL_%x_REFS=%d %s'%(g,len(addrs),','.join(hex(x) for x in sorted(addrs)[:40])))
for g,addrs in refs_iat.items():
    print('IAT_%x_REFS=%d %s'%(g,len(addrs),','.join(hex(x) for x in sorted(addrs))))
print('POSITIVE=%d NEGATIVE=%d TOTAL=%d'%(len(ok),len(bad),len(ok)+len(bad)))
print('ALL_LEAD_ASSERTIONS_PASS=%s'%(not bad))
sys.exit(1 if bad else 0)
