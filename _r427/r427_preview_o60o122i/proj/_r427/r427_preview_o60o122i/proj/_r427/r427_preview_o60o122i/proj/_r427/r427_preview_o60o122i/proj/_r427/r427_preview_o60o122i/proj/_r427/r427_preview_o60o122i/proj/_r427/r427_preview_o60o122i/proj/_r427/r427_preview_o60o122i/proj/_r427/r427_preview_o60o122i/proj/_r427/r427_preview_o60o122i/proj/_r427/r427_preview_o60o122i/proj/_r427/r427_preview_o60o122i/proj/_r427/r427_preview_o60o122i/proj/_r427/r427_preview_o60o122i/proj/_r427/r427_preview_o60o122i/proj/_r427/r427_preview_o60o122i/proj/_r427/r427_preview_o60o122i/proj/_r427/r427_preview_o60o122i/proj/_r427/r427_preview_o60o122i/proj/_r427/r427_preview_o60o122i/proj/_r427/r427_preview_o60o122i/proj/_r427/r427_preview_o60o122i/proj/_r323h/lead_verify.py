#!/usr/bin/env python3
from pathlib import Path
import hashlib, struct, json, re, bisect
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
checks = []
def ck(name, got, exp):
    ok = got == exp
    checks.append((name, ok, got, exp))

def sha(b): return hashlib.sha256(b).hexdigest()
def readp(rel): return (ROOT/rel).read_bytes()
# signatures
ck('exe_sha', sha(readp('ra2bench/gamemd.exe')), '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('tsv_sha', sha(readp('_r281_lead/insn.tsv')), '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
ck('syms_sha', sha(readp('out/reverse/symbols.json')), '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688')
# files and hashes from card claims
claims = {
 'cardA/evidence.py':'ada9718c0f087eacaadcb9f474091d728550b77a88bd4b1d6876f6c90c0dcf11',
 'cardA/result.txt':'8bf56edf325d0261201379ebbb56fa4d3e9f2391eafd83fbdd7392da24654782',
 'cardA/SUMMARY_A.md':'eb49abafc3ad0fb6438cc0ceef774e6f8cb572daf2403b04a500cecda4b98587',
 'cardB/evidence.py':'c6361bcbbcbabee1e0cae40d148b8cd1aafaed2d3dc29e04748a34b3167f4dbe',
 'cardB/result.txt':'501871c1f65978def1c8b4bbf541d7137833f78c68aa7576c3665f6fd8839a9d',
 'cardB/SUMMARY_B.md':'bbc0cda1855cc267c487cb8be44559806ab267f80e21a970a610207e3da56199',
}
for rel, exp in claims.items():
    b = readp('_r323h/'+rel)
    ck('sha_'+rel.replace('/','_').replace('.','_'), sha(b), exp)
    ck('cr_'+rel.replace('/','_').replace('.','_'), b.count(b'\r'), 0)
    ck('bt_'+rel.replace('/','_').replace('.','_'), b.decode().count('`'), 0)
# PE walker (VA based)
pe = readp('ra2bench/gamemd.exe')
e = struct.unpack_from('<I', pe, 0x3c)[0]
nsec = struct.unpack_from('<H', pe, e+6)[0]
optsz = struct.unpack_from('<H', pe, e+20)[0]
sections=[]
for i in range(nsec):
    o=e+24+optsz+40*i
    name=pe[o:o+8].rstrip(b'\0').decode()
    vs,va,rs,rp=struct.unpack_from('<IIII',pe,o+8)
    sections.append((name,va,vs,rp,rs))
def pe_read(va,n):
    for name,sva,vs,rp,rs in sections:
        # va argument is already an image-base-relative address used by TSV (TSV addr - 0x400000 == section RVA delta)
        if sva <= (va-0x400000) < sva+max(vs,rs):
            d=(va-0x400000)-sva
            if d+n <= rs: return pe[rp+d:rp+d+n]
    return b''
# bytes
for name,va,nb,exp in [
 ('595cf4',0x595cf4,8,'c74424184cd97e00'),('595d1c',0x595d1c,5,'680cbb8200'),
 ('595d5f',0x595d5f,3,'ff5008'),('7ed954',0x7ed954,4,'e0cb5a00'),
 ('7ed94c',0x7ed94c,28,'80d45a0060ca5a00e0cb5a00c0c45a0090cc5a00f0c45a0010c55a00'),
 ('7d4892',0x7d4892,6,'ff35a0cb8700'),('7d4b0f',0x7d4b0f,6,'8b0d98cb8700')]:
    ck('bytes_'+name, pe_read(va,nb).hex(), exp)
# string starts and exactness
blob=pe_read(0x82bb00,0x90)
for name,off,s in [('rmcache_glob',0xc,b'rmcache\\*.mmp'),('rmcache',0x1c,b'rmcache'),('RandomMap',0x24,b'RandomMap'),('RandMap.Map',0x44,b'RandMap.Map'),('Random Map',0x50,b'Random Map')]:
    st=blob[off:off+len(s)]
    before=blob[off-1] if off else None
    after=blob[off+len(s)] if off+len(s)<len(blob) else None
    ck('string_'+name, (st,before,after), (s,0,0))
# symbols vfunc map
sym=json.loads(readp('out/reverse/symbols.json').decode('utf-8'))
cls=sym['classes'].get('?$DynamicVectorClass@PAU_WIN32_FIND_DATAA@@')
vfuncs=cls['vfuncs']
for i,exp in enumerate(['005AD480','005ACA60','005ACBE0','005AC4C0','005ACC90','005AC4F0','005AC510']):
    ck('vfunc_'+str(i), str(vfuncs[i]).upper(), exp)
# TSV single-pass independent counts
rows=[]
decoded={t:[] for t in [0x7ed94c,0x82bb0c,0x82bb1c,0x82bb24,0x82bb44,0x82bb50,0x7ed94d,0x82bb0d,0x87cb90,0x87cb91,0x87cb92,0x87cb93,0x87cb94,0x87cb95,0x87cb96,0x87cb97,0x87cb8f]}
rawcnt={t:0 for t in decoded}
any87=[]
ret_addrs=[]
hexre=re.compile(r'(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{1,8})(?![0-9a-fA-F])')
for line in readp('_r281_lead/insn.tsv').decode('utf-8','replace').splitlines():
    p=line.split('\t',3)
    if len(p)<4: continue
    try: a=int(p[0],16); rawb=bytes.fromhex(p[1])
    except ValueError: continue
    ops=p[3]; row=(a,p[1].lower(),p[2],ops)
    rows.append(row)
    if p[2].lower().startswith('ret'): ret_addrs.append(a)
    if any(h in ops.lower() for h in ['87cb','7ed94c','82bb0','82bb1','82bb2','82bb4','82bb5']):
        for m in hexre.finditer(ops):
            v=int(m.group(1),16)
            if v in decoded: decoded[v].append(row)
    for t,pk in rawcnt.items():
        pass
    for t in rawcnt:
        if struct.pack('<I',t) in rawb: rawcnt[t]+=1
    if '87cb' in ops.lower(): any87.append(row)
rets=sorted(set(ret_addrs))
ck('tsv_rows',len(rows),1392706)
for t,exp in [(0x7ed94c,1),(0x82bb0c,1),(0x82bb1c,2),(0x82bb24,38),(0x82bb44,1),(0x82bb50,1),(0x7ed94d,0),(0x82bb0d,0)]:
    ck('decoded_%08x'%t,len(set(decoded[t])),exp)
for i in range(8):
    ck('low_decoded_%08x'%(0x87cb90+i),len(set(decoded[0x87cb90+i])),0)
ck('fake_87cb8f_decoded',len(set(decoded[0x87cb8f])),0)
ck('any87_rows',len(any87),40)
# strict bodies exact: prev ret < ref < next ret, bodies from unique ref points
refpts=sorted(set([r[0] for t in [0x7ed94c,0x82bb0c,0x82bb1c,0x82bb24,0x82bb44,0x82bb50] for r in decoded[t]]))
bods=[]
for a in refpts:
    i=bisect.bisect_left(rets,a)
    prev=rets[i-1] if i else None
    nxt=rets[i] if i<len(rets) else None
    bods.append((prev,nxt))
uniq=sorted(set(bods))
ck('strict_bodies',len(uniq),8)
expected_bodies=[(0x595cd2,0x595fa7),(0x595fa7,0x5962ff),(0x596a2a,0x596aa3),(0x597755,0x5979f4),(0x597a2b,0x597cf1),(0x597d5a,0x597f31),(0x5c13ca,0x5c1465),(0x5e662a,0x5e66cc)]
ck('body_tuples',uniq,expected_bodies)
ck('vptr_body',(0x595cd2,0x595fa7) in uniq,True)
# card B low region outside all sections
ck('low_in_sections',any(sva <= 0x87cb90 < sva+max(vs,rs) for _,sva,vs,rp,rs in sections),False)
# report claims
a=(ROOT/'_r323h/cardA/result.txt').read_text()
b=(ROOT/'_r323h/cardB/result.txt').read_text()
for nm,txt,pat in [('a_verdict',a,'VERDICT\tH1\tSTRICT_BODIES=8\tANCHORED=1'),('a_controls',a,'CONTROL_TOTAL\tTOTAL=6\tPASS=6\tFAIL=0\tRESULT=PASS'),('a_verify',a,'CITED_VERIFY\tADDRESSES=5913\tCHECKS=5913\tMATCHED=5913\tMISMATCHED=0'),('b_verdict',b,'RESULT: ZERO exact decoded operand references to any of the eight low targets.'),('b_controls',b,'CONTROL TOTALS: passed=3/3 total=PASS'),('b_verify',b,'cited_count=2 matched=2 mismatched=0')]:
    ck(nm,pat in txt,True)
# outputs
out=ROOT/'_r323h/lead/verify.txt'
out.parent.mkdir(parents=True,exist_ok=True)
lines=[]
for name,ok,got,exp in checks:
    lines.append('%s: %s got=%r exp=%r' % (name,'PASS' if ok else 'FAIL',got,exp))
out.write_text('\n'.join(lines)+'\n')
print('TOTAL',len(checks),'PASS',sum(1 for _,ok,_,_ in checks if ok),'FAIL',sum(1 for _,ok,_,_ in checks if not ok))
for name,ok,got,exp in checks:
    if not ok: print('FAIL',name,'got',got,'exp',exp)
