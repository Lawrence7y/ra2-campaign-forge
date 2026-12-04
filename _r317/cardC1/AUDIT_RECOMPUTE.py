#!/usr/bin/env python3
import hashlib, json, struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
P='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
raw=open(P,'rb').read(); pe=pefile.PE(P); ib=pe.OPTIONAL_HEADER.ImageBase
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
def off(va):
    r=va-ib
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+r-s.VirtualAddress
def insns(start,stop):
    a,b=off(start),off(stop); pos=a; out=[]
    for ad,sz,mn,op in md.disasm_lite(raw[a:b],start):
        out.append((ad,sz,mn,op,raw[pos:pos+sz])); pos+=sz
    return out
def ret_body(start):
    out=[]
    for r in insns(start,start+0x500):
        out.append(r)
        if r[2]=='ret': break
    return out
imports={}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for im in e.imports:
        if im.name: imports[im.address]=(e.dll.decode(),im.name.decode())
claims=json.load(open('/home/t628/projects/ra2-campaign-forge/_r317/cardC1/evidence.json'))
errs=[]
def chk(name,a,b):
    ok=a==b
    print(('OK ' if ok else 'FAIL ')+name,'measured='+str(a),'claimed='+str(b))
    if not ok: errs.append(name)
chk('sha256',hashlib.sha256(raw).hexdigest(),claims['target']['sha256'])
for t in (0x7cfe1c,0x7cfecd):
    bd=claims['bodies'][hex(t)]; body=ret_body(t)
    lo,hi=body[0][0],body[-1][0]+body[-1][1]
    chk(hex(t)+' insns',len(body),bd['instruction_count'])
    chk(hex(t)+' len',hi-lo,bd['byte_length'])
    chk(hex(t)+' first',body[0][4].hex(),bd['first_bytes'])
    chk(hex(t)+' last',body[-1][4].hex(),bd['last_bytes'])
    bs=raw[off(lo):off(hi)]
    for tok in (0x87c584,0xb78b9c,0x7e1278,0x7e127c,0x7cfb13,0x7c946e,0x87c585,0x7e1279,0xb78b9d):
        c=bs.count(struct.pack('<I',tok))
        got=next(r['count'] for r in bd['token_census'] if r['token']==hex(tok))
        chk(hex(t)+' token '+hex(tok),c,got)
    calls=[(ad,im[1]) for ad,sz,mn,op,b in body if mn=='call' and b[0]==0xff and b[1]==0x15 for im in [imports[struct.unpack('<I',b[2:6])[0]]]]
    got=[(e['address'],e['symbol']) for e in bd['call_edges'] if e['mnemonic']=='call' and e['kind']=='iat']
    chk(hex(t)+' iat calls',calls,got)
for t in (0x7cfe1c,0x7cfecd):
    a=pe.sections[0].PointerToRawData; end=a+pe.sections[0].SizeOfRawData-5; i=a; hits=[]
    while True:
        i=raw.find(b'\xe8',i,end)
        if i<0: break
        src=0x401000+i-a; rel=struct.unpack('<i',raw[i+1:i+5])[0]
        if src+5+rel==t: hits.append(hex(src))
        i+=1
    got=[r['address'] for r in claims['bodies'][hex(t)]['direct_call_xrefs_raw_e8']]
    chk(hex(t)+' xrefs',hits,got)
for iat,expect in [(0x7e1278,'HeapAlloc'),(0x7e127c,'HeapFree'),(0x7e12a4,'HeapReAlloc')]:
    chk(hex(iat)+' import',imports[iat][1],expect)
print('AUDIT ERRORS',errs)
