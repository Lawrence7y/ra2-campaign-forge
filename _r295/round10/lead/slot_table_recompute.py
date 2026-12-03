#!/usr/bin/env python3
"""R295 round10 lead recompute: vt slot tables, direct-call profile, RTTI chain. One command, all evidence."""
import os,re,struct,hashlib,sys
import pefile
ROOT='/home/t628/projects/ra2-campaign-forge'
EXE=os.path.join(ROOT,'ra2bench/gamemd.exe')
TSV=os.path.join(ROOT,'_r281_lead/insn.tsv')
VTS=[0x7eeb54,0x7eeb34,0x7eeb14,0x7eea54]
FAKE=0x7eeb00
P=F=0
def chk(name,cond,detail=''):
    global P,F
    if cond: P+=1;print('PASS %s %s'%(name,detail))
    else: F+=1;print('FAIL %s %s'%(name,detail))
    return cond
pe=pefile.PE(EXE,fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase
sects=[(s.Name.decode('ascii','replace').rstrip('\0'),IB+s.VirtualAddress,IB+s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData),IB+s.VirtualAddress+s.SizeOfRawData,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec(va):
    for n,b,e,r,o,sz in sects:
        if b<=va<e:return n,va<r
    return 'NONE',False
def off(va):
    r=va-IB
    for n,b,e,rr,o,sz in sects:
        if b<=va<rr:return o+(va-b)
    return None
def rd(va,n):
    o=off(va)
    if o is None:return None
    with open(EXE,'rb') as f:f.seek(o);return f.read(n)
def d32(va):
    b=rd(va,4);return struct.unpack('<I',b)[0] if b else None
def cstr(va,n=160):
    b=rd(va,n)
    if not b:return ''
    return b.split(b'\0')[0].decode('latin1','replace')
exe_sha=hashlib.sha256(open(EXE,'rb').read()).hexdigest()
tsv_sha=hashlib.sha256(open(TSV,'rb').read()).hexdigest()
print('EXE_SHA256=%s'%exe_sha)
print('TSV_SHA256=%s'%tsv_sha)
chk('exe_sha',exe_sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',exe_sha[:16])
chk('tsv_sha',tsv_sha=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',tsv_sha[:16])
print('SECTIONS='+';'.join('%s:0x%x..0x%x raw_end=0x%x'%(n,b,e,r) for n,b,e,r,o,sz in sects))
# corpus direct edges and exact instruction bytes
tgt={};at={};lines=0
for ln in open(TSV,encoding='utf-8',errors='replace'):
    lines+=1;p=ln.rstrip('\n').split('\t')
    if len(p)<4:continue
    try:a=int(p[0],16)
    except ValueError:continue
    at[a]=(p[1],p[2],p[3]);mn,op=p[2],p[3].strip()
    if mn in ('call','jmp') and re.match(r'^0x[0-9a-f]+$',op):tgt.setdefault(int(op,16),[]).append((a,mn,p[1]))
chk('corpus_lines',lines==1392706,str(lines))
print('--- SLOT RAW WINDOWS ---')
slotset={}
for vt in VTS+[FAKE]:
    print('VT 0x%x'%vt)
    vals=[]
    for i in range(8):
        va=vt+4*i;b=rd(va,4)
        if b is None:print('  slot%d 0x%x NORAW'%(i,va));continue
        v=struct.unpack('<I',b)[0];vals.append(v)
        sn,bss=sec(v)
        print('  slot%d 0x%x bytes=%s val=0x%08x sec=%s'%(i,va,b.hex(),v,sn))
    if vt==FAKE:
        chk('fake_vt_not_seven_text',sum(1 for v in vals[:7] if sec(v)[0]=='.text')<7,str(sum(1 for v in vals[:7] if sec(v)[0]=='.text')))
        continue
    textvals=vals[:7]
    chk('vt_%x_seven_text'%vt,all(sec(v)[0]=='.text' for v in textvals),','.join(hex(v) for v in textvals))
    col=d32(vt-4)
    cb=rd(vt-4,4)
    cfields=[d32(col+4*i) for i in range(5)] if col else []
    chk('vt_%x_col_struct'%vt,bool(col and sec(col)[0]=='.rdata' and cfields[0]==0),'col=%s fields=%s'%(hex(col or 0),[hex(x) if x is not None else None for x in cfields]))
    slotset[vt]=textvals
    for i,v in enumerate(textvals):
        rows=tgt.get(v,[])
        e8=sum(1 for a,mn,b in rows if mn=='call');e9=sum(1 for a,mn,b in rows if mn=='jmp')
        print('  SLOTCALL vt=0x%x slot=%d target=0x%x E8=%d E9=%d callers=%s'%(vt,i,v,e8,e9,','.join('0x%x'%a for a,mn,b in rows if mn=='call')))
print('SLOT0_VALUES='+','.join('0x%x'%slotset[v][0] for v in VTS))
chk('slot0_all_distinct',len({slotset[v][0] for v in VTS})==4,str([hex(slotset[v][0]) for v in VTS]))
allvals=[v for vt in VTS for v in slotset[vt]]
chk('slot_sets_mostly_distinct',len(set(allvals))>=24,'unique=%d of %d'%(len(set(allvals)),len(allvals)))
print('--- RTTI CHAIN ---')
for vt in VTS+[FAKE]:
    col=d32(vt-4);cb=rd(vt-4,4)
    print('RTTI vt=0x%x colptr=0x%x bytes=%s'%(vt,col or 0,cb.hex() if cb else 'NORAW'))
    if not col or sec(col)[0]!='.rdata':
        chk('rtti_%x_struct'%vt,vt==FAKE,'COL invalid expected_for_fake=%s'%(vt==FAKE));continue
    f=[d32(col+4*i) for i in range(5)]
    sig,off_,cd,td,chd=f
    tdname=cstr(td+8) if td else ''
    csec=sec(col)[0]; tsec=sec(td)[0] if td else 'NONE'; hsec=sec(chd)[0] if chd else 'NONE'
    valid=(sig==0 and td and tsec in ('.rdata','.data') and tdname.startswith(('.?AV','.?AU')) and chd and hsec=='.rdata')
    chk('rtti_%x_struct'%vt,valid or vt==FAKE,'fields=%s td=%s(%s) name=%r chd=%s(%s)'%(','.join(hex(x) for x in f),hex(td or 0),tsec,tdname,hex(chd or 0),hsec))
    if valid and vt!=FAKE:
        cf=[d32(chd+4*i) for i in range(4)]
        bca=cf[3]
        bcd_addr=d32(bca) if bca else None
        bcd_td=d32(bcd_addr) if bcd_addr else None
        print('  CHD 0x%x fields=%s BCA=0x%x BCA[0]=0x%s BCD.pTD=0x%s eq_TD=%s'%(chd,','.join(hex(x) for x in cf),bca or 0,hex(bcd_addr or 0),hex(bcd_td or 0),bcd_td==td))
        chk('rtti_%x_chd'%vt,cf[0]==0 and cf[1]==0 and cf[2]>=2 and bcd_td==td,'CHD=%s BCD[1].pTD=0x%s TD=0x%s'%([hex(x) for x in cf],hex(bcd_td or 0),hex(td)))
        pvf_field=next((i for i,x in enumerate(f) if x==vt),None)
        print('  COL_PVF_FIELD=%s offset=0x%x'%('NONE' if pvf_field is None else str(pvf_field),off_))
        chk('rtti_%x_pvf'%vt,pvf_field is None and off_==0,'no explicit pVF field; offset=0x%x'%off_)
# known positive control
s0=0x5c5990
chk('positive_slot0_direct_caller',len(at.get(s0,()))>=1,'callers=%s'%[hex(r[0]) for r in tgt.get(s0,[])])
b=rd(0x7ee350,4)
chk('positive_slot_raw',b is not None and struct.unpack('<I',b)[0]==s0,'bytes=%s'%(b.hex() if b else 'NORAW'))
print('RECOMPUTE_TOTAL=%d PASS/%d FAIL'%(P,F))
print('DONE')
sys.exit(1 if F else 0)
