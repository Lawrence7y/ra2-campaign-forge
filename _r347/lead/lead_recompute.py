#!/usr/bin/env python3
import hashlib, struct, sys
import pefile

TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
EXP_TSV='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
assertions=[]
def chk(name,cond,detail=''):
    assertions.append((name,bool(cond),detail))
    print(('PASS' if cond else 'FAIL'),name,detail)

def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()

ths,phs=sha(TSV),sha(PE)
chk('tsv sha',ths==EXP_TSV,ths)
chk('pe sha',phs==EXP_PE,phs)

rows=[]
physical=0
bad=0
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    for line in f:
        physical+=1
        p=line.rstrip('\n').split('\t')
        if len(p)<4: bad+=1; continue
        try: a=int(p[0],16)
        except ValueError: bad+=1; continue
        rows.append((a,p[1],p[2],p[3]))
rows.sort()
byaddr={r[0]:r for r in rows}
chk('tsv lines',physical==1392706,str(physical))
chk('tsv parse failures',bad==0,str(bad))

pe=pefile.PE(PE,fast_load=False)
imgbase=pe.OPTIONAL_HEADER.ImageBase
chk('image base',imgbase==0x400000,hex(imgbase))
imp={}
for ent in pe.DIRECTORY_ENTRY_IMPORT:
    dll=ent.dll.decode(errors='replace')
    for x in ent.imports:
        imp[x.address]=(dll,x.name.decode(errors='replace') if x.name else '?',x.hint)
for iat,exp in [(0x7e11e8,('KERNEL32.dll','EnterCriticalSection',102)),(0x7e11ec,('KERNEL32.dll','LeaveCriticalSection',449)),(0x7e1278,('KERNEL32.dll','HeapAlloc',409))]:
    chk('iat '+hex(iat),imp.get(iat)==exp,str(imp.get(iat)))

# Caller body 0x7c946e..0x7c94bb
body=[r for r in rows if 0x7c946e<=r[0]<=0x7c94bb]
chk('caller body rows',len(body)==30,str(len(body)))
chk('caller start ret preceded',0x7c946d in byaddr and byaddr[0x7c946d][2].lower()=='ret')
chk('caller end ret',byaddr[0x7c94bb][2].lower()=='ret')
chk('cmp row',byaddr[0x7c9473][:3]==(0x7c9473,'3b3584c58700','cmp'),str(byaddr[0x7c9473]))
chk('cmp operand absolute',byaddr[0x7c9473][3]=='esi, dword ptr [0x87c584]',byaddr[0x7c9473][3])
chk('ja row',byaddr[0x7c947a][:3]==(0x7c947a,'7721','ja') and '0x7c949d' in byaddr[0x7c947a][3])
chk('call helper A',byaddr[0x7c947e][1]=='e872450000')
chk('call 7cfb13',byaddr[0x7c9484][1]=='e88a660000')
chk('call helper B',byaddr[0x7c948d][1]=='e8c4450000')
chk('HeapAlloc IAT call',byaddr[0x7c94b3][1]=='ff1578127e00')

# Static dword at 0x87c584 and its section
rva=0x87c584-imgbase
sec=next((s for s in pe.sections if s.VirtualAddress<=rva<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData)),None)
chk('87c584 section found',sec is not None)
if sec:
    off=sec.PointerToRawData+(rva-sec.VirtualAddress)
    raw=pe.__data__[off:off+4]
    val=struct.unpack('<I',raw)[0]
    print('STATIC_DWORD',hex(val),'raw',raw.hex())
    chk('87c584 nonzero static',val!=0,hex(val))
# Branch depends on runtime esi because cmp is register vs memory
chk('branch runtime-dependent H3',byaddr[0x7c9473][3].startswith('esi,'),'cmp operand starts with runtime register esi')

# Helper bodies
for target,prevret,nextret,nrows,iat_expect in [(0x7cd9f5,0x7cd9f4,0x7cda55,37,{0x7e11e8,0x7e11f4}),(0x7cda56,0x7cda55,0x7cda6a,7,{0x7e11ec})]:
    b=[r for r in rows if prevret<r[0]<=nextret]
    chk('helper body rows '+hex(target),len(b)==nrows,str(len(b)))
    chk('prev ret '+hex(target),byaddr[prevret][2].lower()=='ret')
    chk('end ret '+hex(target),byaddr[nextret][2].lower()=='ret')
    iats=set()
    for a,byt,m,o in b:
        if byt.startswith('ff15') and len(byt)==12:
            disp=int.from_bytes(bytes.fromhex(byt[4:]),'little')
            iats.add(disp)
    chk('helper IAT set '+hex(target),iats==iat_expect,str(sorted(hex(x) for x in iats)))
    tr=[r for r in b if any(g in r[3] for g in ('b78b88','b78b90','b78b98'))]
    chk('helper tracked globals zero '+hex(target),len(tr)==0,str(len(tr)))

# Entry edges: use decoded operand column from TSV, not raw rel32 recomputation
for target,expect_caller,count_expect in [(0x7cd9f5,0x7c947e,55),(0x7cda56,0x7c948d,71)]:
    edges=[r for r in rows if r[2].lower() in ('call','jmp') and r[3].lower().endswith(hex(target))]
    chk('entry edges '+hex(target),len(edges)==count_expect,str(len(edges)))
    chk('specific caller edge '+hex(target),expect_caller in {r[0] for r in edges})

# PE/TSV byte agreement and negative controls
for a in (0x7c9473,0x7c947a,0x7c947e,0x7c9484,0x7c948d,0x7c94b3,0x7cd9f5,0x7cda56):
    rva=a-imgbase
    sec=next((s for s in pe.sections if s.VirtualAddress<=rva<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData)),None)
    off=sec.PointerToRawData+(rva-sec.VirtualAddress)
    n=len(byaddr[a][1])//2
    raw=pe.__data__[off:off+n].hex()
    chk('PE/TSV bytes '+hex(a),raw==byaddr[a][1],raw+' vs '+byaddr[a][1])
for a in (0x7c9474,0x7c947b,0x7c947f,0x7c9485,0x7c948e,0x7c94b4,0x7cd9f4+3,0x7cda55+3):
    chk('fake row absent '+hex(a),a not in byaddr)

ok=sum(1 for _,c,_ in assertions if c)
badn=sum(1 for _,c,_ in assertions if not c)
print('TOTAL',len(assertions),'PASS',ok,'FAIL',badn)
print('ALL_LEAD_ASSERTIONS_PASS='+str(badn==0))
sys.exit(0 if badn==0 else 1)
