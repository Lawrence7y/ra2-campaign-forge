#!/usr/bin/env python3
# R444 main-session independent recomputation of card claims.
import hashlib, struct, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM

EXE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
EXP='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
checks=[]
def ck(name,got,exp):
    ok=(got==exp)
    checks.append((name,ok,got,exp))
    print(('PASS' if ok else 'FAIL'),name,'got=',repr(got),'expected=',repr(exp))

data=open(EXE,'rb').read()
sha=hashlib.sha256(data).hexdigest()
ck('EXE sha256',sha,EXP)
def raw(va): return va-0x400000
def bs(va,n): return data[raw(va):raw(va)+n]

# byte-level positives/negatives (VA->raw = VA-0x400000)
ck('0x7CFB03 bytes',bs(0x7CFB03,7).hex(),'a3908bb7008935')
ck('0x7CFB08 bytes',bs(0x7CFB08,7).hex(),'8935888bb7005f')
ck('0x7D0302 bytes',bs(0x7D0302,7).hex(),'8b0d888bb7008b')
ck('0x7D0308 bytes',bs(0x7D0308,3).hex(),'8b4010')
ck('0x7D030B bytes',bs(0x7D030B,8).hex(),'83a488c400000000')
ck('0x7D02BE bytes',bs(0x7D02BE,5).hex(),'a1908bb700')
ck('0x7D02CB bytes',bs(0x7D02CB,6).hex(),'8b0d888bb700')
# negative control: literal little-endian 0xB78B8E nowhere in file
ck('NEG literal B78B8E count',data.count(struct.pack('<I',0xB78B8E)),0)
# positive literal counts
print('INFO literal 0xB78B90 count',data.count(struct.pack('<I',0xB78B90)))
print('INFO literal 0xB78B88 count',data.count(struct.pack('<I',0xB78B88)))
print('INFO literal 0xB78B8C count',data.count(struct.pack('<I',0xB78B8C)))

md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(va,n,label):
    print('\n===',label,'VA',hex(va),'len',n,'===')
    out=[]
    for i in md.disasm(bs(va,n),va):
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
        out.append(i)
    return out
# bounded windows only, detail=True on small windows
w1=dis(0x7D02BE,0x110,'W1 reader')
w2=dis(0x7CFB00,0x18,'W2 writeback')
# recompute instruction-level facts: ecx last writer before 0x7D030B, eax ops at 0x7D0308
reader_map={i.address:i for i in w1}
ck('0x7D0302 decoded', (reader_map[0x7D0302].mnemonic,reader_map[0x7D0302].op_str),('mov','ecx, dword ptr [0xb78b88]'))
ck('0x7D0308 decoded', (reader_map[0x7D0308].mnemonic,reader_map[0x7D0308].op_str),('mov','eax, dword ptr [eax + 0x10]'))
ck('0x7D030B decoded', (reader_map[0x7D030B].mnemonic,reader_map[0x7D030B].op_str),('and','dword ptr [eax + ecx*4 + 0xc4], 0'))
wb_map={i.address:i for i in w2}
ck('0x7CFB03 decoded',(wb_map[0x7CFB03].mnemonic,wb_map[0x7CFB03].op_str),('mov','dword ptr [0xb78b90], eax'))
ck('0x7CFB08 decoded',(wb_map[0x7CFB08].mnemonic,wb_map[0x7CFB08].op_str),('mov','dword ptr [0xb78b88], esi'))
# last writer of ecx before 0x7D030B in linear window
last_ecx=None
for i in w1:
    if i.address>=0x7D030B: break
    if i.id in (0x2b,): pass
    ops=i.operands
    if ops and ops[0].type==X86_OP_REG and ops[0].reg in (0,): # X86_REG_EAX=0? not used
        pass
    txt=i.op_str
    if txt.startswith('ecx,'): last_ecx=(hex(i.address),i.mnemonic,txt)
print('INFO last textual ecx writer before 0x7D030B:',last_ecx)
ck('last ecx writer is 0x7D0302',last_ecx[0],'0x7d0302')

# 0xB78B8C four literal sites -> bounded detail context, decode site
pat=struct.pack('<I',0xB78B8C)
sites=[]; pos=0
while True:
    p=data.find(pat,pos)
    if p<0: break
    sites.append(p+0x400000); pos=p+1
print('INFO 0xB78B8C literal VAs',[hex(x) for x in sites])
ck('0xB78B8C literal sites count',len(sites),4)
for va in sites:
    win=dis(va-8,24,'site '+hex(va))

ok=sum(1 for _,v,_,_ in checks if v)
print('\nRESULT',ok,'/',len(checks),'PASS')
sys.exit(0 if ok==len(checks) else 1)
