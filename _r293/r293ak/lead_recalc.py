# R293AK main-session independent recalculation (read-only).
import struct, hashlib, sys
from pathlib import Path
from collections import defaultdict, Counter
import bisect, pefile
ROOT=Path(__file__).resolve().parents[2]
tsv=ROOT/'_r281_lead/insn.tsv'; exe=ROOT/'ra2bench/gamemd.exe'
sha=lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
raw=exe.read_bytes()
pe=pefile.PE(str(exe)); IB=pe.OPTIONAL_HEADER.ImageBase
def va2raw(va):
    for s in pe.sections:
        base=IB+s.VirtualAddress
        if base<=va<base+max(s.SizeOfRawData,s.Misc_VirtualSize):
            return s.PointerToRawData+(va-base)
    return None
P=F=0
def chk(name,got,exp):
    global P,F
    if got==exp: P+=1; print(f'PASS {name} {got}')
    else: F+=1; print(f'FAIL {name} got={got} exp={exp}')
chk('exe_sha',sha(exe),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('tsv_sha',sha(tsv),'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
chk('imagebase',hex(IB),hex(0x400000))
seg={s.Name.decode().rstrip('\0'):(hex(IB+s.VirtualAddress),hex(s.PointerToRawData),hex(s.SizeOfRawData)) for s in pe.sections}
chk('text_seg',seg['.text'],(hex(0x401000),hex(0x1000),hex(0x3e0000)))
chk('rdata_seg',seg['.rdata'],(hex(0x7e1000),hex(0x3e1000),hex(0x31000)))
chk('data_seg',seg['.data'],(hex(0x812000),hex(0x412000),hex(0x6c000)))
rawtab=raw[0x3e195c:0x3e195c+128]
dw=list(struct.unpack('<32I',rawtab))
EXP18=[0x6d0a20,0x4f45b0,0x5bda80,0x5bdc80,0x5bdaa0,0x5bdab0,0x565aa0,0x565b00,0x565bc0,0x577920,0x693060,0x56bbe0,0x653f50,0x654490]
chk('slot18_31',dw[18:32],EXP18)
zero={0x6d0a20,0x4f45b0,0x5bdab0,0x565aa0,0x565bc0,0x693060}
withcall=set(dw[18:32])-zero
slotaddr=set(0x7e195c+4*i for i in range(32))
six={dw[i]:f'slot{i}' for i in range(18,32)}
rawhits=defaultdict(int); opthits=defaultdict(int); immload=defaultdict(list); globwrite=defaultdict(list)
inddisp=defaultdict(int); rows=[]; e8count=defaultdict(int)
REGS=('eax','ecx','edx','ebx','esp','ebp','esi','edi')
with tsv.open() as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        addr=int(p[0],16); bs=bytes.fromhex(p[1]); mn=p[2]; ops=p[3]; lo=ops.lower()
        rows.append((addr,bs,mn,ops))
        if bs[:1]==b'\xe8' and len(bs)>=5:
            e8count[addr+5+struct.unpack('<i',bs[1:5])[0]]+=1
        for t in six:
            pat=struct.pack('<I',t); start=0
            while True:
                k=bs.find(pat,start)
                if k<0: break
                rawhits[t]+=1; start=k+1
            if f'{t:x}' in lo: opthits[t]+=1
        if len(bs)>=5 and 0xb8<=bs[0]<=0xbf:
            imm=struct.unpack('<I',bs[1:5])[0]
            if imm==0x87f7e8 or imm==0x87e8b8:
                immload[REGS[bs[0]-0xb8]].append((addr,bs.hex(),mn,ops,hex(imm)))
            if imm in slotaddr or imm in zero: immload['SLOT'+REGS[bs[0]-0xb8]].append((addr,bs.hex(),hex(imm)))
        if len(bs)>=10 and bs[:2]==b'\xc7\x05':
            dst=struct.unpack('<I',bs[2:6])[0]
            if dst in (0x87f7e8,0x87e8b8,0x884d00): globwrite[hex(dst)].append((addr,bs.hex()))
        if len(bs)>=2 and bs[0]==0xff and (bs[1]&0x38)==0x10:
            mod=(bs[1]>>6)&3
            if mod==2 and len(bs)>=6: inddisp[struct.unpack('<i',bs[2:6])[0]]+=1
            elif mod==1 and len(bs)>=3: inddisp[struct.unpack('<b',bs[2:3])[0]]+=1
chk('tsv_lines',len(rows),1392706)
for t in sorted(zero):
    chk(f'zero_{t:x}_raw',rawhits[t],0)
    chk(f'zero_{t:x}_opt',opthits[t],0)
EXP_OPT={0x565b00:3,0x56bbe0:1,0x577920:2,0x5bda80:12,0x5bdaa0:2,0x5bdc80:11,0x653f50:2,0x654490:8}
for t in sorted(withcall):
    chk(f'pos_{t:x}_opt',opthits[t],EXP_OPT[t])
    chk(f'pos_{t:x}_e8',e8count[t],EXP_OPT[t])
chk('slot_imm_loads',sum(len(v) for k,v in immload.items() if k.startswith('SLOT')),0)
chk('e8_7e195c',e8count[0x7e195c],0)
chk('e8_12345678',e8count[0x12345678],0)
chk('ecx_87f7e8',sum(1 for r in immload['ecx'] if r[4]=='0x87f7e8'),3691)
chk('ecx_87e8b8',sum(1 for r in immload['ecx'] if r[4]=='0x87e8b8'),28)
chk('edx_87f7e8',sum(1 for r in immload['edx'] if r[4]=='0x87f7e8'),0)
chk('ecx_total',sum(1 for r in immload['ecx']),3719)
chk('write_87f7e8',globwrite['0x87f7e8'],[(4247986,'c705e8f7870064197e00')])
chk('write_87e8b8',globwrite['0x87e8b8'],[])
chk('write_884d00',globwrite['0x884d00'],[(4247996,'c705004d88005c197e00')])
chk('data_init_87f7e8',hex(struct.unpack('<I',raw[va2raw(0x87f7e8):va2raw(0x87f7e8)+4])[0]),hex(0x310030))
chk('data_init_87e8b8',hex(struct.unpack('<I',raw[va2raw(0x87e8b8):va2raw(0x87e8b8)+4])[0]),hex(0x409))
chk('inddisp_84_count',inddisp[0x84],1130)
chk('inddisp_small_field_count_positive',sum(v for d,v in inddisp.items() if 0<=d<0x80 and d%4==0)>1000,True)
print('TOTAL',P,'PASS',F,'FAIL')
sys.exit(1 if F else 0)
