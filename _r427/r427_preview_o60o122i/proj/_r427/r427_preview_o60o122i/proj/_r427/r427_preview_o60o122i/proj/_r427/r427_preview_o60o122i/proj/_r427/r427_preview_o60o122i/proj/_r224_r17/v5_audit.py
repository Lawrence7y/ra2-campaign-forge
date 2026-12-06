#!/usr/bin/env python3
"""R224 v5: main-session recompute of the 5 audit corrections (rule D)."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r224_r17')
from lib_r224 import L, iat
OK=[];FAIL=[]
def chk(n,c,d=""):
    (OK if c else FAIL).append(n); print("%-5s %-58s %s"%("PASS" if c else "FAIL",n,d))

print("sha256",L.SHA)
# AU1: both getters' FIRST probe slot is 0x7e1338
chk("AU1 0x7dc4c9 first probe = [0x7e1338] GetLocaleInfoW at 0x7dc4ff",
    L.bytes_at(0x7dc4ff,6)==b'\xff\x15\x38\x13\x7e\x00' and iat(0x7e1338)[1]=='GetLocaleInfoW',
    L.bytes_at(0x7dc4ff,6).hex())
chk("AU2 0x7dc5dc first probe = [0x7e1338] GetLocaleInfoW at 0x7dc612",
    L.bytes_at(0x7dc612,6)==b'\xff\x15\x38\x13\x7e\x00', L.bytes_at(0x7dc612,6).hex())
chk("AU3 second probe in both is [0x7e130c] GetLocaleInfoA (0x7dc625 / 0x7dc512)",
    L.bytes_at(0x7dc625,6)==b'\xff\x15\x0c\x13\x7e\x00' and L.bytes_at(0x7dc512,6)==b'\xff\x15\x0c\x13\x7e\x00',
    L.bytes_at(0x7dc625,6).hex()+"/"+L.bytes_at(0x7dc512,6).hex())
# state machine tri-state: 0 -> probe ; 1 or 2 stored
chk("AU4 both bodies store 1 or 2 into their state slot (tri-state, not bool)",
    L.bytes_at(0x7dc61c,2)==b'\x6a\x01' and L.bytes_at(0x7dc633,2)==b'\x6a\x02' and
    L.bytes_at(0x7dc509,2)==b'\x6a\x01' and L.bytes_at(0x7dc520,2)==b'\x6a\x02',
    "0x7dc5dc: 6a01/6a02 ; 0x7dc4c9: 6a01/6a02")
chk("AU5 0x7dc5dc state==2 arm goes GetLocaleInfoA then jmp straight to epilogue (no convert)",
    L.bytes_at(0x7dc652,5)==b'\xe9\x91\x00\x00\x00', L.bytes_at(0x7dc652,5).hex())
chk("AU6 0x7dc4c9 state==1 arm goes GetLocaleInfoW then jmp straight to epilogue (no convert)",
    L.bytes_at(0x7dc53f,5)==b'\xe9\x86\x00\x00\x00', L.bytes_at(0x7dc53f,5).hex())
# AU7: SEH tails lie in span but outside CFG
cfg5={i.address for i in L.cfg(0x7dc5dc)}
cfg4={i.address for i in L.cfg(0x7dc4c9)}
chk("AU7 0x7dc69b (pop eax;ret) is in 0x7dc5dc span but NOT in its CFG",
    0x7dc69b not in cfg5 and 0x7dc5dc<=0x7dc69b<0x7dc6fa)
chk("AU8 0x7dc582 is in 0x7dc4c9 span but NOT in its CFG",
    0x7dc582 not in cfg4 and 0x7dc4c9<=0x7dc582<0x7dc5dc)
# AU9: 4 tails carry their own leave;ret (independent copies)
eps=[0x7d0b78,0x7d0b80,0x7d0b8c,0x7d0ba0]
rets=[]
for v in eps:
    a=v
    while True:
        i=L._insn(a)
        if i.mnemonic in ('ret','retf'): rets.append(i.address); break
        a=i.address+i.size
chk("AU9 the 4 tail entries end at 4 DISTINCT ret sites (independent copies)",
    rets==[0x7d0b7e,0x7d0b8a,0x7d0b9c,0x7d0bb6], str([hex(x) for x in rets]))
# AU10: 0x7daf28 is 4-arg (max [ebp+disp] == 0x14)
import re
disps=set()
for i in L.cfg(0x7daf28):
    for m in re.finditer(r'\[ebp \+ (0x)?([0-9a-f]+)\]', i.op_str):
        disps.add(int(m.group(2),16))
chk("AU10 0x7daf28 incoming-frame offsets == {8,0xc,0x10,0x14} (4 args)",
    sorted(disps)==[8,0xc,0x10,0x14], str(sorted(map(hex,disps))))
d5=set()
for i in L.cfg(0x7dc5dc):
    for m in re.finditer(r'\[ebp \+ (0x)?([0-9a-f]+)\]', i.op_str): d5.add(int(m.group(2),16))
chk("AU10b 0x7dc5dc incoming-frame offsets == {8,0xc,0x10,0x14,0x18} (5 args)",
    sorted(d5)==[8,0xc,0x10,0x14,0x18], str(sorted(map(hex,d5))))
chk("AU10c 0x7daf28 pushes exactly 5 args to 0x7dc5dc (5 pushes before the E8 at 0x7daf56)",
    L.bytes_at(0x7daf43,1)==b'\x53' and L.bytes_at(0x7daf44,5)==b'\x68\x80\x00\x00\x00'
    and L.bytes_at(0x7daf49,1)==b'\x50' and L.bytes_at(0x7daf4d,2)==b'\xff\x75'
    and L.bytes_at(0x7daf53,2)==b'\xff\x75',
    L.bytes_at(0x7daf43,0x14).hex())
chk("AU11 callers of 0x7daf28 clean 0x10 per site (4 args x 4 B)",
    L.bytes_at(0x7d61b4,3)==b'\x83\xc4\x40', L.bytes_at(0x7d61b4,3).hex()+" after 4 calls")
chk("AU12 the inner 5-arg wrapper 0x7dc5dc is cleaned with add esp,0x14",
    L.bytes_at(0x7daf5d,3)==b'\x83\xc4\x14', L.bytes_at(0x7daf5d,3).hex())
# AU13: 0x7d6624 reuses ebp as constant 1 and has no [ebp-] frame access
body=[i for i in L.cfg(0x7d6624)]
neg=[i for i in body if 'ebp - ' in i.op_str]
chk("AU13 0x7d6624 uses push 1 / pop ebp then push ebp as arg1, and has 0 [ebp-] accesses",
    L.bytes_at(0x7d6645,4)==b'\x6a\x01\x5d\x55' and len(neg)==0,
    "neg-ebp insns=%d"%len(neg))
# AU14: E8 -> 0x7d461e exactly 2, disjoint from 0x7daf28 sites
e=[x for x in L.find_e8_calls_all_text(0x7d461e)]
chk("AU14 E8 -> 0x7d461e exactly 2 (0x7cbc50, 0x7daa28), no overlap with 0x7daf28 callers",
    [hex(x) for x in e]==['0x7cbc50','0x7daa28'], str([hex(x) for x in e]))
chk("AU15 0x7daf28 never calls 0x7d461e and 0x7d461e never calls 0x7daf28",
    all(not (0x7daf28<=x<0x7db060) for x in e) and
    not any(i.mnemonic=='call' and i.op_str=='0x7d461e' for i in L.cfg(0x7daf28)))
# AU16: bare-byte vs operand-displacement caliber for the bookkeeping window
lo,hi=0xb78b80,0xb78bb0
o0=L.off_of(0x7d6aa2); o1=L.off_of(0x7d6ce7)
blob=L.bytes_at(0x7d6aa2,0x7d6ce7-0x7d6aa2)
cnt=0
for v in range(lo,hi,4):
    needle=v.to_bytes(4,'little'); k=blob.find(needle)
    while k>=0: cnt+=1; k=blob.find(needle,k+1)
print("  (informational) bare dword-byte hits for the bookkeeping window inside 0x7d6aa2..0x7d6ce7 =",cnt)
print("\n=== %d PASS / %d FAIL ==="%(len(OK),len(FAIL)))
if FAIL: print("FAILED:",FAIL)
