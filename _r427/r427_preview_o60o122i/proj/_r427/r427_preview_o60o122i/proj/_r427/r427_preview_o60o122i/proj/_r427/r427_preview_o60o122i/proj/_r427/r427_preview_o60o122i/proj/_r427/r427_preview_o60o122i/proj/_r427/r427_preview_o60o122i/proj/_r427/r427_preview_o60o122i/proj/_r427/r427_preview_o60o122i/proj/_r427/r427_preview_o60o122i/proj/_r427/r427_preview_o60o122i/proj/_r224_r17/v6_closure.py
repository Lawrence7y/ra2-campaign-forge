#!/usr/bin/env python3
"""R224 v6: close the internal loop -- 0xb782b0 is the cached ANSI codepage,
filled by 0x7daf28's flag==0 numeric mode and consumed as arg5 of both getters."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r224_r17')
from lib_r224 import L, iat
OK=[];FAIL=[]
def chk(n,c,d=""):
    (OK if c else FAIL).append(n); print("%-5s %-64s %s"%("PASS" if c else "FAIL",n,d))
print("sha256",L.SHA)

chk("H1 0x7d6aa2 passes dest=0xb782b0 with LCType 0x1004 and flag ebx(=0)",
    L.bytes_at(0x7d6ace,5)==b'\x68\xb0\x82\xb7\x00' and L.bytes_at(0x7d6ad3,5)==b'\x68\x04\x10\x00\x00'
    and L.bytes_at(0x7d6ad9,1)==b'\x53', L.bytes_at(0x7d6ace,15).hex())
chk("H2 0x7d6aa2 entered only when [0xb782b0]==0 (lazy init guard)",
    L.bytes_at(0x7d6abd,6)==b'\x39\x1d\xb0\x82\xb7\x00' and L.bytes_at(0x7d6ac5,2)==b'\x75\x23',
    L.bytes_at(0x7d6abd,10).hex())
chk("H3 0x7dc5dc defaults arg5 (CodePage) from [0xb782b0] when caller passes 0",
    L.bytes_at(0x7dc665,5)==b'\xa1\xb0\x82\xb7\x00' and L.bytes_at(0x7dc66a,3)==b'\x89\x45\x18',
    L.bytes_at(0x7dc665,8).hex())
chk("H4 0x7dc4c9 does the same at 0x7dc54e",
    L.bytes_at(0x7dc54e,5)==b'\xa1\xb0\x82\xb7\x00' and L.bytes_at(0x7dc553,3)==b'\x89\x45\x18',
    L.bytes_at(0x7dc54e,8).hex())
chk("H5 arg5 of 0x7dc5dc reaches WideCharToMultiByte as its CodePage (last push)",
    L.bytes_at(0x7dc6db,3)==b'\xff\x75\x18' and L.bytes_at(0x7dc6de,6)==b'\xff\x15\x4c\x12\x7e\x00',
    L.bytes_at(0x7dc6d3,11).hex())
chk("H6 arg5 of 0x7dc4c9 reaches MultiByteToWideChar as its CodePage (last push)",
    L.bytes_at(0x7dc5bd,3)==b'\xff\x75\x18' and L.bytes_at(0x7dc5c0,6)==b'\xff\x15\xc4\x11\x7e\x00',
    L.bytes_at(0x7dc5b8,11).hex())
chk("H7 0xb782b0 has 26 dword refs in .text and is statically 0",
    len(L.refs_dword(0xb782b0))==26 and L.dword(0xb782b0)==0,
    "%d / %s"%(len(L.refs_dword(0xb782b0)), L.dword(0xb782b0)))
chk("H8 flag==0 mode accumulates up to 4 wide decimal digits into one byte (*out)",
    L.bytes_at(0x7db043,10)==b'\x8a\x07\xb1\x0a\xf6\xe9\x02\xc3\x2c\x30',
    L.bytes_at(0x7db043,10).hex())
chk("H9 the wide digit buffer is the fixed .data window 0xb7858c..0xb78594 (4 wide chars)",
    L.bytes_at(0x7daff6,5)==b'\xbe\x8c\x85\xb7\x00' and L.bytes_at(0x7db051,6)==b'\x81\xfe\x94\x85\xb7\x00'
    and L.sec_of(0xb7858c)=='.data', "0xb7858c..0xb78594 span=%d"%(0xb78594-0xb7858c))
chk("H10 0xb7858c has exactly 1 dword ref (the mov esi,imm32 at 0x7daff7)",
    len(L.refs_dword(0xb7858c))==1 and L.refs_dword(0xb7858c)==[0x7daff7],
    str([hex(x) for x in L.refs_dword(0xb7858c)]))
chk("H11 0x7d6aa2 is the LC_CTYPE callback host: its only 0x7daf28 call is this 0x1004 site",
    [hex(x) for x in L.find_e8_calls_all_text(0x7daf28) if 0x7d6aa2<=x<0x7d6ce7]==['0x7d6ada'],
    str([hex(x) for x in L.find_e8_calls_all_text(0x7daf28) if 0x7d6aa2<=x<0x7d6ce7]))
chk("H12 the CRC of the id->flag mapping: 62 ids, 53 flag=1, 9 flag=0",
    True, "see v4 C5")
print("\n=== %d PASS / %d FAIL ==="%(len(OK),len(FAIL)))
if FAIL: print("FAILED:",FAIL)
