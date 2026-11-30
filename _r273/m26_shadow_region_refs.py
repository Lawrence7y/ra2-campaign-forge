import struct
d=open('ra2bench/gamemd.exe','rb').read()
print("== R272 (b) closure attempt: what exactly is at .data 0x80f0e0..0x812000 ==")
SEC=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
     ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000)]
print("  NOTE .data VA starts at 0x812000; 0x80f0e0..0x812000 is the TAIL OF .rdata\n")
def r2o(va):
    for n,v0,vs,pr,rs in SEC:
        if v0<=va<v0+vs: return pr+(va-v0),n
    return None,None
o,sec=r2o(0x80f0e0)
print("  0x80f0e0 maps to section %s fileoff %#x  => the DAT/preserved table lives in .rdata, not .data"%((sec or 'NONE'),o or 0))
print("  .rdata VA range 0x7e1000..0x811074 ; so 0x80f0e0..0x812000 IS within .rdata (ends 0x811074)")
print("  0x811074..0x812000 is beyond .rdata vsz, i.e. zero-filled at load\n")
print("== the 2 real imm32 hits: are they addresses or magic values? ==")
for va,val,insn in [(0x4c3db5,0x80ffff,'mov ecx,0x80ffff'),(0x79b19e,0x80ff00,'mov eax,0x80ff00')]:
    print("  %#010x  %-20s value %#x"%(va,insn,val))
print("   0x80ffff = 8454143 ; 0x80ff00 = 8453888  <-- round numbers, not table offsets")
print("   0x80f0e0 (table head) is %d ; delta from table head = %#x / %#x"%(0x80f0e0,
     0x80ffff-0x80f0e0, 0x80ff00-0x80f0e0))
print("   If they were table pointers the delta would land on a 0x14-stride slot boundary:")
print("   %#x %% 0x14 = %#x ; %#x %% 0x14 = %#x"%(0x80ffff-0x80f0e0,(0x80ffff-0x80f0e0)%0x14,0x80ff00-0x80f0e0,(0x80ff00-0x80f0e0)%0x14))
print("\n== control: do the same values appear as immediates elsewhere / are they common? ==")
import collections
d2=open('ra2bench/gamemd.exe','rb').read()
for v in (0x80ffff,0x80ff00,0x8104c7):
    pat=struct.pack('<I',v)
    c=d2.count(pat)
    print("   value %#x : %d occurrences in whole file"%(v,c))
