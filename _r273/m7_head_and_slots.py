import struct
p='ra2bench/gamemd.exe'; d=open(p,'rb').read()
print("== 1. CORRECTION of my own earlier bug: SizeOfImage vs .detour end ==")
el=struct.unpack_from('<I',d,0x3c)[0]; opt=el+24
soi=struct.unpack_from('<I',d,opt+56)[0]
print("   SizeOfImage %#x  max VA %#x   .detour end VA %#x  covered=%s"%(
    soi, 0x400000+soi, 0xb93000+0x2718, 0x400000+soi>=0xb93000+0x2718))
print("   (my earlier m2 printed covered=False only because I compared 0x796000 as if it were a VA)")
print("\n== 2. header page: how many section-header arrays exist? ==")
ns=struct.unpack_from('<H',d,el+6)[0]; optsz=struct.unpack_from('<H',d,el+20)[0]
print("   primary: e_lfanew %#x NSections %d OptSize %#x => section table at %#x..%#x"%(el,ns,optsz,opt+optsz,opt+optsz+40*ns))
print("   primary section table:")
for i in range(ns):
    o=opt+optsz+40*i
    nm=d[o:o+8].rstrip(b'\0').decode('latin1'); vs,va,rs,pr=struct.unpack_from('<IIII',d,o+8)
    print("     %-10s vsz %#010x va %#010x rawsz %#010x rawptr %#010x"%(nm,vs,va,rs,pr))
# hunt for other 8-byte names followed by plausible sizes
print("\n   searching header page 0x100..0x1000 for section-name-like entries:")
for off in range(0x100,0x1000-40):
    nm=d[off:off+8].rstrip(b'\0')
    if nm in (b'.text',b'.rdata',b'.data',b'.rsrc',b'.detour',b'.reloc',b'.idata'):
        vs,va,rs,pr=struct.unpack_from('<IIII',d,off+8)
        if 0<vs<0x800000 and 0x400000<=va<0xb96000 and pr<len(d):
            print("     %#06x %-10s vsz %#010x va %#010x rawsz %#010x rawptr %#010x"%(off,nm.decode(),vs,va,rs,pr))
print("\n== 3. is xyr IAT slot (.detour+0x758 = VA 0xb93758) referenced by any dword? ==")
for t in (0xb93758,0xb9375c,0x793758):
    pat=struct.pack('<I',t); i=0; h=[]
    while True:
        j=d.find(pat,i)
        if j<0: break
        h.append(j); i=j+1
    print("   value %#010x : %d occurrence(s) %s"%(t,len(h),[hex(x) for x in h[:8]]))
print("\n== 4. .detour import-descriptor array exact extent ==")
raw=d[0x497000:0x497000+0x3000]
print("   f2 = %#x ; 16 live + 1 terminator = %d bytes ; end %#x ; section vsz %#x ; pad %d bytes"%(
    struct.unpack_from('<I',raw,8)[0], 17*20, 0x25c0+17*20, 0x2718, 0x2718-(0x25c0+17*20)))
print("   last descriptor (index 16, terminator):",[hex(x) for x in struct.unpack_from('<5I',raw,0x25c0+16*20)])
print("\n== 5. .detour tail bytes 0x2700..0x2718 ==")
print("   ",raw[0x2700:0x2718].hex())
print("\n== 6. does any code reference the preserved table .rdata 0x80f0e0 (f4) ? ==")
for t in (0x80f0e0,):
    pat=struct.pack('<I',t); i=0; h=[]
    while True:
        j=d.find(pat,i)
        if j<0: break
        h.append(j); i=j+1
    print("   %#010x exact dword occurrences: %d %s (the one at 0x497010 is the manifest field f4)"%(t,len(h),[hex(x) for x in h]))
