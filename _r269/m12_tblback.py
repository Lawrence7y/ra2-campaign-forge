import pefile,struct
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
IB=pe.OPTIONAL_HEADER.ImageBase
d=open('ra2bench/gamemd.exe','rb').read()
print("sections:")
for s in pe.sections:
    n=s.Name.rstrip(b'\0').decode('latin1')
    print("  %-10s VA %#010x VS %#08x raw %#08x RS %#08x  raw_end_va %#010x"%(
      n,IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,
      IB+s.VirtualAddress+s.SizeOfRawData))
def back(va):
    for s in pe.sections:
        sva=IB+s.VirtualAddress; vs=s.Misc_VirtualSize; rp=s.PointerToRawData; rs=s.SizeOfRawData
        if sva<=va<sva+vs:
            off=va-sva
            return (s.Name.rstrip(b'\0').decode('latin1'), off<rs, (rp+off) if off<rs else None)
    return None
print("\nfile-backing for the tables and constants used by the cluster:")
for va in (0x85d0a4,0x859094,0x7e8970,0x7e8978,0x7e2ac8,0x7e2820,0x7e1710,0x7e1770,0x87f538):
    print("  %#010x -> %s"%(va,back(va)))
print("\n*** 0x85d0a4 sits in .data? VS of .rdata ends at %#x ; .data starts %#x ***"%(
   [IB+s.VirtualAddress+s.Misc_VirtualSize for s in pe.sections if s.Name.startswith(b'.rdata')][0],
   [IB+s.VirtualAddress for s in pe.sections if s.Name.startswith(b'.data')][0]))
