import pefile,struct
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False)
o=pe.get_offset_from_rva(0x25d24-0x10001000+0x400)
# read the 5 pushes right before VirtualProtect calls in 0x10026000
b=d[pe.get_offset_from_rva(0x1002604f-0x10000000):pe.get_offset_from_rva(0x10026070-0x10000000)]
print('0x1002604f..:',b.hex(' '))
print()
print('memcpy 0x1002ae00 argument mapping:')
print('  entry: push edi; push esi; mov esi,[esp+0x10]; mov ecx,[esp+0x14]; mov edi,[esp+0xc]')
print('  => esi=arg2, ecx=arg3, edi=arg1  (memcpy(dst=arg1, src=arg2, n=arg3))')
print()
print('call site 0x10026099..0x100260a8 pushes: [rec+4], [rec+0x1c], [rec+0x10]')
print('  arg1=rec+0x10 (dst), arg2=rec+0x1c (src), arg3=rec+4 (n)')
print('  => memcpy(dst = rec->[0x10], src = rec+0x1c, n = rec->[4])')
print()
print('VirtualProtect site 0x10026055..0x10026063 pushes: [rec+0x10](lpAddress), [rec+4](dwSize), 0x40(flNewProtect), &old')
print('  => VirtualProtect(lpAddress = rec->[0x10], dwSize = rec->[4], PAGE_EXECUTE_READWRITE)')
