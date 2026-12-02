import pefile,struct,math
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
T=0x8650bc
sec=[s for s in p.sections if base+s.VirtualAddress<=T<base+s.VirtualAddress+s.SizeOfRawData][0]
off=sec.PointerToRawData+(T-sec.VirtualAddress)
rawf=open('ra2bench/gamemd.exe','rb').read()
def u32(i): return struct.unpack('<I',rawf[off+i*4:off+i*4+4])[0]
print("before table:",[u32(i) for i in range(-6,0)])
print("first 6:",[u32(i) for i in range(0,6)])
print("last 3:",[u32(i) for i in range(16381,16384)])
print("after table:",[u32(i) for i in range(16384,16390)])
r=[u32(i) for i in range(16384)]
e1=max(abs((1+r[i]/2**23)-math.sqrt(1+i/8192)) for i in range(8192))
e2=max(abs((1+r[8192+j]/2**23)-math.sqrt(2*(1+j/8192))) for j in range(8192))
e3=max(abs((1+r[i]/2**23)-math.sqrt(1+i/8192)) for i in range(16384))
print("maxerr low=%.3e high(two-half)=%.3e single-formula-16384=%.3e"%(e1,e2,e3))
print("max index used by code = 0xFFFFFF>>10 = %d ; entries needed=%d"%(0xFFFFFF>>10,(0xFFFFFF>>10)+1))
print("value at idx16383 = %.9f (2.0?) ; idx8192 = %.9f (sqrt2=1.414213562)"%(1+r[16383]/2**23,1+r[8192]/2**23))
print("count of entries: contiguous span starting exactly at %08x -> %d dwords to end-of-run"%(T,16384))
