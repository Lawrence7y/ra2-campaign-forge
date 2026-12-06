import struct,pefile,json
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
TXT=[s for s in secs if s[0]=='.text'][0]
tbase,traw=TXT[1],TXT[3]
text=data[traw:traw+TXT[2]]
def B(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs):
            o=pr+(va-rva); return data[o:o+n]
def U(va): return struct.unpack('<I',B(va,4))[0]
# ---- (a) raw-byte decode of c7 05 / a3 writes inside [0x5b3ac0,0x5b3b06)
def decode_writes(lo,hi):
    out=[]
    blob=B(lo,hi-lo); i=0
    while i<len(blob)-9:
        if blob[i]==0xc7 and blob[i+1]==0x05:
            dst,imm=struct.unpack_from('<II',blob,i+2); out.append((lo+i,'c7 05',dst,imm)); i+=10; continue
        if blob[i]==0xa3:
            dst=struct.unpack_from('<I',blob,i+1)[0]; out.append((lo+i,'a3',dst,None)); i+=5; continue
        if blob[i] in (0x89,0x8b):  # mov r/m32,r32 / r32,r/m32 (modrm w/ disp32 abs happens only via 05 form)
            pass
        i+=1
    return out
print('== (a) ctor 0x5b3ac0 raw writes ==')
for s in decode_writes(0x5b3ac0,0x5b3b06): print('   %08x %-6s dst=%08x imm=%s'%(s[0],s[1],s[2],('0x%08x'%s[3]) if s[3] is not None else 'eax'))
print('== (a2) atexit handler 0x5b3b10 raw writes ==')
for s in decode_writes(0x5b3b10,0x5b3bfc): print('   %08x %-6s dst=%08x imm=%s'%(s[0],s[1],s[2],('0x%08x'%s[3]) if s[3] is not None else 'reg'))
print('== (b) e8/e9 caller counts (raw scan) ==')
tgt={0x5b40b0:0,0x5b4270:0,0x5b4310:0,0x5b47a0:0,0x5b3ac0:0,0x5b3b10:0,0x5b3aa0:0,0x5b2d00:0}
first={k:[] for k in tgt}
for i in range(len(text)-4):
    if text[i] in (0xe8,0xe9):
        rel=struct.unpack_from('<i',text,i+1)[0]; t=tbase+i+5+rel
        if t in tgt: tgt[t]+=1; first[t].append(tbase+i)
for k in sorted(tgt): print('   %08x callers=%d first=%s'%(k,tgt[k],['%08x'%x for x in first[k][:4]]))
print('== (c) 0xabf00c tree: node alloc + field writes (bytes 0x5b4190..0x5b41e0) ==')
blob=B(0x5b4190,0x60)
print('   ',blob.hex())
print('   has call 7c8e17 (malloc) :', b'\xe8' in blob, ' size imm 0x10:', b'\x6a\x10' in blob)
print('== (d) dtor identity 0x5b46e0 vs GenericList dtor 0x40e3e0 ==')
a=B(0x5b46e0,0x120); b=B(0x40e3e0,0x120)
n=0
while n<0x120 and a[n]==b[n]: n+=1
print('   identical prefix = %d (0x%x)'%(n,n))
print('   common lea offsets present in both:', '(8d 7f 04 lea edi+4)' if b'\x8d\x47\x04' in a[:n] else '-', '(8d 47 10)' if b'\x8d\x47\x10' in a[:n] else '-')
print('== (e) callers of List iterator entries that read 0xabefe0 ==')
print('   0x5b3e90/0x5b4350/0x5b4430 first-insn prefix (raw):',
      B(0x5b3e90,6).hex(), B(0x5b4350,7).hex(), B(0x5b4430,6).hex())
json.dump({'callers':{'%08x'%k:v for k,v in tgt.items()},
           'dtor_ident':n},open('_r263/m10_ruleD.json','w'),indent=1)
