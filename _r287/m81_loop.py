# R287：审计员补报的 0x6d05d1..0x6d05e2「25 槽遍历循环」主会话复算
import pefile, capstone, struct
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return None if t is None else t[3]+(va-t[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
def dw(va): return struct.unpack('<I',rd(va,4))[0]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str,ins.bytes.hex())); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
print('=== 0x6d05a0..0x6d0620 ===')
for a,s,m,o,b in dec(0x6d05a0,0x6d0620): print('  ',hex(a),m,o,b)
print()
P=F=0;L=[]
def chk(n,c,ex=''):
    global P,F
    if c: P+=1; L.append('PASS %s | %s'%(n,ex))
    else: F+=1; L.append('FAIL %s | %s'%(n,ex))
ins={x[0]:x for x in dec(0x6d05a0,0x6d0620)}
def has(a,mn,ops): return a in ins and ins[a][2]==mn and ins[a][3]==ops
chk('Z1 0x6d05d9 = 83c760 (add edi,0x60) 步长 0x60', has(0x6d05d9,'add','edi, 0x60'), ins.get(0x6d05d9,('',))[4] if 0x6d05d9 in ins else '')
chk('Z2 0x6d05dc = 81ff20cbb000 (cmp edi,0xb0cb20) 上界 = 槽数组末端', has(0x6d05dc,'cmp','edi, 0xb0cb20'), ins.get(0x6d05dc,('',))[4] if 0x6d05dc in ins else '')
chk('Z3 0x6d05e2 = 7ced (jl 0x6d05d1) 回边', has(0x6d05e2,'jl','0x6d05d1'), ins.get(0x6d05e2,('',))[4] if 0x6d05e2 in ins else '')
chk('Z4 0x6d05d6 = ff5234 (call [edx+0x34])', has(0x6d05d6,'call','dword ptr [edx + 0x34]'), ins.get(0x6d05d6,('',))[4] if 0x6d05d6 in ins else '')
chk('Z5 0x6d05e4 = 8b06 (mov eax,[esi])', has(0x6d05e4,'mov','eax, dword ptr [esi]'), ins.get(0x6d05e4,('',))[4] if 0x6d05e4 in ins else '')
print('\n'.join(L)); print('TOTAL PASS=%d FAIL=%d'%(P,F))
