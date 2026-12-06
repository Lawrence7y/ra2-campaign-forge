# z_consolidate.py -- R277 主结果：一次输出全部数字 + 正反控
import struct, hashlib, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
TAG=0x727444; GUID=bytes.fromhex('ffa3d72e39338d4a805cd498153fc28f')

def pe_meta(p):
    pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    secs={s.Name.rstrip(b'\0').decode('latin1'):s for s in pe.sections}
    return pe,d,ib,secs

def sec_bytes(p,name):
    pe,d,ib,secs=pe_meta(p); s=secs[name]
    return d[s.PointerToRawData:s.PointerToRawData+s.Misc_VirtualSize], s, ib

print("="*78); print("[1] 魔数 vs 校验和：内容不同但值相同（决定性判据）")
rows=[]
for p in ("ra2bench/gamemd.exe","ra2bench/game.exe"):
    blob,s,ib=sec_bytes(p,'.detour')
    hdr=struct.unpack_from('<16I',blob,0)
    h=hashlib.sha256(blob).hexdigest()
    rows.append((p,len(blob),h,hdr[1],hdr[0],hdr[2],hdr[3]))
    print("  %-20s vsz=%4d sha256=%s tag=%08x hlen=%#x span=[%#x,%#x)"%(p,len(blob),h[:16],hdr[1],hdr[0],hdr[2],hdr[3]))
    print("      [+4] 原始 4 字节 = %s ; ASCII = %r"%(blob[4:8].hex(), blob[4:8]))
a,b=rows[0],rows[1]
print("  正控：两宿主 .detour 内容 sha256 不同 = %s"%(a[2]!=b[2]))
print("  目标：两宿主 tag 相同 = %s 且都等于 0x%x"%(a[3]==b[3],TAG))
print("  推论：内容不同而 tag 恒定 ⇒ tag 不是内容校验和（除非碰撞）")

print("\n"+"="*78); print("[2] 消费者把 tag 当硬编码立即数比较（两 DLL 各 2 处）")
for p in ("ra2bench/XYR.dll","ra2bench/xwis.dll"):
    pe,d,ib,secs=pe_meta(p)
    occ=[i for i in range(len(d)-3) if d[i:i+4]==struct.pack('<I',TAG)]
    print("  %s : %d 处"%(p,len(occ)))
    for o in occ:
        # find the cmp opcode start (81 /7 with disp8)
        for k in range(2,10):
            c=o-k
            if d[c]==0x81 and 0x78<=d[c+1]<=0x7f:
                tgt=None
                for s in pe.sections:
                    bv=ib+s.VirtualAddress
                    if s.PointerToRawData<=c<s.PointerToRawData+s.SizeOfRawData:
                        tgt=bv+(c-s.PointerToRawData)
                ins=next(md.disasm(d[c:c+12],tgt))
                print("     file %06x VA %08x  bytes=%s  %s %s"%(c,tgt,d[c:c+6].hex(),ins.mnemonic,ins.op_str))
                break
import struct as _s
print("\n"+"="*78); print("[3] 头部长度门（[rec] >= 0x40 才继续）")
pe,d,ib,secs=pe_meta("ra2bench/XYR.dll")
def vao(pe,d,ib,va):
    for s in pe.sections:
        bv=ib+s.VirtualAddress
        if bv<=va<bv+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-bv)
o=vao(pe,d,ib,0x10025cf2)
print("  xyr 0x10025cf2 起 16 字节 = %s"%d[o:o+16].hex())
for i in list(md.disasm(d[o:o+24],0x10025cf2))[:6]:
    print("     %08x: %-7s %s   [%s]"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))

print("\n"+"="*78); print("[4] GUID 模板 + '.detour' 名字串：两 DLL 各一份，字节相同")
for p in ("ra2bench/XYR.dll","ra2bench/xwis.dll"):
    pe,d,ib,secs=pe_meta(p)
    gi=[i for i in range(len(d)) if d.startswith(GUID,i)]
    si=[i for i in range(len(d)) if d.startswith(b'.detour\0',i)]
    print("  %-20s GUID@%s  '.detour'@%s  间距=%s"%(p,[hex(x) for x in gi],[hex(x) for x in si],
          [hex(s-g) for g,s in zip(gi,si)]))
    for g in gi:
        blk=d[g:g+0x28]
        print("     模板 0x28 字节 = %s"%blk.hex())
        print("     布局: +0x00 GUID16 / +0x10 pad16 / +0x20 name %r"%blk[32:40])
print("  正控：两 DLL 的 GUID 16 字节相同 = %s"%(
    open("ra2bench/XYR.dll",'rb').read().count(GUID)==1 and open("ra2bench/xwis.dll",'rb').read().count(GUID)==1))
for p in ("ra2bench/gamemd.exe","ra2bench/game.exe"):
    b=open(p,'rb').read()
    print("  反控：%s 内 GUID16 出现 %d 次（宿主不用该模板，按节名匹配）"%(p,b.count(GUID)))

print("\n"+"="*78); print("[5] 消费链入口静态可达性（xyr 0x1000bb90）")
pe,d,ib,secs=pe_meta("ra2bench/XYR.dll")
t=secs['.text']; lo,hi=t.PointerToRawData,t.PointerToRawData+min(t.Misc_VirtualSize,t.SizeOfRawData)
def scancall(tgts):
    hit={k:[] for k in tgts}
    for off in range(lo,hi,0x10000):
        base=ib+t.VirtualAddress+(off-t.PointerToRawData)
        for a,sz,mn,ops in md.disasm_lite(d[off:min(off+0x10000,hi)],base):
            for k in tgts:
                if '%08x'%k in ops: hit[k].append((a,mn,ops))
    return hit
tg=[0x1000bb90,0x10025fc0,0x10025c80,0x10025910,0x10025b30,0x100253e0,0x10026000]
h=scancall(tg)
for k in tg:
    print("   call/ref %08x = %d %s"%(k,len(h[k]),[(hex(a),m,o) for a,m,o in h[k][:4]]))
for k in tg:
    print("   dword-constant %08x anywhere in file = %d"%(k,sum(1 for i in range(len(d)-3) if d[i:i+4]==struct.pack('<I',k))))
print("  xyr exports / entry:",hex(ib+pe.OPTIONAL_HEADER.AddressOfEntryPoint),
      [(e.ordinal,e.name,hex(ib+e.address)) for e in pe.DIRECTORY_ENTRY_EXPORT.symbols] if hasattr(pe,'DIRECTORY_ENTRY_EXPORT') else None)
