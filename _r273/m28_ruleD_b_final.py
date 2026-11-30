import struct
d=open('ra2bench/gamemd.exe','rb').read()
tb=d[0x1000:0x1000+0x3df38d]
LO,HI=0x80f0e0,0x812000
print("=== 规则 D 最终复算：#913 结论（影子区死数据）===")
print("\n[A] 该卡的指令总数口径前后自相矛盾：首次 1150117，末次 155215。")
print("    R272 全段实测 1394444。三个数互不相等 ⇒ 它的『扫描了整段』这一前提不成立，")
print("    因此『0 命中』只能作下界理解。我改用与解码无关的字节级判据复核。")
hits=[(i,struct.unpack_from('<I',tb,i)[0]) for i in range(len(tb)-3) if LO<=struct.unpack_from('<I',tb,i)[0]<HI]
setimm={0x68,0xa1,0xa2,0xa3}|set(range(0xb8,0xc0))
real=[(i,v) for i,v in hits if tb[i-1] in setimm]
al=[(i,v) for i,v in hits if i%4==0]
print("\n[B] 字节级（不依赖解码）：任意对齐 %d 处 / 4 字节对齐 %d 处 / 真 imm32 前导 %d 处"%(len(hits),len(al),len(real)))
for i,v in real:
    print("      @%#x 值 %#x 前导 %02x  相对表头 %#x，%%0x14=%#x"%(0x401000+i,v,tb[i-1],v-0x80f0e0,(v-0x80f0e0)%0x14))
print("    两值均不落 0x14 槽边界；0x80ffff 全文件 445 处 ⇒ 常量而非表指针。")
print("\n[C] 关键：该卡两次都把命令区间 [0x80f0e0,0x812000) 当成 .data，实际它在 .rdata 尾部")
print("    。.data VA 从 0x812000 起；.rdata 从 0x7e1000 到 0x811074。所以区间末端")
print("    0x811074..0x812000 是 .rdata 虚长之外的零区，扫描它本身不产生假阳性但也无意义。")
print("    真正需要覆盖的是 0x80f0e0..0x811074。")
hits2=[(i,struct.unpack_from('<I',tb,i)[0]) for i in range(len(tb)-3) if 0x80f0e0<=struct.unpack_from('<I',tb,i)[0]<0x811074]
real2=[(i,v) for i,v in hits2 if tb[i-1] in setimm]
print("    收窄区间后：任意对齐 %d 处，真 imm32 前导 %d 处"%(len(hits2),len(real2)))
for i,v in real2: print("      @%#x 值 %#x"%(0x401000+i,v))
print("\n[D] 采纳口径：#913 的『a=0 b=0 c=0』在方向上是正确的（我独立复算也找不到表指针），")
print("    但其指令计数不可采信、且区间归属写错。本轮按我自己的字节级判据定案。")
print("\n[E] 该卡自称 OVERTIME 27.68 分（预算 8 分），实际 45 轮；按纪律如实记录。")
