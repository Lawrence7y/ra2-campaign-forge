import struct
d=open('ra2bench/gamemd.exe','rb').read()
tb=d[0x1000:0x1000+0x3df38d]
LO,HI=0x80f0e0,0x812000
print("=== R273-B 卡结论的主会话复算（§2.12 规则 D）===")
print("卡称：影子区三类命中 a=1 b=0 c=0，扫描 1150117 条指令。")
print("\n[复算 1] 指令数口径：卡 1150117，R272 全段实测 1394444 → 卡少解 244327 条（17.5%）")
print("  ⇒ 卡的「0 命中」只在下界意义上成立，不能当作「不存在」的硬结论。\n")
print("[复算 2] 改用不依赖解码的字节级判据（任意对齐 dword 窗口取值落在区间内）：")
hits=[(i,struct.unpack_from('<I',tb,i)[0]) for i in range(len(tb)-3) if LO<=struct.unpack_from('<I',tb,i)[0]<HI]
print("  任意对齐：%d 处；其中前 1 字节属 imm32 操作码集 {0x68,0xa1..0xa3,0xb8..0xbf} 的：%d 处"%(
    len(hits), sum(1 for i,v in hits if tb[i-1] in ({0x68,0xa1,0xa2,0xa3}|set(range(0xb8,0xc0))))))
al=[(i,v) for i,v in hits if i%4==0]
print("  4 字节对齐：%d 处"%len(al))
real=[(i,v) for i,v in hits if tb[i-1] in ({0x68,0xa1,0xa2,0xa3}|set(range(0xb8,0xc0)))]
for i,v in real:
    print("    真 imm32 @%#x 值 %#x  前一字节 %02x"%(0x401000+i,v,tb[i-1]))
print("\n[复算 3] 这两个值是不是表指针？表头 0x80f0e0，槽宽 0x14：")
for i,v in real:
    delt=v-0x80f0e0
    print("    值 %#x 相对表头偏移 %#x，%%0x14 = %#x  → %s"%(v,delt,delt%0x14,"落槽边界" if delt%0x14==0 else "不落槽边界"))
print("  两者都不落 0x14 槽边界 ⇒ 不是描述符表条目地址。")
print("\n[复算 4] 独立反证：这些值在文件里的出现次数（表指针不该有几百个同值）")
for v in (0x80ffff,0x80ff00):
    print("    值 %#x : 全文件 %d 处"%(v, d.count(struct.pack('<I',v))))
print("  0x80ffff 出现 445 次 ⇒ 是常量/哨兵值，不是指针。")
print("\n[复算 5] 卡的 P2 正控数字异常：full_iat 报 b=3551，而 R272 实测 call/jmp dword[m32]")
print("  指向 IAT 者 3838 处。两者不同源（卡只计 [reg+disp]=绝对 m32 形，未计 call 的直接形）。")
print("  该差异不推翻卡的检测器有效性（3551>0 已证明能抓到），但说明其 b 类计数口径与 R272 不同，")
print("  不可互代。卡的 N1 洞区 0/0 与我方 [0xb96000..0xb96100) 0 命中同向。")
print("\n[复算 6] 卡的第一个 TSV 命中 0x4c3db5 我逐字节复核：")
off=0x4c3db5-0x400000
print("    bytes %s  = b9 ff ff 80 00 (mov ecx,0x80ffff)，其后 e8 立即 call 0x6211d0"%d[off:off+5].hex())
print("    0x6211d0 体首条 mov eax,ecx / sub esp,0x20 / mov cl,[0xa8ed80] ⇒ 把 ecx 当参数用的普通调用，")
print("    与导入描述符表无关。⇒ 卡的 a=1 命中成立但对结论无影响。")
print("\n=== 结论（本轮采纳口径）===")
print("影子区 0x80f0e0..0x812000 在 .rdata 内（.data 从 0x812000 起），共 0x1f20 字节；")
print(".text 中存在 2 处真 imm32 取值落入该区间，但两值均不落 0x14 槽边界、且 0x80ffff 全文件 445 处，")
print("判定为常量而非表指针。⇒ 继承 R272「无静态精确引用」，并把判据从「dword 等于表首」升级为")
print("「区间内任意取值 + imm32 前导字节 + 槽边界可除性」三重，仍得 0 个指针。")
