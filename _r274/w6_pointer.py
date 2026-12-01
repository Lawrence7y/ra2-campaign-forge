import hashlib, re, time, os
p = 'lead/next_re_20261117_r14/FACT_INDEX_CURRENT.md'
old = open(p, 'rb').read()
assert hashlib.sha256(old).hexdigest() == '69f6514816f1fbafe343f5edf629024e23d5b962675ab8d47b1790b711a37eaf'
assert old.count(b'\r') == 0
bak = 'R17_LEAD_BASELINE/FACT_INDEX_CURRENT.md.before_r274_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f: f.write(old)
t = old.decode('utf-8')
t = t.replace('R17_R131_FACTINDEX_V635', 'R17_R131_FACTINDEX_V636')
t = t.replace('ab4f8ab8440d6c762bc6b1f085db85fb0b0c2aa58fd7986edc8f2fe72a02cc82',
              '2daa0435c6a4fb83a43a11a121ff1f60b4ed9f22404e5342b727bdd53f06d9f5')
t = t.replace('| 字节数 | 464939 |', '| 字节数 | 469653 |')
t = t.replace('| 行数 | 63（1 表头 + 62 数据行） |', '| 行数 | 63（1 表头 + 62 数据行） |')
# 声明轮次 行：在开头插入 R274
marker = '| 声明轮次 | R273（V635（F61 追加 R273 组'
assert marker in t
t = t.replace(marker, '| 声明轮次 | R274（V636（F61 追加 R274 组 ⑲..㉔：.detour 读侧在 xyr.dll / xwis.dll 内——DllMain reason==1 → 0x1000bb90 → 0x10025fc0(push key 0x1003f3c8) → 0x10025f70 循环(0x10025b30 VirtualQuery 枚举 + 0x10025c80 记录校验) → 0x10025c80 内部经 0x10025910 按节名 0x1003f3e8=.detour 定位节(节表=pe+[pe+0x14]+0x18、0x28 步长、0x1002b680 strcmp) → 记录 cursor=base+[rec+8]/end=base+[rec+0xc]/stride=[cursor]/16 字节 key → 0x10026000 补丁器(VirtualProtect PAGE_EXECUTE_READWRITE + 三块 memcpy)；两宿主记录列表为空(gamemd [8]=[0xc]=0x25c0、game 0x2570)故循环 0 次、SetLastError(6) 返回 0，据此订正 R273 结论 H；xyr 与 xwis 以 Dtr 比较为中心的 108 字节全等；16 字节 key 在 268 文件中命中 4 个(含 ddraw)故不专属；订正 R273 的命中口径——[0xb93000,0xb95718) 在 .text 逐字节命中 59 处 59/59 均为 mov ecx,imm32(b9) 前 2 字节窗口、13 个对齐命中 13/13 由同一 b9 规则解释；XYR 的 12 个宿主范围操作数全不在 .reloc 表内且 BFS 仅 0x1000ba40 可达(helper 分派器)故静态不可证改写宿主 .text）；历史：R273（V635（F61 追加 R273 组')
rb = t.encode('utf-8')
open(p, 'wb').write(rb)
bk = open(p, 'rb').read()
print('BAK', bak); print('CR', bk.count(b'\r'), 'LF', bk.count(b'\n'), 'bytes', len(bk))
assert bk.count(b'\r') == 0
print('sha', hashlib.sha256(bk).hexdigest())
