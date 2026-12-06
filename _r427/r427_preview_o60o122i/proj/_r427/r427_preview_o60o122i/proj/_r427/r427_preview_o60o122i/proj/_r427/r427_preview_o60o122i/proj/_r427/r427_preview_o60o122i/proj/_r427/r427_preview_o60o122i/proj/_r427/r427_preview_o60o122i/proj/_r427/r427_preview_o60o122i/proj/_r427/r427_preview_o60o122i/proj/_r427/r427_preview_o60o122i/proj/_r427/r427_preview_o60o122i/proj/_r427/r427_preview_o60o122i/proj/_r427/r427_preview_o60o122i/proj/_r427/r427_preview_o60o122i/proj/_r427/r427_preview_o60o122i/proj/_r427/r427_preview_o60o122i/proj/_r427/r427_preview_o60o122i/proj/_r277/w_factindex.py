# -*- coding: utf-8 -*-
"""R277: 升 FACT_INDEX V638 -> V639，F58 列 2 追加 R277 证据组、列 4 追加 limitations。"""
import csv, io, hashlib, os, sys
TIER = 'lead/next_re_20261117_r14'
src = TIER + '/R17_R131_FACTINDEX_V638/FACT_INDEX.tsv'
raw = open(src, 'rb').read()
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)
ck('F0 V638 sha', hashlib.sha256(raw).hexdigest() ==
   '6c67807d718b0f3b110d5ac04e99e19e13dff8426840af274740a955173b4db8',
   hashlib.sha256(raw).hexdigest()[:16])
ck('F0b CR=0', raw.count(b'\r') == 0)
rows = list(csv.reader(io.StringIO(raw.decode('utf-8')), delimiter='\t', quoting=csv.QUOTE_MINIMAL))
ck('F0c 63 行 5 列', len(rows) == 63 and all(len(r) == 5 for r in rows), (len(rows), {len(r) for r in rows}))
ADD = (
    "【R277 追加·0x727444 = ASCII 魔数 Dtr + NUL 定案（否证校验和与目标 RVA 两解）+ 记录头 0x678 三级拷贝 + 消费链可达链闭合 + disasm_lite skipdata 缺陷标定】"
    "(1) **0x727444 定案：ASCII Dtr + NUL 魔数，不是校验和也不是目标 RVA**（主会话自测，R276 遗留未定性项闭合）。"
    "字节直证：gamemd.exe fileoff 0x497004 = 44 74 72 00、game.exe fileoff 0x447004 同 4 字节；小端 0x00727444，ASCII 即 Dtr + 0。"
    "①**否证校验和**：两宿主 .detour 内容 sha256 不同（2541322b… vs e0b237de…；vsz 0x2718 vs 0x26c8；新导入表偏移 0x25c0 vs 0x2570）而该 dword 恒为 0x727444（正控：内容不同 = True；目标：tag 相同 = True）⇒ 内容不同而值恒定，除非碰撞否则不是内容摘要。"
    "②**否证目标 RVA**：该值在 gamemd / game.exe 的 .text 里 code-refs **0**、raw dword 出现 **1 次**（即自身）；「载荷拷进 .data 零填充尾的目标 RVA」这一 R276 候选与 ASCII 读法相比**无独立证据支撑**，降为巧合。"
    "③**消费侧直证**：xyr.dll 两处（VA 0x10025a80 / 0x10025cfa）、xwis.dll 两处（VA 0x10033c30 / 0x10033eaa）形如 81 79 04 44 74 72 00，即 cmp dword ptr [ecx+4], 0x727444 —— 把该值当**硬编码立即数**比较，内容校验和不可能被硬编码比较。"
    "④**反控（防「凡出现即魔数」）**：配置器.exe fileoff 0x326a1a 亦含这 4 字节，但所在指令是 ff 24 85 44 74 72 00 = jmp dword ptr [eax*4+0x727444]，是跳表基址 disp32，与 ASCII 无关 ⇒ 单纯统计 dword 出现次数不构成判据，必须读消费代码。"
    "ddraw.dll 的 .detourc / .detourd 是诱饵节名（该魔数 0 次、GUID 模板 1 次、无 .detour 串），不参与本结论。"
    "(2) **记录头布局由消费代码反推（xyr 0x10025c80）**：①长度门 0x10025cf2 83 38 40 即 cmp dword ptr [eax],0x40 配 0x10025cf5 jb，失败走 0x10025d03 push 0xbf + SetLastError；"
    "②魔数门 0x10025cfa cmp [ecx+4],0x727444 失败同走 0xbf；③条目区间 lo = rec + dword[rec+8]、hi = rec + dword[rec+0xc]（0x10025d24..0x10025d36），0x10025d42..0x10025d48 cmp/jae 0x10025f03，走完未命中则 push 6 + SetLastError(6)；"
    "④条目匹配 0x10025d5a 起先比 [eax+8] 与 [ecx]（16 字节 GUID 首 dword），再比 +0xc / +0xe 两个 word，再比 +0x10 起 8 字节逐字节；"
    "⑤步长 = **条目首 dword**（0x10025ef3 mov ecx,[ebp-0x1c] / add ecx,[eax]）；⑥命中后返回 **条目 + 0x18**（0x10025ee1 add edx,0x18，跳过 24 字节条目头）；"
    "⑦GUID 模板 xyr .rdata 0x1003f3c8（fileoff 0x3dfc8）= ffa3d72e39338d4a805cd498153fc28f + 16 字节填充 b95102eade5cb54198d02af4a26b0fee + ASCII .detour，xwis .rdata 0x10057478（fileoff 0x56278）**逐字节相同**（间距均 0x20）；两宿主内该 GUID16 出现 **0 次**（宿主按节名匹配，不用模板）⇒ 模板只在消费者侧。"
    "(3) **记录头 0x678 与三级拷贝（0x10026000 体逐字段）**：①条目总长门 0x1002600f cmp dword ptr [ecx],0x678 配 0x1002601c cmp eax,[ebp+0xc] / jbe（要求 0x678 <= arg2），失败 push 0xc1；"
    "②拷贝 1：VirtualProtect([rec+0x10], [rec+4], 0x40, &old)（0x10026053..0x10026085）后 memcpy(dst=[rec+0x10], src=rec+0x1c, n=[rec+4])（0x1002609d..0x100260a8）；"
    "③拷贝 2：VirtualProtect([rec+8], [rec+0x14], 0x40) 后 memcpy(dst=[rec+8], src=rec+0x5c, n=[rec+0x14])（0x100260ba..0x100260c5）；"
    "④拷贝 3（条件）：0x100260d0 cmp [eax+0x18],0 je 跳过，否则 VirtualProtect([rec+0x18], [rec+0xc], 0x40) + memcpy(dst=[rec+0x18], src=rec+0x664, n=[rec+0xc])（0x100260fe..0x1002610c）；"
    "⑤三段源偏移 0x1c / 0x5c / 0x664 全 < 0x678 且互不重叠 ⇒ 记录 = (u32 total=0x678, u32 len1, u32 len3, u32 len2, u32 va1, u32 va2, u32 va3, …, payload1@0x1c, payload2@0x5c, payload3@0x664)；"
    "⑥宿主 .detour 的 dword2 == dword3 == 0x25c0 ⇒ 条目区间空 ⇒ 消费侧在 0x10025f03 走 push 6 返回，**0x10026000 在本镜像上不可达**（正控：dword2 != dword3 的样本在 ra2bench 任何 PE 里不存在）。"
    "(4) **消费链入口静态可达链闭合（订正本会话一次误判）**：PE entry 0x1002aca5 → _DllMainCRTStartup 0x1002acc8 → **0x1002ad35 call 0x1000bb90**（reason==1 且首次返回值非 0 时 0x1002ad4d **重试一次**）→ user DllMain 0x1000bb90 → 0x10025fc0 驱动（循环 0x10025f7d 调 0x10025b30 找模块基址、push 0x1003f3c8 模板、call 0x10025f70）→ 0x10025f70 → 0x10025c80（记录读取）→ 0x10025ccd call 0x10025910（按节名 .detour 匹配节表）。"
    "触发点是 **DllMain(DLL_PROCESS_ATTACH)**。**自抓误判**：最初用 disasm_lite 分块扫出 0x1000bb90 的 call 有 0 处并据此主张静态不可达；子代理 #928 用 E8 rel32 字节法给出 0x1002ad35 / 0x1002ad4d，主会话字节级复算 2 处命中（反控目标 +1 / +0x10 / 0x10026010 各 0 处）⇒ **原主张作废**。"
    "(5) **自抓测量缺陷：disasm_lite 未开 skipdata 时扫描在首个坏字节处终止**（波及历史轮次的扫描覆盖面）。capstone disasm_lite 默认 skipdata=False，遇不可解码字节即终止该次迭代而非跳过。"
    "实测覆盖率：单次全段调用 gamemd 停在 0x46f5a0（**11.1%**）、XYR 停在 0x1000f678（**23.5%**）、xwis 停在 0x1002edd8（**53.6%**）；按 64KB 分块 gamemd 62 块中 **53 块截断**、字节覆盖 **82.8%**（3,360,178 / 4,060,045），XYR 4 块中 3 块截断、**81.5%**。"
    "修正：md.skipdata=True 后 gamemd **100%**（1,392,706 条，与 R275 报告数一致）、game.exe 100%（1,296,942）、XYR 100%（84,100）、xwis 100%（119,506）。"
    "**满覆盖下复查**：gamemd / game.exe 的 .text 对 0x793000 / 0x7955c0 / 0x727444 / 0x80f0e0 的 code-refs **全 0** ⇒ R273/R274 的「宿主不引用 .detour」**在满覆盖下依然成立**；但任何基于全段线性扫描 0 命中的**否定**结论（含 R275 的 4951/5724 装表站点计数、R272 的 6491/2521 读写站点计数）需按 skipdata 口径重跑才能确定是否偏低 —— 本轮只标定缺陷，不重算。"
)
LIM = (" R277 追加：①0x727444 的 ASCII 读法已由消费代码硬编码比较定案，但**写侧仍未证**（谁生成 .detour：配置器.exe 内该 4 字节属 jmp 跳表 disp32，不构成写侧证据；xyr/xwis 内各 2 处全是 cmp 读侧）；"
       "②记录头 0x678 的三段 payload 语义只由拷贝目标字段（[rec+0x10] / [rec+8] / [rec+0x18] 三个 VA）反推，三段各自的业务内容未解（0x1c 段与 0x5c 段长度字段分居 [rec+4] / [rec+0x14]，第三段长度在 [rec+0xc] 但字段序与长度序不同：len1/len3/len2 依次存放）；"
       "③消费链已在 xyr.dll 内静态闭合到 DllMain，但 xwis.dll 侧的对应链（0x10033ce0 的唯一 call 0x10034131）未逐层上溯到 DllMain；"
       "④disasm_lite skipdata 缺陷已标定并给出 100% 覆盖的新数，但**受影响的既有计数（R275 装表 4951/5724、R272 读写 6491/2521）尚未重算**，这些数字在重算前应视为下界；"
       "⑤审计 #928（hy4flash-free/exec，8 轮）对 6 条复核：C1/C2/C3/C5 成立、C4 部分成立（错误码 6 而非 0xc0，主会话复算属实并细化为 0xbf / 6 / 0xc0 三分支）、C6 **否证**主会话主张（已被采纳）；"
       "⑥「条目首 dword = 条目总长」只有单样本（xyr 的循环步进形态）支撑，无第二条独立证据线。")
out = []
for r in rows:
    if r[0] == 'F58':
        r = r[:]
        r[1] = r[1] + ADD
        r[4] = r[4] + LIM
    out.append(r)
buf = io.StringIO()
w = csv.writer(buf, delimiter='\t', quoting=csv.QUOTE_MINIMAL, lineterminator='\n')
for r in out:
    w.writerow(r)
newb = buf.getvalue().encode('utf-8')
ck('F1 CR=0', newb.count(b'\r') == 0)
ck('F2 字节数增加', len(newb) > len(raw), (len(raw), len(newb)))
d = TIER + '/R17_R131_FACTINDEX_V639'
os.makedirs(d, exist_ok=True)
tgt = d + '/FACT_INDEX.tsv'
ck('F3 目标不存在（独占）', not os.path.exists(tgt))
with open(tgt, 'xb') as f:
    f.write(newb)
chk = open(tgt, 'rb').read()
rows2 = list(csv.reader(io.StringIO(chk.decode('utf-8')), delimiter='\t', quoting=csv.QUOTE_MINIMAL))
ck('F4 回读 63 行 5 列', len(rows2) == 63 and all(len(r) == 5 for r in rows2))
ck('F5 除 F58 外逐单元格不变', all(rows[i] == rows2[i] for i in range(63) if rows[i][0] != 'F58'))
i0 = [r[0] for r in rows].index('F58'); i1 = [r[0] for r in rows2].index('F58')
ck('F6 F58 列 3/5 不变', rows2[i1][2] == rows[i0][2] and rows2[i1][3] == rows[i0][3])
ck('F7 F58 列 1 不变', rows2[i1][0] == 'F58')
print('[OK] V639 %d bytes sha %s' % (len(chk), hashlib.sha256(chk).hexdigest()))
if fails:
    sys.exit(1)
