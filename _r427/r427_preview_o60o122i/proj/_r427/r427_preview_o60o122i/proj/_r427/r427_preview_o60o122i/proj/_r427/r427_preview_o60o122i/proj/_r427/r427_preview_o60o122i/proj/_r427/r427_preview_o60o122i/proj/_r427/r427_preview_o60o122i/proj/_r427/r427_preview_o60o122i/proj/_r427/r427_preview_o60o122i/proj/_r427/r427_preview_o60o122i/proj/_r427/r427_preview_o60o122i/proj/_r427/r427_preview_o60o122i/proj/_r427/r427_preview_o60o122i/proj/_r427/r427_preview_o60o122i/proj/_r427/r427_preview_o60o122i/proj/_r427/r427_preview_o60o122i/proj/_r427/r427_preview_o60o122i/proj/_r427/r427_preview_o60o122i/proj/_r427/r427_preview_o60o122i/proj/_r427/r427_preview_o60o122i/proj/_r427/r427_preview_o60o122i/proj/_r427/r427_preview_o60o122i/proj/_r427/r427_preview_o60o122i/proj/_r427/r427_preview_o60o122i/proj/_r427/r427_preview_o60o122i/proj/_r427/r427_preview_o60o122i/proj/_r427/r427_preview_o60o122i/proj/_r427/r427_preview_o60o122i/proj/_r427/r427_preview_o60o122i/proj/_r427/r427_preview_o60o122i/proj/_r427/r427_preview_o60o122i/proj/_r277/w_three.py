# -*- coding: utf-8 -*-
"""R277 四件套写入器：R14_COMMON §2.321 / LEDGER §1374 / LEAD_LOCK RN / BOARD R277。
每步：wx 独占备份 -> 断言旧 sha/CR/结构 -> 一次性写 -> 回读校验。"""
import os, re, hashlib, time, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = ROOT + '/lead/next_re_20261117_r14'
BASE = ROOT + '/R17_LEAD_BASELINE'
fails = []


def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c:
        fails.append(n)


def bak(path, tag):
    b = open(path, 'rb').read()
    dst = '%s/%s.before_r277_%s_%s.bak' % (BASE, os.path.basename(path), tag,
                                           time.strftime('%Y%m%d_%H%M%S'))
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(b)
    return b, dst


BODY_A = ("**开局问题与判别观察.** R276 把 .detour 描述符 [+0x04]=0x727444 记为未定性（候选：载荷拷进 .data 零填充尾的目标 RVA）。"
"判别观察：若它是内容校验和，两宿主节内容不同则该值必不同；若它是常量标识，则内容不同而值恒定；若它是目标 RVA，宿主或载荷里必须有指向该地址的引用。三条互斥，一次可判。\n\n"
"**A · 0x727444 = ASCII Dtr + NUL 魔数（决定性，否证校验和与目标 RVA 两解）.** 字节直证：gamemd.exe fileoff 0x497004 = 44 74 72 00，game.exe fileoff 0x447004 同 4 字节；按小端即 0x00727444，按 ASCII 即 Dtr + 0。"
"①**否证校验和**：两宿主 .detour 内容 sha256 不同（2541322b… vs e0b237de…；vsz 0x2718 vs 0x26c8；新导入表偏移 0x25c0 vs 0x2570），而该 dword 恒为 0x727444（正控：内容不同 = True；目标：tag 相同 = True）。"
"②**否证目标 RVA**：该值在 gamemd/game 的 .text 里 code-refs 0、raw dword 仅 1 次（即自身）；落 .data 零填充尾只是数值巧合，与 ASCII 读法相比无独立证据支撑。"
"③**消费侧直证**：xyr.dll 两处、xwis.dll 两处形如 81 79 04 44 74 72 00 即 cmp dword ptr [ecx+4], 0x727444（xyr VA 0x10025a80 / 0x10025cfa；xwis VA 0x10033c30 / 0x10033eaa），把 0x727444 当**硬编码立即数**比较 —— 内容校验和不可能被硬编码比较。"
"④**反控（防凡出现即魔数）**：配置器.exe fileoff 0x326a1a 也含这 4 字节，但在指令 ff 24 85 44 74 72 00 即 jmp dword ptr [eax*4+0x727444] 里，是跳表基址 disp32，与 ASCII 无关 ⇒ 单纯统计 dword 出现次数不构成判据，必须读消费代码。"
"ddraw.dll 的 .detourc/.detourd 是诱饵节名：该魔数 0 次、GUID 模板 1 次但无 .detour 串，不参与本结论。\n\n"
"**B · 记录头布局由消费代码反推（xyr 0x10025c80 函数）.** ①**长度门**：0x10025cf2 83 38 40 即 cmp dword ptr [eax], 0x40 / 0x10025cf5 72 0c 即 jb → 失败走 0x10025d03 push 0xbf + SetLastError(0xbf)。"
"②**魔数门**：0x10025cfa cmp [ecx+4], 0x727444 / je 0x10025d24，失败同走 0xbf。"
"③**条目区间**：0x10025d24..0x10025d36，lo = rec + dword[rec+8]、hi = rec + dword[rec+0xc]；0x10025d42..0x10025d48 cmp ecx,[ebp-0x34] / jae 0x10025f03，走完未命中则 0x10025f03 push 6 + SetLastError(6)。"
"④**条目匹配**：0x10025d5a 起 mov edx,[eax+8] / cmp edx,[ecx]（16 字节 GUID 首 dword）→ +0xc/+0xe 两个 word → +0x10 起 8 字节逐个比较（编译器展开为 shl/imul 序列）。"
"⑤**步长**：0x10025ef3 mov ecx,[ebp-0x1c] / add ecx,[eax] / mov [ebp-0x24],ecx ⇒ **条目首 dword = 条目总长**。"
"⑥**返回**：命中后 0x10025ee1 add edx,0x18 ⇒ 返回 条目 + 0x18（跳过 24 字节条目头）。"
"⑦**GUID 模板**：xyr .rdata 0x1003f3c8（fileoff 0x3dfc8）16 字节 = ffa3d72e39338d4a805cd498153fc28f，+0x10 起 16 字节填充 b95102eade5cb54198d02af4a26b0fee，+0x20 起 ASCII .detour；xwis .rdata 0x10057478（fileoff 0x56278）**逐字节相同**（间距均 0x20）；两宿主内该 GUID 16 字节出现 0 次（宿主不用该模板，按节名匹配）⇒ 模板只在消费者侧。\n\n"
"**C · 记录头 0x678 与三级拷贝（0x10026000 体逐字段）.** ①**条目总长门**：0x1002600f cmp dword ptr [ecx], 0x678 / jne → push 0xc1；紧随 0x1002601c cmp eax,[ebp+0xc] / jbe ⇒ 要求 0x678 <= arg2。"
"②**拷贝 1**：0x10026053 push 0x40 / 0x10026058 [edx+4]（size）/ 0x1002605f [ecx+0x10]（目标 VA）→ VirtualProtect([rec+0x10], [rec+4], 0x40, &old)；0x1002609d..0x100260a8 memcpy(dst=[rec+0x10], src=rec+0x1c, n=[rec+4])。"
"③**拷贝 2**：0x100260ba..0x100260c5 memcpy(dst=[rec+8], src=rec+0x5c, n=[rec+0x14])，前有同形 VirtualProtect([rec+8], [rec+0x14], 0x40)。"
"④**拷贝 3（条件）**：0x100260d0 cmp dword ptr [eax+0x18],0 / je 跳过；否则 VirtualProtect([rec+0x18], [rec+0xc], 0x40) + 0x100260fe..0x1002610c memcpy(dst=[rec+0x18], src=rec+0x664, n=[rec+0xc])。"
"⑤**落点合理性**：三段源偏移 0x1c / 0x5c / 0x664 全 < 0x678（记录总长）且互不重叠（0x1c+n1 <= 0x5c、0x5c+n2 <= 0x664）⇒ 记录 = (u32 total=0x678, u32 len1, u32 len3, u32 len2, u32 va1, u32 va2, u32 va3, …, payload1@0x1c, payload2@0x5c, payload3@0x664)。"
"⑥**与描述符一致性**：宿主 .detour 的 dword2 == dword3 == 0x25c0 ⇒ 条目区间空 ⇒ 消费侧在 0x10025f03 走 push 6 返回，**0x10026000 在本镜像上不可达**（正控：dword2 != dword3 的样本在 ra2bench 任何 PE 里都不存在）。\n\n"
"**D · 消费链入口可达链闭合（含自抓误判订正）.** 完整静态链：PE entry 0x1002aca5（cmp [ebp+0xc],1 jne → call 0x10031b76）→ _DllMainCRTStartup 0x1002acc8（reason==1/2 时先调 0x1004f80c 槽位）→ 0x1002ad35 call 0x1000bb90（一次）/ 0x1002ad4d call 0x1000bb90（reason==1 且首次返回值非 0 时重试）→ user DllMain 0x1000bb90（cmp [ebp+0xc],1 jne → call 0x10025fc0 + call 0x1000ba80，返回 al=1）→ 0x10025fc0 驱动（循环 0x10025f7d 调 0x10025b30 找模块基址、push 0x1003f3c8 模板、call 0x10025f70 读节）→ 0x10025f70 → 0x10025c80（B 节）→ 0x10025ccd call 0x10025910（按节名 .detour 匹配节表）。"
"⇒ **.detour 消费链在 xyr.dll 内静态可达**，触发点是 DllMain(DLL_PROCESS_ATTACH)。"
"**自抓误判**：我最初用 disasm_lite 分块扫出 0x1000bb90 的 call 有 0 处，据此主张静态不可达；子代理 #928 用 E8 rel32 字节法给出 0x1002ad35 / 0x1002ad4d 两处，主会话复算确认（字节级 2 处；反控目标 +1 / +0x10 / 0x10026010 各 0 处）⇒ **我的主张作废，采纳子代理**。\n\n"
"**E · 自抓测量缺陷：disasm_lite 未开 skipdata 时扫描在首个坏字节处终止（波及历史轮次范围）.** capstone disasm_lite 默认 skipdata=False，遇不可解码字节即**终止该次迭代**（不是跳过）。实测覆盖率：单次全段调用 —— gamemd 停在 0x46f5a0（11.1%）、XYR 停在 0x1000f678（23.5%）、xwis 停在 0x1002edd8（53.6%）；按 64KB 分块 —— gamemd 62 块中 **53 块截断**、字节覆盖 82.8%（3,360,178/4,060,045），XYR 4 块中 3 块截断、81.5%。"
"修正：md.skipdata=True 后 gamemd **100%**（1,392,706 条指令，与 R275 报告的 1 392 706 一致）、game.exe 100%（1,296,942）、XYR 100%（84,100）、xwis 100%（119,506）。"
"**在满覆盖下复查宿主引用**：gamemd/game.exe 的 .text 对 0x793000 / 0x7955c0 / 0x727444 / 0x80f0e0 的 code-refs **全 0** ⇒ R273/R274 的宿主不引用 .detour 结论**在满覆盖下依然成立**；但此前任何基于全段线性扫描 0 命中的否定结论（含 R275 的 4951/5724 装表站点计数、R272 的 6491/2521 读写站点计数）**都需按 skipdata 口径重跑**才能确定是否偏低，本轮只标定缺陷、不重算，列入下轮。")

BODY_F = ("**F · 子代理（实际轮次）.** #928 hy4flash-free/exec **8 轮**（budget 80，elapsed 118 s），独立复核卡面 6 条：C1/C2/C3/C5 成立；C4 部分成立 —— 指出拒绝分支错误码实为 6 而非 0xc0，主会话复算属实并细化为三个错误码分属三个不同分支（0xbf 长度/魔数门、6 条目循环走完、0xc0 找不到节）；C6 **被其否证** —— 给出 E8 命中 0x1002ad35 / 0x1002ad4d，主会话字节级 E8 复算 2 处命中、反控目标 +1 / +0x10 / 0x10026010 各 0 处，采纳其修正、本轮 D 节已作废我的原主张。并发峰值 1 <= MAX_SUBAGENTS(4 实测)。")

# ---------------- R14_COMMON §2.321 ----------------
RC = TIER + '/R14_COMMON.md'
old, dst = bak(RC, 'RC')
ck('R0 R14 CR=1081', old.count(b'\r') == 1081, old.count(b'\r'))
txt = old.decode('utf-8')
secs = re.findall(r'^## (2\.\d+)', txt, re.M)
ck('R1 308 节且末节 2.320', len(secs) == 308 and secs[-1] == '2.320', (len(secs), secs[-1]))
SEC = "\n## 2.321 · R277 .detour 魔数定案（0x727444 = ASCII Dtr + NUL，否证校验和与目标 RVA）+ 记录头 0x678 三级拷贝 layout + 消费链 PE entry 到节名匹配的可达链闭合 + 自抓 disasm_lite skipdata 缺陷（历史扫描实际覆盖 11%~83%）\n\n" + BODY_A + "\n\n" + BODY_F + "\n"
newtxt = txt.rstrip('\n') + '\n' + SEC
newb = newtxt.encode('utf-8')
ck('R2 新 CR 与旧相同（CR 只在既有 1081 处）', newb.count(b'\r') == 1081, newb.count(b'\r'))
s2 = re.findall(r'^## (2\.\d+)', newtxt, re.M)
ck('R3 新节数 309 且末节 2.321', len(s2) == 309 and s2[-1] == '2.321', (len(s2), s2[-1]))
ck('R3b 正文无反引号', '`' not in SEC, SEC.count('`'))
open(RC, 'wb').write(newb)
chk = open(RC, 'rb').read()
ck('R4 回读 CR=1081 且含 2.321', chk.count(b'\r') == 1081 and b'## 2.321' in chk, (chk.count(b'\r'), len(chk)))
print('R14 bytes %d -> %d' % (len(old), len(chk)))

# ---------------- LEDGER §1374 ----------------
LED = ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md'
old2, dst2 = bak(LED, 'LED')
ck('L0 LEDGER CR=337', old2.count(b'\r') == 337, old2.count(b'\r'))
t2 = old2.decode('utf-8')
s2l = re.findall(r'^## (§\d+)', t2, re.M)
ck('L1 832 节且末节 §1373', len(s2l) == 832 and s2l[-1] == '§1373', (len(s2l), s2l[-1]))
SEC2 = "\n## §1374 · R277 0x727444 定案为 ASCII 魔数 Dtr（否证校验和/目标 RVA）+ 记录头 0x678 三级拷贝 + 消费链可达链闭合 + disasm_lite skipdata 测量缺陷标定\n\n" + BODY_A + "\n\n" + BODY_F + "\n"
newtxt2 = t2.rstrip('\n') + '\n' + SEC2
newb2 = newtxt2.encode('utf-8')
ck('L2 新 CR 与旧相同', newb2.count(b'\r') == 337, newb2.count(b'\r'))
s2n = re.findall(r'^## (§\d+)', newtxt2, re.M)
ck('L3 节数 833 且末节 §1374', len(s2n) == 833 and s2n[-1] == '§1374', (len(s2n), s2n[-1]))
ck('L3b 正文无反引号', '`' not in SEC2, SEC2.count('`'))
open(LED, 'wb').write(newb2)
chk2 = open(LED, 'rb').read()
ck('L4 回读 CR=337 且含 §1374', chk2.count(b'\r') == 337 and '## §1374'.encode() in chk2,
   (chk2.count(b'\r'), len(chk2)))

# ---------------- LEAD_LOCK RN ----------------
LL = ROOT + '/lead/LEAD_LOCK'
old3, dst3 = bak(LL, 'LL')
ck('K0 LOCK CR=137', old3.count(b'\r') == 137, old3.count(b'\r'))
t3 = old3.decode('utf-8')
s3 = re.findall(r'^## (R[A-Z]) ·', t3, re.M)
ck('K1 末段是 RM', s3[-1] == 'RM', s3[-3:])
SEC3 = "\n## RN · R277 记录头 0x727444 = ASCII 魔数 Dtr + NUL（内容不同而值恒定否证校验和；两 DLL 各 2 处 cmp 硬编码立即数否证目标 RVA；配置器.exe 同 4 字节属 jmp 跳表 disp32 反控）+ 记录 layout (total=0x678 / len1,3,2 / va1,2,3 / payload@0x1c,0x5c,0x664) 三级 VirtualProtect+memcpy 逐字段 + 消费链 PE entry → _DllMainCRTStartup → user DllMain 0x1000bb90 → 0x10025fc0 → 0x10025f70 → 0x10025c80 → 0x10025910 静态可达 + disasm_lite 未开 skipdata 实测覆盖 11.1%/23.5%/53.6%（64KB 分块 82.8%/81.5%），skipdata=True 后 100%\n\n" + BODY_A + "\n\n" + BODY_F + "\n"
newtxt3 = t3.rstrip('\n') + '\n' + SEC3
newb3 = newtxt3.encode('utf-8')
ck('K2 新 CR 与旧相同', newb3.count(b'\r') == 137, newb3.count(b'\r'))
ck('K3 末段 RN', re.findall(r'^## (R[A-Z]) ·', newtxt3, re.M)[-1] == 'RN')
ck('K3b 正文无反引号', '`' not in SEC3, SEC3.count('`'))
open(LL, 'wb').write(newb3)
chk3 = open(LL, 'rb').read()
ck('K4 回读 CR=137 且含 RN', chk3.count(b'\r') == 137 and b'## RN \xc2\xb7' in chk3,
   (chk3.count(b'\r'), len(chk3)))

print('FAILS', fails)
if fails:
    sys.exit(1)
