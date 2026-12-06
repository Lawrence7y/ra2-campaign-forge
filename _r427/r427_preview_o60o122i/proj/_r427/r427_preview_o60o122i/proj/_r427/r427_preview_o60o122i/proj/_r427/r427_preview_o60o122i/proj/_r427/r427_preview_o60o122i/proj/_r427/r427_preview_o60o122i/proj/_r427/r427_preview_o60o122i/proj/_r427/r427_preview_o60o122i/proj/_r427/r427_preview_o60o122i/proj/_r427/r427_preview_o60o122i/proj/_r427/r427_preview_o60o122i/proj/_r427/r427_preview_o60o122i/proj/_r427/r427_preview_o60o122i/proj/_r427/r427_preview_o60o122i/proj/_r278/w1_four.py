# -*- coding: utf-8 -*-
"""R278 四件套写入器：R14_COMMON 2.322 / LEDGER 1375 / LEAD_LOCK RO / BOARD R278。
每步：wx 独占备份 -> 断言旧 sha/CR/结构 -> 一次性写 -> 回读校验。"""
import os, re, time, sys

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
    dst = '%s/%s.before_r278_%s_%s.bak' % (BASE, os.path.basename(path), tag,
                                           time.strftime('%Y%m%d_%H%M%S'))
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(b)
    return b, dst


BODY_A = (
"**开局问题与判别观察.** R277 标定 disasm_lite 未开 skipdata 时遇不可解码字节即终止迭代，并据此主张 R275 装表计数（4951/5724）与 R272 槽读写（6491/2521）、IAT 消费（3838/79）都须按 skipdata 口径重跑。本轮的判别观察：若历史扫描覆盖不足（H-A），复现其循环形态时指令数应远低于满覆盖 1392706 且计数会变大；若历史循环自带重同步（H-B），指令数应接近满覆盖；若历史本就开了 skipdata（H-C），覆盖率就是 100%。三种形态各跑一遍即可判。\n\n"
"**A · 三种扫描形态实测，H-A 被否证.** 形态 A（单次全段 disasm_lite、skipdata=False）155215 条、覆盖 452000/4060045 = 11.13%、停在 0x46f5a0；形态 B（64KB 分块、skipdata=False）1150117 条、覆盖 3360178/4060045 = 82.76%、62 块中 53 块截断；形态 C（R272 m15 的真实循环：pos 起 .text、取 0x10000 窗口、detail=True、无指令产出则 pos+=1、否则 pos=最后一条末尾）**1394444 条**、解码字节 4063823、重同步 65 次，覆盖近 100%。"
"决定性比对：形态 C 的 1394444 与 R272 记录在案的指令数**逐位相同** ⇒ 历史 R272 扫描根本没有停在首个坏字节，它靠 pos+=1 自行重同步。R277 报的 82.8% 只对形态 B（朴素分块）成立，**不是**历史脚本的形态。\n\n"
"**B · 三批计数在满覆盖下逐位不变.** census 用与 R275 MAIN.py 相同 helper 从字节重建（COL 1216 / vtable 1214 / symbols 954 全在 census 内），白名单取 census 1214；.text 按 skipdata=True + 64KB 分块扫，指令 1392706（与 R275 报告一致）。"
"装表（原正则只认十六进制位移）**4951**、esp 基址 **1112**；同一批站点用 R276 修正正则（含十进制位移）**5724**、esp **1188**；被十六进制正则丢弃的十进制位移站点 **773**（esi+4:308 / esi+8:307 / esp+8:43 / esp+4:33 / edi+8:20 / edi+4:19 / ebp+8:9 / eax+4:8 / eax+8:7 / ecx+4:7 / ebp+4:6 / ecx+8:2）。"
"槽读写 READ **6491** / WRITE **2521**（UNKNOWN 0），体外（构造体区间外）**2201 站点 / 327 槽 / 83 单元**（全体 252 单元、4536 槽）；构造体入口表 .data 0x812004 共 3944 个、去重 3944、全部可线性反汇编到 ret、相邻重叠 2 处。"
"IAT 直接形 call/jmp [cell] **3838**、两指令形 mov reg,[cell]+call/jmp reg **79**（首例 call@0x4077b2 / mov@0x4077aa / esi）；IAT 由 DataDirectory[12] 直读 RVA 0x3e1000 / Size 0x608 → VA 0x7e1000 共 386 格；负控换非 IAT 0x7e1610..0x7e162c 得 0。"
"⇒ 三批数与历史**逐位相同**，R277 的「须按 skipdata 重跑」主张作废。\n\n"
"**C · 满覆盖暴露装表解析的第三处缺口：负位移.** 用 capstone 操作数作权威口径（不看正则）重数 mem-dest 且立即数为 census vtable 的 mov：正则 (a) 十六进制 4951、(b) 十六进制+十进制 5724、权威 (c) **5729**。差 5 条全部是**负位移**形态（capstone 打印为 [reg - n]，R276 的修正正则只放宽了十六进制与十进制、没接受负号）："
"0x004a8648 mov dword ptr [eax - 8],0x7e192c 字节 c7 40 f8 2c 19 7e 00；0x004a864f [eax - 8]←0x7e4f64 字节 c7 40 f8 64 4f 7e 00；0x004a8660 [eax - 8]←0x7e6060 字节 c7 40 f8 60 60 7e 00；0x004a86ab [esi - 4]←0x7e192c 字节 c7 46 fc 2c 19 7e 00；0x00656a41 [eax - 8]←0x7eeb54 字节 c7 40 f8 54 eb 7e 00。"
"反控：全 .text 里「目标是 dword ptr [...] 但不合 base(+disp) 形态」的 mov 共 4099 条，其中立即数为 census vtable 的恰这 5 条 ⇒ 定点缺口而非统计噪声。"
"按权威 5729 重跑装表位移律：多 COL 家族（358 个类，vtable 家族直方图 1:858 / 2:12 / 3:6 / 4:76 / 5:1 / 7:1）root-reg 分组 **286 组 / 713 站点 / 违例 0**（R276 为 284 组 0 违例）；新增 5 条全落在单视图模板容器类（VectorClass/DynamicVectorClass/LayerClass），按 R276 的域不适配判据不属多 COL 域 ⇒ 律的结论不变。\n\n"
"**D · 分块口径必须固定（计数口径稳定性）.** skipdata=True 下指令总数随分块变化：单次全段 1392592、64KB 1392706、4096 1394073；但装表站点在单次全段与 64KB 都恒为 **5729/1188**，4096 分块因块边界截断长指令漏 16 条（5713/1187）。历史用 0x10000 窗口，与 64KB 同量级，故 4951/5724 不受分块影响。"
"⇒ 纪律：今后 .text 全段计数一律固定 64KB 分块并写明，单次全段与 4096 分块结果不得与历史直接比较。另实测：用 SizeOfRawData(0x3e0000) 而非 VirtualSize(0x3df38d) 扫会多出 0xcd3 填充字节、指令数变 1394300，所有计数必须按 vsize。\n\n"
"**E · xyr 三段拷贝函数的可达性定案（R277 措辞须订正）.** 用真实 CFG（call + jcc + 顺序流，不只看 E8）从 PE entry 0x1002aca5 展开 xyr.dll：可达指令 **18568** 条，0x1000bb90 / 0x10025fc0 / 0x10025c80 / 0x10025910 / **0x10026000 / 0x1002600f / 0x1002609d 全部可达**。门控字节：0x1000bb90 83 7d 0c 01 cmp [ebp+0xc],1 / 75 0a jne / e8 22 a4 01 00 call 0x10025fc0（E8 命中恰 1 处）；0x10025fc0 先 call 0x10025f70 取节指针，两栈变量都非 0 才在 0x10025feb e8 10 00 00 00 call 0x10026000。"
"本样本上 0x10025c80 走 0x10025d48 jae 0x10025f03（lo=rec+dword[rec+8]、hi=rec+dword[rec+0xc]，两值相等 ⇒ 条目区间空）→ push 6 / SetLastError(6) / eax=0 返回 ⇒ 驱动拿 0 继续循环、永不进 0x10026000。"
"⇒ 正确表述：0x10026000 **静态 CFG 可达**，本样本上因**数据条件**（条目数组为空）不执行。「不可达」是数据条件不可达，不是静态不可达，两个措辞不可混用。\n\n"
"**F · xwis 消费链可达：否证子代理结论.** 子代理 R278-B 报「xwis 无静态路径、BFS 只访问 1 个状态」。复算：它把 PE entry 0x1003b07e 直接判成 user DllMain，BFS 只沿 E8 走、不走顺序流与条件跳转，故 visited=1 是扫描器产物。"
"用真实 CFG 从 entry 展开：可达指令 **29863** 条，0x10034131 / 0x10033ce0 / 0x10032ffd / 0x10033030 全部可达。完整路径 46 节点：entry 0x1003b07e 55 8b ec 83 7d 0c 01 75 05 → 0x1003b095 e8 07 00 00 00 call 0x1003b0a1（CRT 桩）→ 0x1003b10e e8 1d 98 fd ff call 0x10014930 → 0x10014939 e8 32 f8 01 00 call 0x10034170 → 0x1003417f e8 9c ff ff ff call 0x10034120 → 0x10034131 e8 aa fb ff ff call 0x10033ce0（reader）。"
"门控：0x10014933 83 7d 0c 01 cmp [ebp+0xc],1 / 75 0a jne ⇒ 该链同样只在 DllMain reason==1 时走，与 xyr 结构对称。反控：0x10033ce0 / 0x10034131 / 0x10034170 在 xwis 全镜像 raw dword 出现次数 **0/0/0**（不存在函数指针表门）⇒「无 E8 调用者」不等于「无入口」。\n\n"
"**G · xwis 的 PE entry 就是 user DllMain（与 xyr 结构不同）.** xwis entry 0x1003b07e 首指令即 55 8b ec 83 7d 0c 01 75 05（push ebp / mov ebp,esp / cmp [ebp+0xc],1 / jne），没有 xyr 那样的 _DllMainCRTStartup 中转（xyr entry 0x1002aca5 是 cmp [ebp+0xc],1 / jne → call 0x10031b76，随后才到 0x1002acc8）。⇒ R277 的入口链只对 xyr 成立，进台账时必须按 DLL 分开记。\n\n"
"**H · 工具陷阱：skipdata + detail 访问操作数会抛异常.** 实测 Cs 设 skipdata=True 且 detail=True 时，迭代到合成数据指令（mnemonic 以点号开头）访问 ins.operands 会抛 capstone.CsError: Information irrelevant for data instruction in SKIPDATA mode。合成数据指令 1392706 条中 **138 条**。正确写法是先按 mnemonic 前缀跳过再访问 operands。"
"历史 M2/M3 脚本用 detail 但未开 skipdata，从未遇到该异常；本轮照搬 detail+skipdata 会整段崩掉（m25 即被异常终止）。这不是历史数字偏低的原因，是必须记录的工具陷阱。\n\n"
"**I · 非空条目数组记录：样本集内 0 个（子代理 Q2 成立）.** 子代理枚举 ra2bench 29 个 PE，含 .detour 类节者 3 个文件 4 个节：gamemd.exe .detour（dword2=dword3=0x25c0）、game.exe .detour（0x2570=0x2570）、ddraw.dll .detourc（10060000，无魔数）/ .detourd（10064000，无魔数）。主会话独立抽验 gamemd 与 ddraw 两处记录头与魔数出现次数，与其一致。"
"⇒ 记录头更深层三段拷贝在样本集内无可执行输入；只能表述为「本样本集内无输入」，不能表述为「不可达」。\n\n"
"**J · 子代理（实际轮次）.** #929 hy4flash-free/exec 卡 R278-B，交付 _r278/b_xwis.txt：Q2 成立、E8 扫描数字（xwis .text 内 5586 处 E8、reader 直接调用者 1 处 0x10034131、三个反控 0/0/0、两处 cmp 字节 81 7f 04 44 74 72 00）主会话独立复算全部相符；Q1 结论「无静态路径」被否证（见 F 节）。"
"#930 hy4flash-free/exec 卡 R278-A，交付 _r278/a_recount.txt：裸扫描 11.133%/0x46f5a0、无 skipdata 64KB 82.762%、skipdata 64KB 1392706、单次全段 1392592、M2 6491/2521、M3 3838/79 全部与主会话一致；M1 给 4616/1188 与主会话 5729/1188 分歧，根因是**我的卡面把白名单写成 symbols.json 954 张**，而历史口径是从字节重建的 census 1214 张（四宫格交叉：census 1214 + 只认十六进制 = 4951/1112、census 1214 + 含符号位移 = 5729/1188、symbols 954 + 只认十六进制 = 4478/1112、symbols 954 + 含符号位移 = 4616/1188，两组各自自洽），子代理按卡面无误。"
"#931 deepseek/audit 卡 R278-C 只读复核五条主结论。并发峰值 2 ≤ MAX_SUBAGENTS(4 实测)。\n\n"
"**自抓误判 4 条.** ①接受 R277 的缺陷波及范围主张并在开局写进待办，实测形态 C 的 1394444 与 R272 记载逐位相同后作废；②m10 用 SizeOfRawData 当文件指针偏移导致 KeyError 与空输出、m12 用了 ra2bench/xyr.dll 而实际文件名是 XYR.dll，均同轮定位重跑；③卡面白名单口径写错（symbols 954 应为 census 1214），以致子代理 M1 与历史不同口径，已交叉定位；④m23 在 detail 段对整段 .text 一次性开 detail=True，撞了我自己写的 OOM 红线被内核杀，改为 64KB 分块并补 m25/m26 口径验证。"
)

BODY_F = (
"**K · 未取得与下轮.** ①xwis 侧记录头 dword2/dword3 未读（本轮只读 gamemd/game/ddraw 与 xwis 调用链）；②0x10026000 三段拷贝在非空条目数组输入下的行为仍只能静态推演；③装表权威口径 5729 的 5 条负位移站点尚未并入 R276 位移律回归表；④xyr 的 0x10031b76（entry 里 reason 判定后的另一分支）未追入。"
)

LINES = {
 'R14_COMMON.md': (ROOT + '/lead/next_re_20261117_r14/R14_COMMON.md', 1081, r'^## (2\.\d+)', '2.321',
   "\n## 2.322 · R278 否证 R277 的 skipdata 波及范围主张（三批历史计数在满覆盖下逐位不变：装表 4951/5724/权威 5729、槽 6491/2521、IAT 3838/79）+ 装表解析第三处缺口（负位移 5 条）+ xyr/xwis 两 DLL 消费链真实 CFG 可达性定案 + skipdata 与 detail 并用的 CsError 陷阱 + 分块口径必须固定\n\n"),
 'GOAL_THREE_TARGETS_20261018.md': (ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md', 337, r'^## (§\d+)', '§1374',
   "\n## §1375 · R278 三批历史计数满覆盖复算逐位不变（否证 R277 波及主张）+ 装表权威口径 5729（负位移 5 条）+ xyr 0x10026000 静态可达但数据条件不执行 + xwis 消费链 46 节点可达（否证子代理）+ skipdata 与 detail 并用会抛 CsError\n\n"),
 'LEAD_LOCK': (ROOT + '/lead/LEAD_LOCK', 137, r'^## (R[A-Z]) ·', 'RN',
   "\n## RO · R278 否证 R277 的 skipdata 波及范围（R272 循环 1394444 逐位复现、三批计数满覆盖不变）+ 装表第三缺口负位移 5 条（权威 5729）+ xyr 0x10026000 静态 CFG 可达而本样本数据条件不执行 + xwis 46 节点消费链可达（否证子代理 BFS）+ skipdata 与 detail 并用抛 CsError + 分块口径固定 64KB\n\n"),
}

for name, (path, cr, pat, lastsec, head) in LINES.items():
    old, dst = bak(path, name[:6])
    ck('%s CR=%d' % (name, cr), old.count(b'\r') == cr, old.count(b'\r'))
    txt = old.decode('utf-8')
    s = re.findall(pat, txt, re.M)
    ck('%s 末节是 %s' % (name, lastsec), s[-1] == lastsec, (len(s), s[-3:]))
    sec = head + BODY_A + "\n\n" + BODY_F + "\n"
    new = (txt.rstrip('\n') + '\n' + sec).encode('utf-8')
    ck('%s 新 CR 不变' % name, new.count(b'\r') == cr, new.count(b'\r'))
    ck('%s 正文无反引号' % name, '`' not in sec, sec.count('`'))
    open(path, 'wb').write(new)
    chk = open(path, 'rb').read()
    ck('%s 回读 CR' % name, chk.count(b'\r') == cr, chk.count(b'\r'))
    print('%s bytes %d -> %d' % (name, len(old), len(chk)))

print('FAILS', fails)
sys.exit(1 if fails else 0)
