# -*- coding: utf-8 -*-
"""R278: 升 FACT_INDEX V639 -> V640，F58 列 2 追加 R278 证据组、列 5 追加 limitations。"""
import csv, io, hashlib, os, sys
TIER = '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
src = TIER + '/R17_R131_FACTINDEX_V639/FACT_INDEX.tsv'
raw = open(src, 'rb').read()
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)
ck('F0 V639 sha', hashlib.sha256(raw).hexdigest() ==
   'a45e524185d5aa8bf083f33657bf9341197b8ae474faa46dab860213de957f44',
   hashlib.sha256(raw).hexdigest()[:16])
ck('F0b CR=0', raw.count(b'\r') == 0)
rows = list(csv.reader(io.StringIO(raw.decode('utf-8')), delimiter='\t', quoting=csv.QUOTE_MINIMAL))
ck('F0c 63 行 5 列', len(rows) == 63 and all(len(r) == 5 for r in rows), (len(rows), {len(r) for r in rows}))

ADD = (
 "【R278 追加·否证 R277 的 skipdata 波及主张（三批历史计数满覆盖复算逐位不变）+ 装表解析第三处缺口（负位移 5 条，权威 5729）+ xyr 0x10026000 静态可达而数据条件不执行 + xwis 消费链 46 节点可达（否证子代理 BFS）+ skipdata 与 detail 并用抛 CsError + 分块口径固定 64KB】"
 "(1) **R277 的「三批计数须按 skipdata 重跑」主张作废**（主会话实测，逐位比对）。判别实验：三种扫描形态各跑一遍。形态 A（单次全段 disasm_lite、skipdata=False）155215 条、覆盖 452000/4060045 = 11.13%、停 0x46f5a0；形态 B（64KB 分块、skipdata=False）1150117 条、覆盖 3360178/4060045 = 82.76%、62 块中 53 块截断；形态 C（R272 m15 的真实循环：pos 起 .text、取 0x10000 窗口、detail=True、无指令产出则 pos+=1、否则 pos=最后一条末尾）**1394444 条**、解码 4063823 字节、重同步 65 次、覆盖近 100%。"
 "**形态 C 的 1394444 与 R272 记录在案的指令数逐位相同** ⇒ 历史 R272 扫描靠 pos+=1 自行重同步、没有停在首个坏字节；R277 报的 82.8% 只对形态 B（朴素分块）成立。"
 "(2) **三批计数满覆盖复算逐位不变**（census 用 R275 MAIN.py 同 helper 从字节重建：COL 1216 / vtable 1214 / symbols 954 全在 census 内；白名单取 census 1214；.text 按 skipdata=True + 64KB 分块扫得 1392706 条）："
 "装表（原正则只认十六进制位移）**4951 / esp 基址 1112**；R276 修正正则（含十进制位移）**5724 / esp 1188**；被十六进制正则丢弃的十进制位移站点 **773**（esi+4:308 / esi+8:307 / esp+8:43 / esp+4:33 / edi+8:20 / edi+4:19 / ebp+8:9 / eax+4:8 / eax+8:7 / ecx+4:7 / ebp+4:6 / ecx+8:2）；"
 "槽 READ **6491** / WRITE **2521**（UNKNOWN 0），体外（构造体区间外）**2201 站点 / 327 槽 / 83 单元**（全体 252 单元、4536 槽；构造体入口表 .data 0x812004 共 3944 项、去重 3944、全部可线性反汇编到 ret、相邻重叠 2 处）；"
 "IAT 直接形 call/jmp [cell] **3838**、两指令形 mov reg,[cell] + call/jmp reg **79**（首例 call@0x4077b2 / mov@0x4077aa / esi）；IAT 由 DataDirectory[12] 直读 RVA 0x3e1000 / Size 0x608 → VA 0x7e1000 共 386 格；负控换非 IAT 0x7e1610..0x7e162c 得 0。"
 "更严口径复核（64KB 分块、skipdata=True、detail=True，先按 mnemonic 前缀跳过 138 条合成数据指令）：READ 6491 / WRITE 2521 / UNKNOWN 0 / direct 3838 / pairs 79，**ALL EQUAL**，全程无 CsError。⇒ 三批计数在任何口径下都不变。"
 "(3) **装表解析第三处缺口：负位移**（R276 只补了十进制位移）。capstone operands 权威口径 **5729 / esp 1188**，比 R276 的 5724 多 5 条，全部是负位移形态："
 "0x004a8648 mov dword ptr [eax - 8],0x7e192c 字节 c7 40 f8 2c 19 7e 00；0x004a864f [eax - 8]←0x7e4f64 字节 c7 40 f8 64 4f 7e 00；0x004a8660 [eax - 8]←0x7e6060 字节 c7 40 f8 60 60 7e 00；0x004a86ab [esi - 4]←0x7e192c 字节 c7 46 fc 2c 19 7e 00；0x00656a41 [eax - 8]←0x7eeb54 字节 c7 40 f8 54 eb 7e 00。"
 "反控：全 .text 里目标为 dword ptr [...] 但不合 base(+disp) 形态的 mov 共 4099 条，其中立即数为 census vtable 的恰这 5 条 ⇒ 定点缺口而非统计噪声。按 5729 重跑装表位移律：多 COL 家族 358 类（vtable 家族直方图 1:858 / 2:12 / 3:6 / 4:76 / 5:1 / 7:1）root-reg **286 组 / 713 站点 / 违例 0**（R276 为 284 组 0 违例）；新增 5 条全落在单视图模板容器类（VectorClass / DynamicVectorClass / LayerClass），按 R276 的域不适配判据不属多 COL 域 ⇒ 律的结论不变。"
 "(4) **分块口径必须固定**：skipdata 下指令总数随分块变化（单次全段 1392592 / 64KB 1392706 / 4096 1394073），但装表站点在单次全段与 64KB 恒为 **5729/1188**，4096 因块边界截断长指令漏 16 条（5713/1187）。另：用 SizeOfRawData(0x3e0000) 而非 VirtualSize(0x3df38d) 扫会多出 0xcd3 填充、指令数变 1394300。"
 "(5) **xyr 0x10026000 可达性定案（订正 R277 措辞）**：用真实 CFG（call + jcc + 顺序流，不只看 E8）从 PE entry 0x1002aca5 展开 xyr.dll，可达指令 **18568** 条，0x1000bb90 / 0x10025fc0 / 0x10025c80 / 0x10025910 / **0x10026000 / 0x1002600f / 0x1002609d 全部可达**。"
 "门控字节：0x1000bb90 83 7d 0c 01 cmp [ebp+0xc],1 / 75 0a jne / e8 22 a4 01 00 call 0x10025fc0（E8 命中恰 1 处）；0x10025fc0 先 call 0x10025f70 取节指针，两栈变量都非 0 才在 0x10025feb e8 10 00 00 00 call 0x10026000。"
 "本样本上 0x10025c80 走 0x10025d48 jae 0x10025f03（lo = rec + dword[rec+8]、hi = rec + dword[rec+0xc]，两值相等 ⇒ 条目区间空）→ push 6 / SetLastError(6) / eax=0 返回 ⇒ 驱动拿 0 继续循环、永不进入 0x10026000。"
 "⇒ **静态 CFG 可达、本样本因数据条件（条目数组为空）不执行**；「不可达」是数据条件不可达，不是静态不可达，两个措辞不可混用。"
 "(6) **xwis 消费链可达（否证子代理 #929 的 Q1）**：子代理报「xwis 无静态路径、BFS 只访问 1 个状态」，根因是它把 PE entry 0x1003b07e 直接判成 user DllMain 且 BFS 只沿 E8、不走顺序流与 jcc，visited=1 是扫描器产物。"
 "真实 CFG 从 entry 展开：可达指令 **29863** 条，0x10034131 / 0x10033ce0 / 0x10032ffd / 0x10033030 全部可达。完整路径 46 节点：entry 0x1003b07e 55 8b ec 83 7d 0c 01 75 05 → 0x1003b095 e8 07 00 00 00 call 0x1003b0a1（CRT 桩）→ 0x1003b10e e8 1d 98 fd ff call 0x10014930 → 0x10014939 e8 32 f8 01 00 call 0x10034170 → 0x1003417f e8 9c ff ff ff call 0x10034120 → 0x10034131 e8 aa fb ff ff call 0x10033ce0（reader）。"
 "门控 0x10014933 83 7d 0c 01 / 75 0a jne ⇒ 只在 DllMain reason==1 时走，与 xyr 结构对称。反控：0x10033ce0 / 0x10034131 / 0x10034170 在 xwis 全镜像 raw dword 出现次数 **0/0/0**（不存在函数指针表门）⇒「无 E8 调用者」不等于「无入口」。"
 "(7) **xwis 的 PE entry 就是 user DllMain**（与 xyr 结构不同）：xwis entry 0x1003b07e 首指令即 55 8b ec 83 7d 0c 01 75 05，没有 xyr 那样的 _DllMainCRTStartup 中转（xyr entry 0x1002aca5 是 cmp [ebp+0xc],1 / jne → call 0x10031b76，随后才到 0x1002acc8）⇒ R277 的入口链只对 xyr 成立，台账必须按 DLL 分开记。"
 "(8) **工具陷阱：skipdata 与 detail 并用会抛异常**：实测 Cs 设 skipdata=True 且 detail=True 时，迭代到合成数据指令（mnemonic 以点号开头，1392706 条中 138 条）访问 ins.operands 会抛 capstone.CsError: Information irrelevant for data instruction in SKIPDATA mode。必须按 mnemonic 前缀跳过再访问 operands。历史 M2/M3 脚本用 detail 但未开 skipdata，从未遇到；照搬 detail+skipdata 会整段崩。"
 "(9) **非空条目数组记录在样本集内 0 个**：ra2bench 29 个 PE，含 .detour 类节者 3 个文件 4 个节（gamemd.exe .detour dword2=dword3=0x25c0；game.exe .detour 0x2570=0x2570；ddraw.dll .detourc / .detourd 无魔数 0x727444）⇒ 记录头更深层三段拷贝在样本集内无可执行输入，只能表述为「本样本集内无输入」。"
)
LIM = (" R278 追加：①xwis 侧记录头 dword2 / dword3 未读（本轮只读 gamemd / game / ddraw 与 xwis 调用链）；"
       "②0x10026000 三段拷贝在非空条目数组输入下的行为仍只能静态推演，样本集内无可执行输入；"
       "③装表权威口径 5729 的 5 条负位移站点尚未并入 R276 位移律回归表（本轮已按 5729 重跑得 286 组 0 违例，但未改写 R276 的历史表述）；"
       "④xyr entry 里 reason 判定后的另一分支目标 0x10031b76 未追入；"
       "⑤M1 的权威口径依赖「census 1214 张虚表」这一构造，与 symbols.json 954 张不同口径（四宫格交叉：census+只认十六进制 4951/1112、census+含符号位移 5729/1188、symbols+只认十六进制 4478/1112、symbols+含符号位移 4616/1188），引用这些数字时必须写明白名单与正则两个口径；"
       "⑥本轮审计 #932（deepseek/audit）与执行卡 #929 / #930 的结论已由主会话逐条复算，其中 #929 的 Q1 被否证、#930 的 M1 因我方卡面口径写错而与历史不同口径（其 4616 对应 symbols 954，非 census 1214）。")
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
d = TIER + '/R17_R131_FACTINDEX_V640'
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
ck('F6 F58 列 3/4 不变', rows2[i1][2] == rows[i0][2] and rows2[i1][3] == rows[i0][3])
ck('F7 F58 列 1 不变', rows2[i1][0] == 'F58')
print('[OK] V640 %d bytes sha %s' % (len(chk), hashlib.sha256(chk).hexdigest()))
if fails:
    sys.exit(1)
