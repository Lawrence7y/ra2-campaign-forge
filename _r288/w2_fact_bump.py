#!/usr/bin/env python3
"""R288: bump FACT_INDEX V644 -> V645, appending the R288 sidebar-anchor evidence to F60
(the static-object / UI-layout fact row) plus a limitations clause. No other cell changes."""
import csv, io, hashlib, os, sys
TIER = '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
src = TIER + '/R17_R131_FACTINDEX_V644/FACT_INDEX.tsv'
raw = open(src, 'rb').read()
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)
ck('F0 V644 sha', hashlib.sha256(raw).hexdigest() ==
   '376295ff3a708ab2f7063625fc5dd4203479310f23b0c4108685d2caacc52ad4',
   hashlib.sha256(raw).hexdigest()[:16])
ck('F0b CR=0', raw.count(b'\r') == 0, raw.count(b'\r'))
ck('F0c bytes 521557', len(raw) == 521557, len(raw))
rows = list(csv.reader(io.StringIO(raw.decode('utf-8')), delimiter='\t', quoting=csv.QUOTE_MINIMAL))
ck('F0d 63 行 5 列', len(rows) == 63 and all(len(r) == 5 for r in rows),
   (len(rows), {len(r) for r in rows}))

ADD = (
 "【R288 追加·侧栏网格锚点 rec+0x20/+0x24 裁定为「四记录共享锚点」（非逐记录累加基）：分支 A 由显示矩形派生量加常数构成、分支 B 由屏幕度量构成、第三条路径保持旧值；每个下标方向的位移由消费者侧独立全局给出；填充行计数器为递增而非恒 0】"
 "(1) **显示矩形全局与其唯一运行期写者**：0x886fa0 / 0x886fa4 / 0x886fa8 / 0x886fac 初值 0 / 0 / 0x280 / 0x190（0x40da2c `a3a06f8800` / 0x40da31 `a3a46f8800` / 0x40da22 `c705a86f880080020000` / 0x40da36 `c705ac6f880090010000`，同块 0x40da20 `33c0`）。运行期唯一写者 0x4a8960：0x4a896a..0x4a8977 从入参四元组压栈 → 0x4a8979 push 0x820108（静态串实测为 Set_View_Dimensions(%d,%d,%d,%d)）→ 0x4a897e call 0x4068e0 → 0x4a8987 / 0x4a8990 / 0x4a8999 / 0x4a89a1 四存；E8 调用者 0x5610ec / 0x67e7f9。"
 "(2) **0x6a5130 的三条走向**（入参为单字节，0x6a5130 `8a442404`；三个调用点各给不同值）：0x6a5326（0x6a5321 `33db` + 0x6a5325 `53` ⇒ arg 0）、0x6abd42（0x6abd3e `6a00` ⇒ arg 0）、0x6a554b（0x6a5547 `6a01` ⇒ arg 1）。分支 A＝arg 0 且 [0xa8eb7c]≠0（0x6a513d / 0x6a5142 / 0x6a5144 `0f8494000000` je 0x6a51de 为第三条「保持旧值」路径）；分支 B＝arg≠0（0x6a513b `7558` jne 0x6a5195）。"
 "(3) **两支派生等式不同（必须按分支限定）**：分支 A `[0x886f90] = 矩形.x + 矩形.w`（0x6a514a `a1a06f8800` / 0x6a514f `8b0da86f8800` / 0x6a5165 `8d1c01` / 0x6a5181 `891d906f8800`）、`[0x886f9c] = 矩形.y + [0x7f5bfc] + 矩形.h − 0x9e`（0x6a5168 / 0x6a516d `8b0dfc5b7f00` / 0x6a517f `03c8` / 0x6a5179 / 0x6a5187 `8d841162ffffff` / 0x6a518e）、`[0x886f98] = [0x7f5bf8] = 0xa8`（0x6a5155 / 0x6a5173）；分支 B 经 0x6a5199 call 0x72ad90 取四元组，`ebx = ret[0] + ret[8]`（0x6a51a0 / 0x6a51a5 / 0x6a51ab `8d1c02`），其中 ret[8]＝屏宽−0xa8（0x72adc0 `81eaa8000000`）、ret[0xc]＝屏高−0x20（0x72adc6 `83ee20`）、ret[0]＝0 或 0xa8（0x72adb9 `b9a8000000`）⇒ 只有窗口化时 ret[0]+ret[8] 才等于屏宽。全屏同分辨率下 A 得 0x280、B 得 0x278。`[0x886f94]` 两支均为字面 0x9e（0x6a515b / 0x6a51c6）。"
 "(4) **锚点两全局的常量链**：`0xb0b4f4` 全 .text 唯一写者 0x6a5293 `890df4b4b000`，右值 0x6a5284 `8d4b16` lea ecx,[ebx+0x16]，写指令本身无条件（0x6a5291 test 在写之后），ebx 在三条路径上都等于 [0x886f90]（0x6a5181 / 0x6a51c0 存、0x6a51e3 重载）⇒ 锚点 x = [0x886f90]+0x16；`0xb0b4f8` 写者 0x6a50d6 / 0x6a5118，两支分别 8+0x1f+0x1e 与 7+0x20+0x1e，均 = +0x45 ⇒ 锚点 y = [0x886f94]+0x45 = 0xe3。默认矩形下锚点 (0x296, 0xe3)。"
 "(5) **同值性**：记录循环 0x6a54f1 `33ed` / 0x6a54f5 `8db768150000` / 0x6a54fb 读 [0xb0b4f4] / 0x6a5502 `894efc` 写 [esi-4]（rec+0x20）/ 0x6a5505 读 [0xb0b4f8] / 0x6a550e `8916` 写 [esi]（rec+0x24）/ 0x6a5531 `45` / 0x6a5532 `81c6940f0000` / 0x6a5538 `83fd04` / 0x6a553b `7cbe`；实测循环体共 23 条指令、绝对地址写站点 0 个、只读 0xb0b4f4 / 0xb0b4f8 / 0xb0b504 ⇒ 四条记录拿到的 +0x20/+0x24 必然完全相同。"
 "(6) **每记录唯一差异是行号（累加基反证）**：+0x28 / +0x2c 清零（0x6a5519 `891a` 用 0x6a54f3 的 ebx=0；0x6a551b `894a04`）、+0x30 = 0x3c（0x6a551e / 0x6a5523）、+0x34 = [0xb0b504]（0x6a5510 / 0x6a5529）；rec+0x38 由 0x6a8224 `894138` 从 0x6a5501 `55` push 的循环计数器 ebp（0..3）写入。全 .text 中以 sub/cmp 消费 0xb0b4f4 / 0xb0b4f8 者只有 0x6a6644 `2b15f8b4b000`（行数上界 [0x886f9c]−[0xb0b4f8]，与 0x6a8258 同型），不存在把两条记录的 +0x20 相减的指令；锚点数组 0x880d4c / 0x880d50 全 .text 各 1 个读者（0x6a82c0 `8b14954c0d8800` / 0x6a82e7 `8b1495500d8800`）且 0 个写者。"
 "(7) **步长在消费者侧**：横间距 0xb0b4fc = 0x3f（0x6a50b9）/ 0x40（0x6a511d）、纵间距 0xb0b500 = 0x32（0x6a51f5 唯一写者），二者均写在记录循环之外。填充 0x6a8220：elem+0xc = *(rec+0x20) + 0xb0b4fc·col（0x6a82b7 / 0x6a82bd `0fafee` / 0x6a82c0 / 0x6a82c7 / 0x6a82c9），elem+0x10 = *(rec+0x24) + 0xb0b500·row + 1（0x6a82dc / 0x6a82e2 `0faf6c2414` / 0x6a82e7 / 0x6a82f3 `8d542a01` / 0x6a82fa）。布局 0x6abf6e..0x6abfac：x = [0xb0b4f4] + [0xb0b4fc]·edi（0x6abf82 / 0x6abf88 / 0x6abf8c / 0x6abf91），y = [0xb0b4f8] + 1 + [0xb0b500]·ebp（0x6abf6e / 0x6abf73 / 0x6abf79 / 0x6abf7e），内层恒 2（0x6abfa4 `83ff02`）、步长 0x38（0x6abfa1）。"
 "(8) **填充行计数器为递增（否证「行项恒 0」）**：0x6a8271 `8944240c` 写 [esp+0xc]（此刻 2 push 在栈 ⇒ E+4）与 0x6a82e2 读 [esp+0x14]（此刻 4 push 在栈 ⇒ 同一 E+4）同槽；0x6a8325..0x6a8328 四 pop + 0x6a8329 `c20400` 自清参数确认 E+4 即 0x6a5501 push 的槽。该槽经 0x6a8314 `8b442414` 重载 → 0x6a8318 `40` inc → 0x6a8319 `3bc3` cmp eax,ebx → 0x6a831b `89442414` 回写 → 0x6a831f `0f8c5affffff` jl 0x6a827f 逐轮递增，故填充逐行推进；0x6a8271 只是把已为 0 的初值重复置 0。"
 "(9) **可见行数两支**：N = (界 − 0x4c − e)/50，0x4c = 0x45+7，e = 0x1a/0x12；分支 A 界 0x112 ⇒ N=3（几何上限恰 3，第 4 行末端 425 > 400）；分支 B 界 0xf2 ⇒ N=2（几何上限 3，两界仅差 0x20 < 一行 0x32，整数截断低一行）⇒ N 是除法截断结果，不是溢出检测。"
 "(10) **复算**：`_r288/m01_origin_sem.py` 55 项（f64c9444f7c4e7d6）/`m02_layout.py` 39 项（a02f91f823476103）/`m03_consumers.py` 24 项（f88db06ce61d1915）/`m04_gate.py` 7 项（1a15e697f4b9e24f）/`m05_audit_recheck.py` 39 项（1dad09ff2c36a137），合计 164 项 PASS / FAIL 0；子代理 #985 hy4flash-free/exec 13 轮、#986 同模型/exec 14 轮、#987 deepseek-v4.1-flash/audit（P1 PARTIAL-DOWNGRADE / P2 CONFIRMED / P3 CONFIRMED 含两点修正，70 PASS / 0 FAIL）。"
)
LIM = (" R288 追加：①锚点的绝对坐标基准（客户区原点）仍是运行期量，故只写「侧栏客户区锚点」，不写「屏幕原点」；"
       "②0x886f90 / 0x886f9c 是条件派生量（第三条路径 0x6a5144 je 0x6a51de 保持旧值），且 0x886f9c 含 [0x7f5bfc]=0x20 附加项、0x886f98 是 0xa8 而非矩形.x；"
       "③0xa8eb7c / 0xa8ed6b 两个显示模式全局的写入站点与语义未取得（本轮只用读数）；"
       "④0x72ad90 的四元组除 [0xa8eb84]/[0xa8eb88] 外的输入量（屏幕/客户区分辨率来源）未追；"
       "⑤元素 +0x28/+0x34/+0x1c 的业务名与 push 0xf0/0xf1 的 CCToolTip 消费端仍未取得。")
out = []
for r in rows:
    if r[0] == 'F60':
        r = r[:]
        r[1] = r[1] + ADD
        r[3] = r[3] + ';_r288/EVIDENCE.md;_r288/m01_origin_sem.py;_r288/m02_layout.py;' \
                    '_r288/m03_consumers.py;_r288/m04_gate.py;_r288/m05_audit_recheck.py;' \
                    '_r288/cardA.py;_r288/cardB.py;_r288/audit/auditC.py'
        r[4] = r[4] + LIM
    out.append(r)
buf = io.StringIO()
w = csv.writer(buf, delimiter='\t', quoting=csv.QUOTE_MINIMAL, lineterminator='\n')
for r in out:
    w.writerow(r)
newb = buf.getvalue().encode('utf-8')
ck('F1 CR=0', newb.count(b'\r') == 0, newb.count(b'\r'))
ck('F2 字节数增加', len(newb) > len(raw), (len(raw), len(newb)))
d = TIER + '/R17_R131_FACTINDEX_V645'
os.makedirs(d, exist_ok=True)
tgt = d + '/FACT_INDEX.tsv'
ck('F3 目标不存在（独占）', not os.path.exists(tgt))
with open(tgt, 'xb') as f:
    f.write(newb)
chk = open(tgt, 'rb').read()
rows2 = list(csv.reader(io.StringIO(chk.decode('utf-8')), delimiter='\t', quoting=csv.QUOTE_MINIMAL))
ck('F4 回读 63 行 5 列', len(rows2) == 63 and all(len(r) == 5 for r in rows2),
   (len(rows2), {len(r) for r in rows2}))
ck('F5 除 F60 外逐单元格不变', all(rows[i] == rows2[i] for i in range(63) if rows[i][0] != 'F60'))
i0 = [r[0] for r in rows].index('F60'); i1 = [r[0] for r in rows2].index('F60')
ck('F6a F60 列 3 grade 不变', rows2[i1][2] == rows[i0][2], rows2[i1][2])
ck('F6b F60 列 4 evidence_paths 只增不减', rows2[i1][3].startswith(rows[i0][3]) and
   len(rows2[i1][3]) > len(rows[i0][3]), (len(rows[i0][3]), len(rows2[i1][3])))
ck('F7 F60 列 1 前缀不变', rows2[i1][1].startswith(rows[i0][1]))
print('[OK] V645 %d bytes sha %s' % (len(chk), hashlib.sha256(chk).hexdigest()))
if fails:
    sys.exit(1)
