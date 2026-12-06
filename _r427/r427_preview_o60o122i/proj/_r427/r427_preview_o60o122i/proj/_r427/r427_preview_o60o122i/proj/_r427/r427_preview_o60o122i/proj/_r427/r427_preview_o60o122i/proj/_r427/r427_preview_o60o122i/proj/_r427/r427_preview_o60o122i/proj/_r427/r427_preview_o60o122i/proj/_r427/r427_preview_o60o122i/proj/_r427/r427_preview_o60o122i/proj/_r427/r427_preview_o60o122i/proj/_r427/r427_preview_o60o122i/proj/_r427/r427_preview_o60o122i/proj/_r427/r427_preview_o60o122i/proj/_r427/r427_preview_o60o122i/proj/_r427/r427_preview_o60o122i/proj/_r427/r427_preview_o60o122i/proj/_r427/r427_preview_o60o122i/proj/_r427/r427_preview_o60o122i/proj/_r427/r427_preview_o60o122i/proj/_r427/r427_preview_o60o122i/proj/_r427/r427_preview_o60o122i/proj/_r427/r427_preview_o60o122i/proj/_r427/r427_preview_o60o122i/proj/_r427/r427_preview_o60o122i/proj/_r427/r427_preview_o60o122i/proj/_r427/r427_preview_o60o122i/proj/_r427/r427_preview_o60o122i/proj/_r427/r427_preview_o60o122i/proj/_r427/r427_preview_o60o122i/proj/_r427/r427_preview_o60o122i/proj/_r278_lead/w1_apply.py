import sys, os, hashlib, time
BASE = '/home/t628/projects/ra2-campaign-forge'
D = BASE + '/lead/next_re_20261117_r14'
B = D + '/R17_LEAD_BASELINE'
RC = D + '/R14_COMMON.md'
G = BASE + '/lead/GOAL_THREE_TARGETS_20261018.md'
LK = BASE + '/lead/LEAD_LOCK'
BR = D + '/STATUS_BOARD.md'
STAMP = time.strftime('%Y%m%d_%H%M%S')

def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()
def cnt(p):
    d = open(p, 'rb').read()
    return d.count(b'\r'), d.count(b'\n'), len(d)

def backup(p, tag):
    b = B + '/' + os.path.basename(p) + '.before_r282_' + tag + '_' + STAMP + '.bak'
    fd = os.open(b, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(open(p, 'rb').read())
    assert sha(b) == sha(p), 'backup sha mismatch ' + b
    return b

def append(p, text, exp_cr, tag, exp_lf=None):
    old = sha(p); cr, lf, n = cnt(p)
    assert cr == exp_cr, ('pre cr', p, cr, exp_cr)
    if exp_lf is not None:
        assert lf == exp_lf, ('pre lf', p, lf, exp_lf)
    b = backup(p, tag)
    assert sha(p) == old, 'sha drift before write ' + p
    payload = text.replace('\r\n', '\n').encode('utf-8')
    fd = os.open(p, os.O_WRONLY | os.O_APPEND)
    with os.fdopen(fd, 'wb') as f:
        f.write(payload)
    cr2, lf2, n2 = cnt(p)
    assert cr2 == exp_cr, ('post cr', p, cr2, exp_cr)
    assert n2 == n + len(payload), ('post bytes', p, n2, n + len(payload))
    back = open(p, 'rb').read()
    assert back[-len(payload):] == payload, 'readback tail mismatch ' + p
    print('OK %-22s backup=%s cr=%d lf=%d bytes=%d dLF=%d'
          % (os.path.basename(p), os.path.basename(b), cr2, lf2, n2, lf2 - lf))
    return n2

RC_TXT = '''## 2.336
**R282 · 0x87f7e8 定案为 SidebarClass 静态单例（四层 ecx 透传 + RTTI 直证），并据此把 R281 的「原点数组 0x880d4c / 0x880d50」订正为记录 0 的 +0x20 / +0x24 两个字段；0xb07e80 定案为 0x6a4dc0 静态构造的 240 元素 SelectClass 数组（vt 0x7f2fcc，34 槽）；element +0x14/+0x18 由「全 .text 无读者」改为 TERMINATED，读者是矩形命中测试 0x4e13f0（vt 槽 32）与重叠测试 0x4e15c0；填充通路每条记录只写 2·N 个元素（索引 60·r + 2·v + i），渲染通路遍历全部 60；可见行数 N 在两条写入分支下都使 [0x886f94] 相消，闭式 N = ([0x886f9c] − 0x4c − e) / 50**

- **A · 开局问题与判据.** R281 遗留「原点数组 0x880d4c / 0x880d50 的写入者、长度与初值」。判别观察：① 若它们是独立全局数组，应存在对这两个绝对地址的写站点，且长度应大于 4；② 若它们是某对象 4 条记录中第 0 条的字段，则 0x87f7e8 + 0x1544 + 0x20 应精确落在 0x880d4c，且写站点会以「基址寄存器 + 0xf94 步进」的形态出现而非绝对立即数；③ 若 0x87f7e8 是单例，则 0x6a4e60 的 this 必须与该地址相等。三条判据全部成立。
- **B · 0x87f7e8 = SidebarClass 静态单例（四层透传）.** 0x40d190 `b9e8f78700`(mov ecx,0x87f7e8) → 0x40d195 `e8a6081b00`(call 0x5bda40) → 0x5bda41 `8bf1`(mov esi,ecx) + 0x5bda43 `e848480d00`(call 0x692290) → 0x692291 `8bf1` + 0x692293 `e888db0300`(call 0x6cfe20) → 0x6cfe24 `8bf1` + 0x6cfe2b `e83050fdff`(call 0x6a4e60)。三段调用点之间的 ecx 写者逐个实测为空集（0x5bda40..0x5bda43、0x692290..0x692293、0x6cfe20..0x6cfe2b 各 0 条），故 0x6a4e60 的 this 恒为 0x87f7e8。0x6a4edf `c70758307f00` 写虚表 0x7f3058，其 COL = 0x8095b8、TD = 0x816c38 名 `.?AVSidebarClass@@`、CHD = 0x8095a8 numBase = 8。0x6a4e60 的唯一 E8 调用者是 0x6cfe2b，0x6cfe20 的唯一 E8 调用者是 0x692293，0x692290 的唯一 E8 调用者是 0x5bda43（三处均唯一，构成单链）。
- **C · 记录几何与 0x880d4c / 0x880d50 的订正.** 0x87f7e8 + 0x1544 = 0x880d2c（记录 0），步长 0xf94，4 条记录尾 = 0x884b7c = 0x87f7e8 + 0x5394（0x6a4e6c `8db744150000` / 0x6a4e72 `bd04000000` / 0x6a4ea5 `81c6940f0000`）。记录 0 的 +0x20 = 0x880d4c、+0x24 = 0x880d50 与代码里两个立即数逐位相等。写者不是绝对立即数，而是 0x6a54f5 `8db768150000`(lea esi,[edi+0x1568]) → 0x6a54fb `8b0df4b4b000`([0xb0b4f4]) → 0x6a5502 `894efc`(mov [esi-4],ecx = rec+0x20) → 0x6a5505 `8b15f8b4b000`([0xb0b4f8]) → 0x6a550e `8916`(mov [esi],edx = rec+0x24)，循环 4 次步进 0xf94（0x6a5531 `45` / 0x6a5532 `81c6940f0000` / 0x6a5538 `83fd04` / 0x6a553b `7cbe`）。取址侧 0x6a82a7..0x6a82b4 的乘法链 shl 5 / sub / lea 8x / lea 4x 得 997·r，997 = 0xf94/4，故 `[edx*4 + 0x880d4c]` 等价于 `*(rec_r + 0x20)`，r = 0 时才等于 0x880d4c。反控：0x880d4c 与 0x880d50 在全 .text 的操作数命中各 1 处，均为读；按字节列命中 0x880d50 有 3 处，全是 call 位移字节的假匹配（0x5bda2e / 0x72897b / 0x75fbab），负控 0x881ce0 / 0x882c74 / 0x883c08 操作数命中各 0。
- **D · 0xb07e80 是静态构造的 240 元素 SelectClass 数组.** 构造函数 0x6a4dc0 段：0x6a4dc3 `be807eb000`(mov esi,0xb07e80) / 0x6a4dc8 `bbf0000000`(mov ebx,0xf0) / 0x6a4dd4 `6a3c`(push 0x3c) / 0x6a4dd6-0x6a4dd7 两个 push 0 / 0x6a4ddb `e84097deff`(call 0x48e520) / 0x6a4de6 `c706cc2f7f00`(vt 0x7f2fcc) / 0x6a4dec `83c638`(add esi,0x38) / 0x6a4df0 `75dd`(jne)。0xf0 · 0x38 = 0x3480 = 表跨度，0xb07e80 + 0x3480 = 0xb0b300。析构函数 0x6a4e10 对称（0x6a4e26 `be00b3b000` esi=0xb0b300 / 0x6a4e2b `bff0000000` edi=0xf0 / 0x6a4e30 `83ee38` sub esi,0x38 / 0x6a4e35 call 0x4e1390）。构造函数指针登记在 .data 静态初始化表 0x814b00，邻域 16 个 dword 全为合法 .text 地址（正控）。元素类 = 0x7f2fcc 的 RTTI `.?AVSelectClass@StripClass@SidebarClass@@`、numBase 4、34 槽，槽 34 起即本表自身的 COL 指针 0x8095b8（表长判据）。构造链 0x48e520 → 0x4e12f0 写 +0xc/+0x10/+0x14/+0x18/+0x20 并把虚表设为 0x7e92bc(ControlClass)，0x48e556 再覆写 0x7e528c(ControlClass 派生态)。
- **E · element +0x14/+0x18 语义由 UNDETERMINED 改为 TERMINATED（定案）.** 读者在 0x4e13f0（元素虚表 0x7f2fcc 槽 32，全镜像 20 张数据/虚表引用该地址）：0x4e140d 取 arg_x、0x4e1411 取 [ecx+0xc]、0x4e1414 sub → 0x4e1416 取 [ecx+0x14]、0x4e1419 cmp / 0x4e141b jae；0x4e1421 取 [ecx+0x10]、0x4e1424 sub → 0x4e1426 取 [ecx+0x18]、0x4e1429 cmp / 0x4e142b jb ⇒ 这是标准矩形命中测试，+0x14 是宽、+0x18 是高。第二读者 0x4e15c0（重叠/联合测试）：0x4e15cf/0x4e15d2 取 left/top、0x4e15d5 取宽、0x4e15d8 取高、0x4e15df `8d2c02`(lea ebp,[edx+eax] = left+width)、0x4e15ee `8d2c37`(lea ebp,[edi+esi] = top+height)、0x4e1600 `0fafea`(imul ebp,edx = 面积) 作面积比较。写侧：0x6a82fd `c740143c000000`(+0x14 = 0x3c = 60)、0x6a8304 `c7401830000000`(+0x18 = 0x30 = 48)；另一个写者是 0x4e1a40（槽 26）0x4e1a48/0x4e1a4b 从参数置同一对字段。反控：34 个槽内只有槽 32 以读形态访问 [ecx+0x14]（槽 26 是写形态），34 槽内无其它槽把 +0x14 当计数/行高。
- **F · 填充通路每条记录只写 2·N 个元素.** 0x6a8220 的唯一 E8 调用点 0x6a552c（在 0x6a5310 函数的 4 次记录循环内），函数体 0x6a8220..0x6a8329：外层次数 N 来自 0x6a8241/0x6a8249/0x6a824f/0x6a8251/0x6a8253/0x6a8258 的算术 + 0x6a825c `b81f85eb51`+0x6a8261 `f7ea`+0x6a8263 `c1fa04`（有符号除 50，正控在 −500..499 与 2^20 各点整除，负控除 48 不复现）；内层 0x6a827f `33f6`(esi=0) + 0x6a82f7 `83fe02`(cmp esi,2) + 0x6a830e `7c`(jl 0x6a8284) 恒 2 列。线性下标 = 60·记录序号 + 2·外层计数 + 内层计数（0x6a8281 `8d3c00` lea edi,[eax+eax] 是 2·外层，0x6a828d `8d0497` lea eax,[edi+edx*4] 是 2·v+60·r，0x6a8290..0x6a8299 是 ×0x38+base）。故每条记录写 2N 个元素、容量 60，N = 0/1/2 时分别写 0/2/4 个。渲染侧遍历全 60：0x6a652c `83fe3c` + 0x6a652f `7c`(jl 0x6a6508)、0x6a840e `83fe3c` + 0x6a8411 `7c`，两处都按 60·r + 列索引取址并 call 0x4f4450。
- **G · 可见行数 N 的闭式（[0x886f94] 相消）.** 0xb0b4f8 的两条写分支都等于 [0x886f94] + 0x45：分支一 0x6a509f `8b0d946f8800`([0x886f94]) → 0x6a50c3 `8d4108`(lea eax,[ecx+8]) → 0x6a50cb `83c01f`(+0x1f) → 0x6a50d3 `83c01e`(+0x1e) → 0x6a50d6 `a3f8b4b000`；分支二 0x6a50e7 `8d4207`/0x6a50f1 `83c007`(+7) → 0x6a50f9 `83c020`(+0x20) → 0x6a5101 `83c01e`(+0x1e) → 0x6a5118 `a3f8b4b000`；8+0x1f+0x1e = 7+0x20+0x1e = 0x45。代入 0x6a8249..0x6a8258 的 `([0x886f9c] − [0xb0b4f8] − e) + [0x886f94] − 7` 后 [0x886f94] 逐项相消 ⇒ **N = ([0x886f9c] − 0x4c − e) / 50**，e = 0x1a（0x6a8235）或 0x12（0x6a823c）。数值验证：固定 [0x886f9c] 时 [0x886f94] 在 0x40..0x400 全域 N 不变；闭式对 0x200..0x600 步长 7 × 三个 [0x886f94] 采样 × 两种 e 全部一致；负控把 0x45 换成 0x44 或 0x46 闭式即失效。0x6a8330 段在同一算术后多一条 0x6a837b `d1e2`(shl edx,1) 得 2N，与填充写 2N 个元素互为复算；0x6ac430 同算术不带加倍，即可见行数。
- **H · 与 R281 的关系（本节只做订正与加强，不推翻 0x38 步长与 60 列结论）.** R281 的 0x38 步长、4 条记录 0..3 行号、0xd20 记录步进、0xb0b300 表尾四项全部复算通过（_r278_lead/m01/m02 共 138 项含正反控）；被订正的三项：① 0x880d4c / 0x880d50 不是独立「原点数组」而是记录 0 的 +0x20/+0x24（无任何写站点，长度问题消解为「每记录各一份」）；② element +0x14/+0x18 不是「无读者」，读者是 0x4e13f0 与 0x4e15c0，语义为宽 60 / 高 48；③ 「4 行 × 60 格」的说法按跨记录步长 60 元素 + 总容量 240 表述，单次填充只写 2N 个元素。
- **I · 否证（5 条）.** ① 跨家族审计首轮把「callee 整个函数体」当 ecx 检查窗口，报 P1 REFUTED；主会话按「调用点之间」重算得三窗口各 0 条 ecx 写者，审计终版亦给 CONFIRMED P1，故按窗口口径采纳；② 主会话 m01 首版把 `div50` 的 `sar/shr/add` 当成向下取整，负样本 −499 得 −9 而非 −10，改为截断除后全通；③ 主会话 m04 首版把槽 26 的 `mov [ecx+0x14],eax` 误判为「读」，按目标操作数分类后只剩槽 32；④ 主会话 m02 首版用 0x6a8407 当 call 站点（实为 0x6a8408）；⑤ 主会话 m05 首版把 [0xb0b4f8] 与 [0x886f94] 当独立变量代入，致闭式不一致 882 组，改用 0x45 恒等式后 0 组。
- **J · 复算入口.** `_r278_lead/m01_singleton.py` **98 项全 PASS**（SHA256 b6f0c9a6e8a14ca8）；`_r278_lead/m02_gridelem.py` **40 项全 PASS**（8a53de50edc3c23f）；`_r278_lead/m03_origin.py` **33 项全 PASS**（709a578abc31173b）；`_r278_lead/m04_rectreaders.py` **24 项全 PASS**（bbb06b728b6720bf）；`_r278_lead/m05_nform.py` **28 项全 PASS**（a9af5002bd054c44）。合计 223 项、FAIL 0。全部复用 `_r281_lead/insn.tsv`（1392706 行）作全 .text 检索源，未重扫全段，未对 .text 开 detail。
- **K · 子代理.** 卡 R278-A-SINGLETON（work/cn:hy4flash-free，exec，80 轮配额）交付 `_r278_lead/cardA.py`+`cardA.txt`：0x87f7e8..0x884b7c 操作数普查 4733 站点 / 99 个唯一偏移，正控 3698、负控 4 个地址全 0，12 PASS / 0 FAIL。卡 R278-B-GRIDFILL（同模型，exec，80 轮配额）交付 `_r278_lead/cardB.py`+`cardB.txt`：填充循环两层上界与 0xb07e80 的 27 处命中分布（25 lea + 2 mov 立即数）复算一致，38 PASS / 0 FAIL。卡 R278-C-AUDIT（work/cn:deepseek-v4.1-flash，audit，50 轮配额）交付 `_r278_lead/audit/auditC.py`+`auditC.txt`：CONFIRMED 10 / REFUTED 0 / UNDETERMINED 1（Q2「rec+0x20/+0x24 是否屏幕原点」维持 UNDETERMINED，倾向原点但静态不足）。并发峰值 3 ≤ MAX_SUBAGENTS=4（harness-mem-budget 实测 4，re-tool cap 3，取小者 3）。本轮派单缺陷如实记录：dispatch 输出被 `tail -3` 截断，任务号与实测轮次未落盘，且未调用 re-tool wait_subagents 回收（三卡产物均已在盘上完整收尾）。
- **L · 未取得.** ① rec+0x20/+0x24 的语义在「屏幕原点（左/上）」与「格子步进累加基」之间仍无静态判据，审计 Q2 判 UNDETERMINED（倾向原点）；② 0xb0b4f4 / 0xb0b4f8 的源头参数（0x6a5090 的 ecx 入参来自 0x6a5310 的 ecx，即单例 this，未追到上游谁传 8）；③ 元素其余字段 +0x28/+0x34/+0x1c 的业务含义（+0x1c 由 0x6aab76/0x6aabaf 置 0/1 作选中位，未见消费端定名）；④ push 0xf0 / 0xf1 哨兵在 CCToolTip 内部的消费端（R280 遗留）；⑤ rec+0x38 值域 0..3 与「4 玩家槽」的业务对应。

'''

GOAL_TXT = '''## §1389
**R282 · 0x87f7e8 定案为 SidebarClass 静态单例（四层 ecx 透传 + RTTI 直证）+ 订正 R281「原点数组 0x880d4c/0x880d50」为记录 0 的 +0x20/+0x24 + 0xb07e80 定案为 0x6a4dc0 静态构造的 240 元素 SelectClass 数组（vt 0x7f2fcc，34 槽）+ element +0x14/+0x18 由 UNDETERMINED 改判 TERMINATED（命中测试 0x4e13f0 / 重叠测试 0x4e15c0 读宽 60 高 48）+ 填充通路每记录只写 2·N 元素（索引 60·r+2·v+i）而渲染通路遍历全 60 + 可见行数闭式 N = ([0x886f9c]−0x4c−e)/50**

- **A · 0x87f7e8 单例链.** 0x40d190 `b9e8f78700` → 0x40d195 `e8a6081b00`(call 0x5bda40) → 0x5bda41 `8bf1` + 0x5bda43 `e848480d00`(call 0x692290) → 0x692291 `8bf1` + 0x692293 `e888db0300`(call 0x6cfe20) → 0x6cfe24 `8bf1` + 0x6cfe2b `e83050fdff`(call 0x6a4e60)。三段调用点之间 ecx 写者各 0 条 ⇒ 0x6a4e60 的 this 恒为 0x87f7e8；0x6a4edf `c70758307f00` 写 vt 0x7f3058，RTTI `.?AVSidebarClass@@` / numBase 8。
- **B · 记录几何与原点订正.** 0x87f7e8+0x1544 = 0x880d2c（记录 0），步长 0xf94，4 条尾 0x884b7c = 0x87f7e8+0x5394；记录 0 的 +0x20 = 0x880d4c、+0x24 = 0x880d50 与代码立即数逐位相等。写者非绝对立即数：0x6a54f5 `8db768150000`(lea esi,[edi+0x1568]) → 0x6a5502 `894efc`([esi-4] = rec+0x20) → 0x6a550e `8916`([esi] = rec+0x24)，4 次步进 0xf94。取址 0x6a82a7..0x6a82b4 乘链得 997·r（997 = 0xf94/4）⇒ `[edx*4+0x880d4c]` 即 `*(rec_r+0x20)`。反控：两地址操作数命中各 1 处且均为读，另有 3 处为 call 位移字节假匹配；0x881ce0/0x882c74/0x883c08 命中各 0。
- **C · 0xb07e80 = 240 元素静态数组.** 0x6a4dc3 `be807eb000`(base) / 0x6a4dc8 `bbf0000000`(240) / 0x6a4ddb call 0x48e520 / 0x6a4de6 `c706cc2f7f00`(vt 0x7f2fcc) / 0x6a4dec `83c638` / 0x6a4df0 `75dd`；0xf0·0x38 = 0x3480 = 表跨度，尾 0xb0b300。析构 0x6a4e10 对称（esi=0xb0b300、edi=0xf0、sub esi,0x38）。构造指针登记 .data 初始化表 0x814b00，邻域 16 dword 全为 .text 地址。元素类 RTTI `.?AVSelectClass@StripClass@SidebarClass@@`、numBase 4、34 槽（槽 34 处即本表 COL 0x8095b8）。
- **D · +0x14/+0x18 语义 TERMINATED.** 读者 0x4e13f0（槽 32，全镜像 20 处引用）：0x4e1411 [ecx+0xc] + 0x4e1416 [ecx+0x14] + 0x4e141b jae；0x4e1421 [ecx+0x10] + 0x4e1426 [ecx+0x18] + 0x4e142b jb ⇒ 命中测试，宽 60 高 48。第二读者 0x4e15c0：0x4e15df left+width、0x4e15ee top+height、0x4e1600 imul 面积。写侧 0x6a82fd `c740143c000000`(+0x14 = 0x3c)、0x6a8304 `c7401830000000`(+0x18 = 0x30)；另有 0x4e1a40（槽 26）写同一对。反控：34 槽内只有槽 32 以读形态访问 [ecx+0x14]。
- **E · 填充 2N vs 渲染 60.** 0x6a8220（唯一调用点 0x6a552c）：外层 N 由 0x6a8241..0x6a8258 算术 + 0x6a825c/0x6a8261/0x6a8263（有符号除 50）给出；内层 0x6a827f `33f6` + 0x6a82f7 `83fe02` + 0x6a830e `7c` 恒 2 列；下标 = 60·r + 2·v + i（0x6a8281 `8d3c00`、0x6a828d `8d0497`、0x6a8290..0x6a8299）。渲染侧 0x6a652c/0x6a652f 与 0x6a840e/0x6a8411 两处按 60 列遍历并 call 0x4f4450。
- **F · 可见行数闭式.** 0xb0b4f8 两分支均 = [0x886f94]+0x45（分支一 8+0x1f+0x1e，分支二 7+0x20+0x1e）⇒ 0x6a8258 的 `(…)+[0x886f94]−7` 中 [0x886f94] 相消，得 N = ([0x886f9c]−0x4c−e)/50，e = 0x1a/0x12。数值验证：固定 [0x886f9c] 时 N 与 [0x886f94] 无关；负控 0x45→0x44/0x46 闭式失效。0x6a8330 同算术后 shl edx,1 得 2N，与填充写的 2N 元素互为复算；0x6ac430 不带加倍即可见行数。
- **G · 复算与子代理.** `_r278_lead/m01_singleton.py` 98 项、`m02_gridelem.py` 40 项、`m03_origin.py` 33 项、`m04_rectreaders.py` 24 项、`m05_nform.py` 28 项，合计 **223 项全 PASS**（SHA256 依次 b6f0c9a6e8a14ca8 / 8a53de50edc3c23f / 709a578abc31173b / bbb06b728b6720bf / a9af5002bd054c44）。子代理：R278-A-SINGLETON（hy4flash-free/exec，80 轮配额）12 PASS；R278-B-GRIDFILL（同模型，80 轮配额）38 PASS；R278-C-AUDIT（deepseek-v4.1-flash/audit，50 轮配额）CONFIRMED 10 / REFUTED 0 / UNDETERMINED 1。并发峰值 3 ≤ MAX_SUBAGENTS=4。
- **H · 未取得.** ① rec+0x20/+0x24 语义（审计 Q2 UNDETERMINED，倾向屏幕原点）；② 0xb0b4f4/0xb0b4f8 的源头入参；③ 元素 +0x28/+0x34/+0x1c 业务名；④ push 0xf0/0xf1 在 CCToolTip 内部消费端；⑤ rec+0x38 与 4 玩家槽的业务对应。

'''

LK_TXT = '''**RT · R282.**

**A · 主攻.** 0x87f7e8 定案为 SidebarClass 静态单例。四层透传链 0x40d190 `b9e8f78700` → 0x40d195 call 0x5bda40 → 0x5bda43 call 0x692290 → 0x692293 call 0x6cfe20 → 0x6cfe2b call 0x6a4e60，三段调用点之间 ecx 写者各 **0** 条（逐窗口实测）；0x6a4e60 的 this 恒为 0x87f7e8，虚表 0x7f3058 的 RTTI 为 `.?AVSidebarClass@@` numBase 8。三层调用者各自唯一（0x6cfe2b / 0x692293 / 0x5bda43），构成单链而非多实例。

**B · 原点订正.** R281 记的「原点数组 0x880d4c / 0x880d50」不是独立全局：0x87f7e8+0x1544+0x20 = 0x880d4c、+0x24 = 0x880d50，二者是记录 0 的两个字段。写者以基址寄存器形态出现——0x6a54f5 `8db768150000`(lea esi,[edi+0x1568]) → 0x6a54fb `8b0df4b4b000` → 0x6a5502 `894efc`(rec+0x20) → 0x6a5505 `8b15f8b4b000` → 0x6a550e `8916`(rec+0x24)，4 次步进 0xf94（0x6a5532 `81c6940f0000` / 0x6a5538 `83fd04`）。取址链 0x6a82a7..0x6a82b4 得 997·r（997 = 0xf94/4）⇒ `[edx*4+0x880d4c]` 等价 `*(rec_r+0x20)`。反控：两地址在全 .text 操作数命中各 1 且均为读；字节列另命中 0x880d50 三次（0x5bda2e / 0x72897b / 0x75fbab），全是 call 位移假匹配；0x881ce0 / 0x882c74 / 0x883c08 操作数命中各 0。

**C · 0xb07e80 归属.** 0x6a4dc0 静态构造 240 个元素：0x6a4dc3 `be807eb000`、0x6a4dc8 `bbf0000000`(0xf0)、0x6a4ddb call 0x48e520、0x6a4de6 `c706cc2f7f00`、0x6a4dec `83c638`、0x6a4df0 `75dd`；0xf0·0x38 = 0x3480 = 0xb0b300−0xb07e80，析构 0x6a4e10 以 esi=0xb0b300 / edi=0xf0 / sub esi,0x38 对称。构造函数登记于 .data 初始化表 0x814b00（邻域 16 dword 全 .text）。元素类 = 0x7f2fcc 的 `.?AVSelectClass@StripClass@SidebarClass@@`、numBase 4、34 槽。

**D · +0x14/+0x18 语义改判.** R281 判 UNDETERMINED（全 .text 无读者）被否证：读者是元素虚表槽 32 = 0x4e13f0（全镜像 20 处引用），其体 0x4e1411 [ecx+0xc] / 0x4e1416 [ecx+0x14] / 0x4e141b jae 与 0x4e1421 [ecx+0x10] / 0x4e1426 [ecx+0x18] / 0x4e142b jb 构成矩形命中测试；第二读者 0x4e15c0 用 left+width（0x4e15df）与 top+height（0x4e15ee）并以面积（0x4e1600 imul）比较。故 +0x14 = 宽 60、+0x18 = 高 48，与间距 0x3f/0x40、0x32 给出横向间隙 3..4、纵向 2。反控：34 槽内只有槽 32 以读形态访问 [ecx+0x14]（槽 26 = 0x4e1a40 是写形态）。

**E · 填充 vs 渲染.** 填充通路（0x6a8220，唯一调用点 0x6a552c）每条记录只写 2·N 个元素，下标 = 60·r + 2·v + i（0x6a8281 lea edi,[eax+eax]、0x6a828d lea eax,[edi+edx*4]、0x6a8290..0x6a8299），内层恒 2 列（0x6a82f7 `83fe02` + 0x6a830e `7c`）。渲染通路遍历全 60（0x6a652c/0x6a652f、0x6a840e/0x6a8411），故「4 行 × 60 格」应表述为跨记录步长 60 元素、总容量 240、单次填充 2N。

**F · 可见行数闭式.** 0xb0b4f8 两条写分支都等于 [0x886f94]+0x45（分支一 8+0x1f+0x1e @0x6a50c3/0x6a50cb/0x6a50d3；分支二 7+0x20+0x1e @0x6a50e7|0x6a50f1/0x6a50f9/0x6a5101），代入 0x6a8249..0x6a8258 后 [0x886f94] 相消 ⇒ N = ([0x886f9c]−0x4c−e)/50，e = 0x1a/0x12。正控：固定 [0x886f9c] 时 [0x886f94] 在 0x40..0x400 全域 N 不变；负控：0x45 改 0x44/0x46 闭式失效。0x6a8330 同算术后 shl edx,1 得 2N。

**G · 否证（5 条）.** ① 审计首轮以 callee 整个函数体为 ecx 窗口报 P1 REFUTED，按「调用点之间」重算三窗口各 0 条，终版审计亦 CONFIRMED；② m01 首版 div50 的 sar/shr/add 当向下取整，−499 得 −9，改截断除后全通；③ m04 首版把槽 26 的 `mov [ecx+0x14],eax` 当读，按目标操作数分类后只剩槽 32；④ m02 首版取 0x6a8407 当 call 站点（实为 0x6a8408）；⑤ m05 首版把 [0xb0b4f8] 与 [0x886f94] 当独立变量致 882 组不一致，改用 0x45 恒等式后 0 组。

**H · 复算与子代理.** 主会话 `_r278_lead/m01..m05` 合计 **223 项全 PASS / FAIL 0**（SHA256 b6f0c9a6e8a14ca8 / 8a53de50edc3c23f / 709a578abc31173b / bbb06b728b6720bf / a9af5002bd054c44）。子代理：R278-A-SINGLETON（hy4flash-free/exec，80 轮配额）12 PASS / 0 FAIL，4733 站点 / 99 唯一偏移；R278-B-GRIDFILL（同模型，80 轮配额）38 PASS / 0 FAIL；R278-C-AUDIT（deepseek-v4.1-flash/audit，50 轮配额）CONFIRMED 10 / REFUTED 0 / UNDETERMINED 1（Q2 原点语义）。并发峰值 3 ≤ MAX_SUBAGENTS=4。派单缺陷：dispatch 输出被 tail 截断，任务号与实测轮次未落盘，且未调用 re-tool wait_subagents 回收（三卡产物均在盘上完整收尾）。

**I · 未取得.** ① rec+0x20/+0x24 的语义（屏幕原点 vs 步进累加基，审计 Q2 UNDETERMINED）；② 0xb0b4f4/0xb0b4f8 的源头入参（0x6a5090 的 ecx 来自单例 this，未追到上游传 8 的位置）；③ 元素 +0x28/+0x34/+0x1c 的业务名（+0x1c 是 0x6aab76/0x6aabaf 写的选中位）；④ push 0xf0/0xf1 在 CCToolTip 内部消费端；⑤ rec+0x38 与 4 玩家槽的业务对应。

'''

BR_TXT = '''### R282（2026-12-01）· 0x87f7e8 定案为 SidebarClass 静态单例（四层 ecx 透传 + RTTI 直证）+ 订正 R281 的「原点数组 0x880d4c/0x880d50」为记录 0 的 +0x20/+0x24 + 0xb07e80 定案为 0x6a4dc0 静态构造的 240 元素 SelectClass 数组 + element +0x14/+0x18 改判 TERMINATED（命中测试读宽 60 高 48）+ 填充 2N / 渲染 60 + 可见行数闭式 N = ([0x886f9c]−0x4c−e)/50

- 开局问题：R281 遗留「原点数组 0x880d4c / 0x880d50 的写入者、长度与初值」。判据：① 若为独立全局数组，须有对这两个绝对地址的写站点且长度 >4；② 若为某对象第 0 条记录的字段，则 0x87f7e8+0x1544+0x20 应精确落在 0x880d4c，且写站点呈「基址寄存器 + 0xf94 步进」形态；③ 若 0x87f7e8 为单例，0x6a4e60 的 this 必等于它。三条全成立
- 单例链：0x40d190 `b9e8f78700` → 0x40d195 call 0x5bda40 →（0x5bda41 `8bf1`）0x5bda43 call 0x692290 →（0x692291 `8bf1`）0x692293 call 0x6cfe20 →（0x6cfe24 `8bf1`）0x6cfe2b call 0x6a4e60；三段调用点之间 ecx 写者各 0；0x6a4edf `c70758307f00` 写 vt 0x7f3058，RTTI `.?AVSidebarClass@@` numBase 8；三层调用者各唯一
- 原点订正：记录 0 基址 0x880d2c，+0x20 = 0x880d4c、+0x24 = 0x880d50；写者 0x6a54f5 `8db768150000`(lea esi,[edi+0x1568]) / 0x6a5502 `894efc` / 0x6a550e `8916`，4 次步进 0xf94；取址乘链 0x6a82a7..0x6a82b4 得 997·r ⇒ `[edx*4+0x880d4c]` = `*(rec_r+0x20)`。反控：两地址操作数命中各 1 且均为读，0x880d50 另有 3 处 call 位移假匹配；0x881ce0/0x882c74/0x883c08 各 0
- 数组归属：0x6a4dc3 `be807eb000` / 0x6a4dc8 `bbf0000000`(0xf0) / 0x6a4ddb call 0x48e520 / 0x6a4de6 `c706cc2f7f00` / 0x6a4dec `83c638` / 0x6a4df0 `75dd`；0xf0·0x38 = 0x3480 = 0xb0b300−0xb07e80；析构 0x6a4e10 以 esi=0xb0b300 / edi=0xf0 对称；构造函数登记于 .data 0x814b00（邻域 16 dword 全 .text）；元素类 0x7f2fcc `.?AVSelectClass@StripClass@SidebarClass@@` numBase 4 / 34 槽
- +0x14/+0x18 改判：读者为元素槽 32 = 0x4e13f0（全镜像 20 处引用），0x4e1411 [ecx+0xc] + 0x4e1416 [ecx+0x14] + 0x4e141b jae、0x4e1421 [ecx+0x10] + 0x4e1426 [ecx+0x18] + 0x4e142b jb ⇒ 矩形命中测试；第二读者 0x4e15c0 用 left+width（0x4e15df）/ top+height（0x4e15ee）/ 面积（0x4e1600）⇒ 宽 0x3c=60、高 0x30=48；反控 34 槽内只有槽 32 以读形态访问 [ecx+0x14]
- 填充 vs 渲染：0x6a8220（唯一调用点 0x6a552c）每记录写 2·N 个元素，下标 60·r+2·v+i（0x6a8281 / 0x6a828d / 0x6a8290..0x6a8299），内层恒 2 列（0x6a82f7 `83fe02`）；渲染侧遍历全 60（0x6a652c/0x6a652f、0x6a840e/0x6a8411）⇒ 表述改为「跨记录步长 60 元素、容量 240、单次填充 2N」
- 可见行数闭式：0xb0b4f8 两分支均 = [0x886f94]+0x45（8+0x1f+0x1e / 7+0x20+0x1e）⇒ 0x6a8249..0x6a8258 中 [0x886f94] 相消，N = ([0x886f9c]−0x4c−e)/50，e = 0x1a/0x12；正控固定 [0x886f9c] 时 [0x886f94] 全域不影响 N；负控 0x45→0x44/0x46 闭式失效；0x6a8330 同算术后 shl edx,1 得 2N
- 否证 5 条：审计首轮以 callee 整个函数体为 ecx 窗口报 P1 REFUTED（按调用点之间重算三窗口各 0，终版 CONFIRMED）；m01 div50 取整方向错（−499 得 −9）；m04 把槽 26 的写当读；m02 取 0x6a8407 当 call 站点（实 0x6a8408）；m05 把 [0xb0b4f8] 与 [0x886f94] 当独立变量致 882 组不一致
- 复算：`_r278_lead/m01_singleton.py` 98 项、`m02_gridelem.py` 40 项、`m03_origin.py` 33 项、`m04_rectreaders.py` 24 项、`m05_nform.py` 28 项，合计 **223 项全 PASS / FAIL 0**（SHA256 b6f0c9a6e8a14ca8 / 8a53de50edc3c23f / 709a578abc31173b / bbb06b728b6720bf / a9af5002bd054c44）；全部复用 `_r281_lead/insn.tsv`，未重扫全段、未对 .text 开 detail
- 子代理：R278-A-SINGLETON（hy4flash-free/exec，80 轮配额）`_r278_lead/cardA.py`+`cardA.txt` 12 PASS / 0 FAIL（4733 站点 / 99 唯一偏移，负控 4 地址全 0）；R278-B-GRIDFILL（同模型，80 轮配额）`cardB.py`+`cardB.txt` 38 PASS / 0 FAIL；R278-C-AUDIT（deepseek-v4.1-flash/audit，50 轮配额）`audit/auditC.py`+`auditC.txt` CONFIRMED 10 / REFUTED 0 / UNDETERMINED 1；并发峰值 3 ≤ MAX_SUBAGENTS=4。派单缺陷：dispatch 输出被 tail 截断致任务号与实测轮次未落盘，且未调用 re-tool wait_subagents 回收（三卡产物均已在盘上完整收尾）
- 未取得：① rec+0x20/+0x24 语义（屏幕原点 vs 步进累加基，审计 Q2 UNDETERMINED）；② 0xb0b4f4/0xb0b4f8 的源头入参；③ 元素 +0x28/+0x34/+0x1c 业务名（+0x1c 为 0x6aab76/0x6aabaf 写的选中位）；④ push 0xf0/0xf1 在 CCToolTip 内部消费端；⑤ rec+0x38 与 4 玩家槽的业务对应
- 下轮待办：R283 继续 gamemd.exe 静态本体取证：(1)【最高优先】rec+0x20/+0x24 的语义裁定 —— 找 [0x886f90]（0xb0b4f4 的来源）与 [0x886f9c]（右/下界）的写入站点，用「原点 + 间距×索引 是否恒落在 [原点, 原点+界) 内」作可失败判据；(2) 0x6a5090 的 ecx 入参来源（0x6a5310 的 ecx），追到传 8 的上游调用点；(3) 元素 +0x28/+0x34 与 +0x1c 选中位的消费端（经 vtable 槽 31 = 0x6aad00 与槽 28/29 = 0x6ab990/0x6ab9e0 的路径）；(4) push 0xf0/0xf1 在 CCToolTip 内部消费端；(5) 次优先门禁：C11 永不 FAIL id 现态复测、C7 三死分支找自然真实行；(6) 门禁维护：R14_COMMON 新增 2.336 尚未进 C16 逐节下界表（unpinned 1 ≤ 上限 2），下轮须显式重钉 C16_FLOORS 并同步 C16_FLOORS_SHA256。禁投项与元审计红线不变

'''

r = append(RC, RC_TXT, 1081, 'R14')
append(G, GOAL_TXT, 337, 'GOAL')
append(LK, LK_TXT, 137, 'LOCK')
append(BR, BR_TXT, 0, 'BOARD')
print('round done')
