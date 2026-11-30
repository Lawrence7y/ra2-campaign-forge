#!/usr/bin/env python3
"""R268 m33: 四件套追加（R14_COMMON 2.314 / 台账 §1365 / LEAD_LOCK RE / 看板 R268）
纪律：wx 独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读校验
"""
import hashlib, os, re, time

ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
BASE = os.path.join(ROOT, 'R17_LEAD_BASELINE')
TS = time.strftime('%Y%m%d_%H%M%S')

R14 = os.path.join(TIER, 'R14_COMMON.md')
LED = os.path.join(ROOT, 'lead', 'GOAL_THREE_TARGETS_20261018.md')
LCK = os.path.join(ROOT, 'lead', 'LEAD_LOCK')
BRD = os.path.join(TIER, 'STATUS_BOARD.md')

SEC_BODY = """**问题.** R267 遗留 (d)(e)(f) 三项：四个 tick 派生函数 0x4069f0 / 0x406a30 / 0x406a60 / 0x406a90 直接 call 站点为 0 而到达路径未定；0x406de0「静态不可达」只有 call/jmp=0 与指针=0 两条否定证据；0x7edf50 虚表只知构造器写它、槽数与槽语义未取。判别观察：若存在 CRT 静态构造表，则该表必须同时满足「连续 + 严格单调 + 全为代码地址 + 有立即数驱动的驱动代码 + 驱动代码逐项 call *[table+i]」；若 0x406de0 与活的那份同源，则两块归一化后必须近似同构且 callee 序列为前缀关系。

**主结果 A（0x812000..0x815da4 = CRT 静态构造函数表）.** n=**3945** dword，首项 0 为哨兵，其余 **3944 项全落 .text**、**严格单调递增**（3943/3943）、目标跨度 0x403ce0..0x7bc950、每项前一字节属 {c3,c2,90,cc,00} 的比例 **3944/3944 = 100%**。驱动函数入口 **0x7cbdaf**（唯一直接调用 0x7cd8b4）：读 0x87beb8（.data 初值 0x007c8f46 = CRT 浮点/异常初始化）并 call *eax，再两次调 **0x7cbed3**（cmp 表尾 / mov (%esi),%eax / test / call *%eax / add $0x4 / 回跳 = MSVC _initterm），参数 (0x815da8,0x815dbc) 4 项第二表与 (0x812000,0x815da4) 主表。三条判别观察全部满足。

**主结果 B（四 tick 派生函数到达路径闭合）.** 四个函数在整段 .text 的**直接 call/jmp 站点各 0**，全文件 dword 立即数**各只出现 1 次且该次即表项**（索引 **20/21/22/23**）；0x406ac0（24）、0x406920（14）同比。0x406b10 / 0x406d40 / 0x402c70 有直接调用（0x52bbc7 / 0x6be0c6+0x6bec33 / 多处）且不在表内，自洽。

**主结果 C（构造顺序 = 表索引，1..26 逐项定性）.** idx1 0x403ce0 sqrt(2·pow(256,2)) = **362.038671967512** = 256·√2 → 0x87e1a0；idx7 0x403db0 **W = trunc(tan(30°)×C×0.5) = 104** → 0x87e288；idx10 0x403e50 **trunc(4W+0.5) = 416** → 0x87e27c；idx14 0x406920 同式 → **0x87e448 = 362.038671967512**；idx15 0x406950 → 0x87e698 = **6.033977866125206**；idx16 0x406970 → 0x87e680 = **0.165728151840597**；idx17/18/19 = π/4、π/3、π/2 → 0x87e678 / 0x87e4d0 / 0x87e2b8；idx20 0x4069f0 **W = 104** → 0x87e720；idx21 0x406a30 atan(104/256) = **22.109448°** → 0x87e4d8；idx22 0x406a60 atan(2×104/0x87e448) = **29.878413°** → 0x87e570；idx23 0x406a90 **416** → 0x87e694；idx24/25/26 = 清零/清零/0x80 组。**0x403ed0（AudioEvents，R265）、0x406b10（启动链）、0x406d40（关闭链）三者不在表内**，各有直接调用站点。

**主结果 D（0x406de0 静态不可达闭合）.** 全文件 dword 0x00406de0 **0** 次、RVA 形 0 次、直接 call/jmp 0 次、不在表内、PE **无导出表**（Export 0/0）、**无异常目录**（EXCEPTION 0/0）。与活的 0x406bc9 块归一化（栈偏移与绝对地址统一占位）后相似度 **0.6885**，逐段对齐 7+7+7 条完全一致、三处单条差异（`sub $0x20,%esp` vs `call 0x402940`、立即数 0 vs edi、`test` vs `cmp`），callee 序列为活块**前缀子集**（缺 0x402940 与 0x4739f0），栈偏移整体差 8 B（活块多压 ebx）⇒ **同源早退版本，无任何引用**。

**主结果 E（0x7edf50 = 单槽虚表、slot0 = 标量删除析构器）.** +0x00 = **0x005b4630**（.text），+0x04 起 0x00000000 / 0x00000000 / 0x404e0000 / 0xa2529d39 / 0x3f91df46 全非代码 ⇒ **槽数 1**；0x7edf50 − 0x7edf38 = **0x18**（两 0x28 B 对象按 0x28 计会在 0x7edf50..0x7edf60 重叠 0x10 B）。0x5b4630 判**标量删除析构器**：入口 movl $0x7edf50,(%esi)、0x5b46a0 movl $0x7e1b0c,(%esi) 降基类表、+0x0c/+0x24/+0x20 判空后调 0x7c93e8 / 0x7c8b3d 并清零、结尾 test byte [esp+0xc],1 + 条件 delete + ret 4；写该 vptr 共 3 站（0x5b3c52 构造 / 0x5b3f59 / 0x5b4639 析构），构造器 0x5b3c20 只写 0x7edf50 从不写 0x7e1b0c。0x5b3c20 全 .text **60** 处调用 ⇒ 另有 58 个实例宿主待定。构造器对 0x28 B 对象除 vptr 外写集 = {0x04,0x08,0x0c,0x10,0x11,0x12,0x14,0x18,0x1c,0x20,0x24}（覆盖全部非 vptr 字节），读集至少 {0x04,0x08,0x0c,0x14}。

**主结果 F（0x87e89c = DSOUND COM 接口指针，虚槽收窄）.** 创建调用 0x40948e `call 0x7c89da`（前压 0 / &0x87e89c / 0），0x7c89da 只有 `jmp *0x7e1050`，pefile 解析 IAT **0x7e1050 = DSOUND.dll!ord1**；相邻 0x40947f `call *0x7e11f4` = **KERNEL32!InitializeCriticalSection**(0x87e880)。该对象使用的虚槽 **{0x0c, 0x10, 0x18}**（0x40a16d / 0x40a1cc / 0x4094b6）。**订正 R267**：+0x38 实属 **0x87e8a0**——0x40a196 `call *0x38(%ecx)` 的 ecx 来自 0x40a194 `mov (%eax),%ecx`、eax 来自 0x40a189 读 0x87e8a0；同理 +0x48/+0x08 亦属 0x87e8a0（R267 记该两项正确）。释放侧 0x40a215 `call *0x7e11e8` = **EnterCriticalSection**、0x40a22a `call *0x7e11ec` = **LeaveCriticalSection**。

**主结果 G（0x406b10 启动链与字符串实读）.** `call 0x409360` → 8×（mov ecx 实例 + `call 0x401000`）构造 0x87e2c0 / 0x87e4e0 / 0x87e578 / 0x87e450 / 0x87e340 / 0x87e6a0 / 0x87e5f8 / 0x87e3c0 并依序写槽 0x87e73c/744/740/748/74c/754/750/758（与 R266 slot→obj 映射逐项相等）→ 0x4085a0 栈结构含 `movl $0x5622`（**22050**）与 `movl $0x4` → `call 0x402c70` 分配 MixFileClass 0x1e8 B 写 0x87e728 → `call 0x403530`（edx=0x10）→ 0x406c4c 写 0x87e73c = [0x87e728]+0x68 → `call 0x4739f0` 按返回值分叉 `push $0x816280`（**AUDIOMD.MIX**）/ `push $0x816274`（**AUDIO.MIX**）→ `call 0x5b3c20` → 0x87e734 → `mov $0x81626c`（**audio**）→ `call 0x4011c0` → 0x87e724 → `call 0x407550` → `call 0x403ed0`(edx=0x87e724, ecx=0x87e728) → 0x752290 / 0x752ad0 → mov esi,0x87e72c。关闭链 0x406d40 反序释放：0x87e728（0x403730+0x404e70+0x4081a0+0x752340+0x752b40+0x403fa0+0x407780）→ 0x87e724（0x401580）→ 0x87e734 / 0x87e738（`mov (%ecx),%eax` + push $1 + `call *(%eax)` 虚槽 0）→ 0x87e728（0x4033c0）→ 清零 → `jmp 0x402990`。

**主结果 H（0x7c8fb0 语义定向 + R264 表述订正）.** 0x406920 先压 0x7e1710(256.0) 再压 0x7e1708(2.0) 后调用；helper 体内 `fxch st(1)` + `fstpl` + `fstl` + `fyl2x`(0x7c901f) + `call 0x7cf3d5` 还原 2 的幂 ⇒ 语义 **exp2(y·log2(x))**；pow(256,2)=65536 → ×2=131072 → 0x4cac40 位运算 sqrt = **362.038671967512**，与 R264 的 C = 256·√2 **逐位相等（差 0）**。据此 audio 簇全部槽值一次算出（见主结果 C）。**订正 R264**：其同一段里的 atan(W/256) = 21.336292 属 0x403ce0 组写入的 **0x87e1b0**，不是 W 派生组；本轮实测 0x403df0 → 0x87e1b0 = **22.109448**（W = 0x87e288 = 104）。两组不是同一 W，不构成矛盾。

**主结果 I（.data 槽族普查基线）.** 0x87e1a0..0x8b8000 绝对操作数普查（排除控制流指令、只计落 .data/.rdata 的操作数）得 cell **3314** / 去重站点 **23294**；扰动 −1 不变、+1 得 3313/23290；随机 300 个 .data dword 落已命中集合仅 **3**。**两条负控按实测登记为不成立**：(a) 桶 +0x1000 得 **39** 条而非 0（0x87f7xx 是真浮点数据区，`fstpl` 8 B 宽度自然覆盖相邻 4 B 槽）；(b) 「未引用地址应成连续大洞」被 0x8b3ab0..0x8b3ff0（235 cell）等密集段否证。

**反控（全部实测）.** (a) 表基址 +4 得 3944、−4 得 **3943**；(b) 伪表 0x81a000 同长度得 **127**；(c) 全量非抽样基线（0x812000..0x87e000 共 110592 dword）落 .text **13067 = 11.816%**，表区 3944/3945 = 99.97%，**比值 8.5x**；(d) 表项前一字节白名单 **3944/3944**；(e) 0x406de0 的 dword / RVA / call / jmp / 表项 / 导出表 / 异常目录七路全 0；(f) 0x7edf50 逐 dword 12 项实读，第 1 项起全非代码；(g) 0x87e89c 的 7 个引用点与虚槽三站逐条字节核对。

**自抓错（登记 4 条）.** (1) m3 随机基线分母缺陷：`randrange(0x812000,0x8b9000)` 有 **177/500** 落文件不可读区（VA ≥ 0x87e000 属 BSS，`rd()` 返空被计未命中）⇒ 报 8.0%；订正为有效 323 样本中 **40 落 .text = 12.38%**。(2) 卡 A 基线同样偏高（上界 0x89a110 仍超文件），报 16.60%，订正 **12.66%**；改用不抽样全量口径得 **11.816%**。(3) m16 首版把 0x7c8fb0 当纯 fyl2x，得 0x87e448 = 5.657（sqrt(512)），与 R264 的 C 值差 64 倍；查到 helper 后续 `call 0x7cf3d5` 完成 2 的幂还原后语义定为 exp2(y·log2(x))，数值回到 362.038672 与 R264 逐位相等，**首版作废**。(4) m10 曾把 0x40a196 的 +0x38 判给 0x87e89c，追 ecx 来源后订正为 0x87e8a0。

**台账与门禁（R268）.** FACT_INDEX **V633 → V634**（sha e64fa51a → **abc63c94** / 451931 → **460011 B** / 63 行 / CR=0；F58 stmt 35884→**42639**、lim 11765→**12441**、evid 3321→**3970 B** / 134→**161 项**）；FACT_INDEX_CURRENT 指针同步（版本目录 / 相对路径 / sha / 字节数 / 声明轮次改 R268，历史链前置）；facts_floors 五点重钉（EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / FLOORS[F58] / EVIDB[F58]）+ EVID[F58] 追加 27 条路径 + **D7 ITEMS/UNIQ 456/346 → 483/373**（lost 43/16 不变）+ MASTER_SHA256 ecc69d54 → **3ca6e4ac**；gate_runner LEDGER V633 → V634。终态 **check_disc exit 0 / facts_floors exit 0 / gate_runner exit 0**（G3c abc63c94、G3d 460011、G3e 859015ed、G3f 3ca6e4ac）。**自抓错 2 条（门禁侧）**：(a) ADD_EVID 首版以空格分隔追加，被 `strip_note` 归一并到上一条路径（F58 evid 少计 2 B），改分号后回读 3970 B；(b) facts_floors 的 ITEMS/UNIQ 首版用无锚点 `re.sub`，把 `LOST_ITEMS`/`LOST_UNIQ` 行一并改掉（D7 报 lost 43 != 483），改 `^…$` 多行锚点后收敛 483/373/43/16。

**未取得.** (a) 0x87e89c 的 DSOUND COM 具体接口类型（ordinal 无名）与其 Release 虚调用归属（0x409ffc `call *0x8(%ecx)` 数据流未回溯完）；(b) 0x87e734 / 0x87e738 是否各占完整 0x28 B 及 BSS 连续性（文件字节不可读），0x5b3c20 另 58 个实例宿主未定；(c) 0x406de0 的源码侧成因（为何编译两份、哪份被保留）静态不可判，「链接器保留」只是相容解释；(d) 静态构造表 3944 项中已定性只有索引 1..26，索引 27 起的 0x40ad60 等簇语义未取；(e) 0x87e720 节流阈值 0x21(33) 的时间单位（QPC 计数 vs 毫秒）仍未定，须追 0x4093b0 的归一化位置。

"""

def backup(p):
    b = open(p, 'rb').read()
    bp = os.path.join(BASE, os.path.basename(p) + '.before_r268_final_' + TS + '.bak')
    fd = os.open(bp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    os.write(fd, b); os.close(fd)
    return b, bp

def append(path, text, cr_expect, min_bytes=2000):
    b, bp = backup(path)
    assert b.count(b'\r') == cr_expect, '%s CR=%d != %d' % (path, b.count(b'\r'), cr_expect)
    assert b.endswith(b'\n'), path + ' no trailing LF'
    nb = text.encode()
    assert len(nb) >= min_bytes, 'section too short: %d' % len(nb)
    with open(path, 'ab') as fh:
        fh.write(nb)
    rb = open(path, 'rb').read()
    assert rb == b + nb, 'readback mismatch'
    print('[%s] +%d B -> %d B, CR=%d, backup=%s' %
          (os.path.basename(path), len(nb), len(rb), rb.count(b'\r'), os.path.basename(bp)))
    return rb

def main():
    r14 = ("\n## 2.314 R268（2026-12-01）· .data 静态构造表 0x812000..0x815da4 全解（3945 dword / 非空 3944 项全落 .text 且严格单调 / "
           "驱动 0x7cbdaf + 遍历器 0x7cbed3）闭合四 tick 派生函数到达路径 + 0x406de0 死代码闭合 + 0x7edf50 单槽虚表与析构器 + "
           "0x87e89c = DSOUND COM 接口指针（虚槽收窄为 0x0c/0x10/0x18）\n\n") + SEC_BODY
    append(R14, r14, 1081)

    led = ("\n## §1365 R268（2026-12-01）· .data 静态构造表 0x812000..0x815da4（3945 dword、非空 3944 项全落 .text 且严格单调、"
           "驱动 0x7cbdaf + _initterm 0x7cbed3）闭合 R267 遗留 (d) 四 tick 派生函数到达路径 + 构造顺序索引 1..26 逐项定性 + "
           "0x406de0 静态不可达闭合（同源重复体 0.6885）+ 0x7edf50 单槽虚表与标量删除析构器 + 0x87e89c = DSOUND.dll!ord1 COM 接口指针\n\n") + SEC_BODY
    append(LED, led, 337)

    lck = ("\n## RE · R17 第 268 轮（2026-12-01）· .data 静态构造表 0x812000..0x815da4（3945 dword / 3944 项全落 .text 且严格单调 / "
           "驱动 0x7cbdaf + 遍历器 0x7cbed3 / 第二表 0x815da8..0x815dbc 4 项）+ R267 遗留 (d) 四 tick 派生函数到达路径闭合 + "
           "构造顺序 1..26 逐项定性（W=104、416、0x87e448 = 256·√2、0x87e4d8 = 22.109448°）+ 0x406de0 死代码闭合 + "
           "0x7edf50 单槽虚表（slot0 = 标量删除析构器）+ 0x87e89c = DSOUND COM 接口（虚槽收窄 0x0c/0x10/0x18，订正 R267 的 +0x38 属 0x87e8a0）\n\n") + SEC_BODY
    append(LCK, lck, 137)

    brd = ("## R268（2026-12-01）· .data 静态构造表 0x812000..0x815da4 全解（3945 dword / 3944 项全落 .text 且严格单调、"
           "驱动 0x7cbdaf + _initterm 0x7cbed3）闭合 R267 遗留 (d)(e)(f) 三项\n\n") + SEC_BODY
    append(BRD, brd, 0)

if __name__ == '__main__':
    main()
