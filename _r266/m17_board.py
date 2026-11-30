import hashlib,os,time
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(TIER,'R17_LEAD_BASELINE')
def sha(b): return hashlib.sha256(b).hexdigest()
SB=os.path.join(TIER,'STATUS_BOARD.md')
b=open(SB,'rb').read()
assert b.count(b'\r')==0
lines=b.count(b'\n'); print('board before lines=%d'%lines)
ROW='''
## R266（2026-12-01）· 音频流三子缓冲对象（0x78 B）8 实例 + 9 槽索引表全解：0x87e73c 第二写点 0x406c4c、成对律仅 4 函数成立、0x4071b0 订正为 0x4072b0

**① 问题与判别.** R265 待办②③：0x87e294 所指对象语义、0x87e1b8 是否孤例。H1 孤例（唯一构造 + 一处回填）vs H2 存在同构族并被绝对地址槽表索引，且槽序或等于地址序（数组下标）或与 ctor 顺序对齐（显式字段表）。

**② 结论（H2 成立）.** 0x401000 = **0x78 B 三子缓冲对象构造器**：子缓冲 +0x00/+0x28/+0x50 各 0x28 B；三块先 0x407100 初置（edx=0x4000/0x64/0x2000 @ 0x401005/0x401012/0x401021），再 0x4071a0 覆盖速率三元组 (edx,1000,0)：+0x00 cap=0x4000 rate=0x10624d、+0x28 cap=0x64 rate=0x28f、+0x50 cap=0x2000 **但 rate 参数仍取 0x4000** ⇒ rate=0x10624d（实测不对称，照实记录）；尾 0x401066..0x401070 再对 +0x00 调 0x407150 (cap=0x4000)。字段：+0x00 标志（bit0 已初置 0x407116/0x407150，bit1 待冲刷 置 0x4071e1 / 清 0x401170 `and 0xfffffffd`）、+0x04 读指针、+0x08 cap<<16、+0x0c rate=(cap_arg<<16)/ms、+0x10 ms=1000、+0x14 辅助、+0x18/+0x1c 时基低/高。

**③ 8 实例 + 9 槽表.** 0x87e2c0/0x87e4e0/0x87e578/0x87e450/0x87e340/0x87e6a0/0x87e5f8/0x87e3c0 全由 0x406b10 构造，形如 `mov ecx,imm`（0x406b1f/b29/b3d/b51/b65/b79/b8d/ba1）→ 夹 10 B `c7 05 槽=上一实例` → `call 0x401000`（0x406b24/b38/b4c/b60/b74/b88/b9c/bb0）；**严格 b9…e8 相邻口径全文件仅 1 处**，40 B 窗口 9 处（含 0x403eea→0x403efb 的 0x87e1b8，跨度 12 B）与 objdump 文本逐地址相等。0x406b10 唯一静态 e8 站点 **0x52bbc7**（函数 0x52bb95），析构侧 0x406d40 两站点 0x6be0c6/0x6bec33。9 槽 = 8 条立即数写 + **1 条 a3 动态写 0x406c4c**（eax=[[0x87e728]+0x68]，0x406c3a + 0x406c40）⇒ **0x87e73c 两写点、合计 9 个**，推翻「8 槽各 1 写点」。

**④ 槽序与消费面.** slot→obj 0:0x87e2c0 1:0x87e578 2:0x87e4e0 3:0x87e450 4:0x87e340 5:0x87e5f8 6:0x87e6a0 7:0x87e3c0，恒等 0/8，但与 ctor 顺序严格对齐，相对地址序只差两对交换（740↔744、750↔754）。W/R（函数入口按「ret 后跳过 90/cc 填充」定界）：idx0 2W/4R、idx1 1W/9R、idx2 1W/8R、idx3 1W/8R、idx4 1W/4R、idx5 1W/15R、idx6 1W/5R、idx7 1W/30R，合计 9W/83R、26 消费函数；8 槽全表循环恰 3 个（0x406b10 构造 / 0x4095b0 运行期 / 0x40a9a0 析构，后两者各含 8×0x401080 复位 + 8×0x401170 清 bit1）。

**⑤ 成对律收窄与三流.** 读恰 2 槽的函数对 = {(3,7):1, (5,7):6, (2,6):1, (1,5):2}，gap4 仅 4、gap2 有 6 ⇒ 「i 与 i+4 成对」只对 4 个函数成立，不可推广。三命名流（`call 0x408080(name)` 后接 0x407b40/0x407b50）：Music Stream(0x844750)→idx2/idx6、EVA Stream(0x84667c)→idx1/idx5、Taunt Stream(0x846688)→idx1/idx5；helper 落地字段实测 +0x94 / **+0x9c**（全 .text 161 / 145 处，非专属）。

**⑥ 两处 R265 订正.** (a) 「0x4071b0 读 [+8]>>16」错——0x4071b0 不是函数入口（落在 0x4071a0 体内 +0x14），真入口是 **0x4072b0**（`mov eax,[ecx+8]`/`shr eax,0x10`/`ret`，全 .text 唯一调用点 0x683ebc）；(b) 「三缓冲环形日志对象」改称**三子缓冲计时统计对象**——无环形回绕证据（0x4071c0 只做边界钳位与 bit1 置位），日志语义未证。

**⑦ 反控（全部实测）.** (a) 槽 dst 整体 +0x1000 的写点负控**得 3 非 0**：该处 0x87f73c..0x87f758 是另一张真实全局表（0x40c7bd 装 0x7e18bc、0x40c7e8 装 0x7e18dc），按实测登记为负控不成立；+0x2000 负控 0。(b) 对象 imm +0x1000 与 call 目标 0x401001 负控各 0。(c) 随机 200 伪槽 c7 05 命中 0。(d) 0x78 尺寸在 9 个间隙（最小 0x80）全部相容，但 0x7c/0x80 同分 9/10 ⇒ 0x78 只是相容解非唯一解，已写进 limitations。

**⑧ 台账与门禁.** FACT_INDEX **V631 → V632**（sha d45f5b1a → **7c98cc52** / 438345 → **444821 B** / 63 行 / CR=0；F58 stmt 26799→**31270**、lim 8531→**10002**、evid 2054→**2588 B**/90→**111 项**）；FACT_INDEX_CURRENT 指针同步（声明轮次改 R266）；facts_floors 五点重钉 + **D7 ITEMS/UNIQ 412/302 → 433/323**（lost 43/16 不变）+ MASTER 753d4a90 → **35304f35**；check_disc C16_FLOORS += **312:3316**（2.312 实测 6633 B）⇒ C16_FLOORS_SHA256 b157697f → **287c03f6**（300 节全钉、unpinned 0、min margin 0）；gate_runner LEDGER V631 → V632。**自抓错 2 条**：ITEMS/UNIQ 首版用无锚点 `re.sub` 匹配到 `LOST_ITEMS`/`LOST_UNIQ` 行导致回退为 412/302（改用 `^…$` 多行锚点后收敛到实测 433/323，MASTER 重算两次）；卡面 A/B 初写路径 `_cards/_r266/` 不在解析面内使 D7 lost 多计 2 项，复制到 tier 下 `_cards/_r266/` 后回到 43/16。终态 check_disc exit 0 / facts_floors exit 0 / gate_runner exit 0（G3c 7c98cc52、G3d 444821、G3e 287c03f6、G3f 35304f35）。

**⑨ 四件套与预算.** R14_COMMON **§2.312**（CR 1081）、台账 **§1363**（CR 337）、LEAD_LOCK **RC**（CR 137）、看板 237 → 本段（CR 0）；全 LF。子代理 #883 hy4 免费 exec（_r266/work_A/REPORT.md 493 行 census，8 ctor 站点与主会话一致）；#884 hy4 免费 exec（_r266/work_B/REPORT.md，严格口径 1 处 / 放宽 7..14 B 8 组 / c7-a3 对称差 0）；#885 deepseek audit 23 轮 11.83 分 OVERTIME（_r266/AUDIT_REPORT.md，三项复算其中 1 项与主会话预期不一致并已采纳）；并发峰值 2+1 ≤ MAX_SUBAGENTS；0 孤儿进程。

**⑩ 未取得.** (a) 8 实例自身各仅 2 处引用，无独立消费者；(b) idx0 内容静态不可唯一（取决于 0x406c43 前是否跳 0x406cf6）；(c) 三流槽绑定未做运行期回读，EVA 与 Taunt 槽对相同（1,5）静态不可区分；(d) +0x50 子缓冲 cap=0x2000 而 rate 按 0x4000 算的含义未定；(e) 子缓冲是否环形未证。
'''
new=b+ROW.encode('utf-8')
assert new.count(b'\r')==0
open(SB,'wb').write(new)
n=open(SB,'rb').read()
assert n==new
print('board after lines=%d (<=300: %s) cr=%d'%(n.count(b'\n'), n.count(b'\n')<=300, n.count(b'\r')))
