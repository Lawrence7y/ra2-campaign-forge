# -*- coding: utf-8 -*-
"""R215 p2：写入 GOAL_THREE_TARGETS_20261018.md §1311"""
import os,hashlib,datetime
P='/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md'
BK='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
CR_EXP=337
OLD_SHA='a87fd5cec56e8f4afaabfbb171979c796268be05a9ec59d86329be5abd163279'

body = """
## §1311 · R215：setlocale 三分类回调定体（LC_MONETARY 0x7d6830 63条/203B/2ret、LC_NUMERIC 0x7d6624 125条/469B/1ret、LC_TIME 0x7d60b5 47条/145B/2ret）+ 类别状态槽数组 0xb78298 间接写实证（订正 R214 W0 判据）+ 两个装载器 LCTYPE 三元组 61 项全表 + 静态模板三件套 + 0x7daf28 全部 62 站点分组

- **三回调定体（CFG 口径）**：`0x7d6830` 63/203/2ret@0x7d684f,0x7d68fa；`0x7d6624` 125/469/1ret@0x7d67f8；`0x7d60b5` 47/145/2ret@0x7d60d7,0x7d6145。三者**均无 IAT 站点**（call dword ptr [IAT] 计数为 0）。
- **两模板**：`0x7d6830` 与 `0x7d60b5` **同模板不同实例**（首条 cmp 读类别槽 → push 尺寸 + push 1 → call `0x7d3374` 分配 → call 装载器 → 失败释放 / 成功换块 / 空槽回指静态模板 + and dword [槽],0）。`0x7d6624` 是**异模板**：不调 `0x7d3374`，改用三个独立全局槽 `0xb78508`/`0xb7850c`/`0xb78510`，各以 `0x7daf28` 取一次（站点 `0x7d6649`/`0x7d6659`/`0x7d6669`，type 0xe/0xf/0x10，arg1 全 1）。
- **装载器**：`0x7d68fb` = MONETARY 装载器 **124 条 / 290 B / 1 ret @0x7d6a1c**，`0x7daf28` **15 次**，结构体分配 `0x30`、写入偏移 0xc..0x28（dword 区）+ 0x29..0x2e（byte 区）+ 0x2f（`add esi,0x2f` 后裸 push），**arg1=1 的 7 个 / arg1=0 的 8 个**。`0x7d6146` = TIME 装载器 **334 条 / 846 B / 1 ret @0x7d6493**，`0x7daf28` **43 次**，结构体分配 **0xac**、写入偏移 0x8 与 0xc..0xa4 的 4 字节栅格全覆盖、末字段 `add esi,0xa8` + 裸 push；**0xa8+4 = 0xac 与分配尺寸精确吻合**。
- **LCTYPE 全表**：三装载路径合计 **61 项，两两互异（unique=61，重复值集合为空）**；可用作「同一 LCTYPE 不写两个偏移」的反控。逐项三元组见 `_r215/v7_lctype.json`。
- 🔴 **类别状态槽数组 `0xb78298`（步长 4，下标 = LC_* 类别号）**：`+0x08`=LC_CTYPE、`+0x0c`=LC_MONETARY、`+0x10`=LC_NUMERIC、`+0x14`=LC_TIME。全 .text 引用该基址的指令**恰 3 条**：`0x7c8d2c`、`0x7cd697`、`0x7cddaf`（唯一索引形态 `lea ebx,[edi*4+0xb78298]`）。
- 🔴 **订正 R214 QZAC5**：精确 token 判据给出的 `[0xb782a0] R29/W0`、`[0xb782a4] R1/W0` 在**该口径下成立**，但**不能判定只读**——`0x7cdd5a` 经 `ebx` 用 `0x7cde03 mov dword ptr [ebx], eax`（装入）与 `0x7cde4a mov dword ptr [ebx], eax`（回滚）**间接写穿整个数组**。⇒ 四个类别槽**真实写点各 2 处，均为间接写**。今后普查此数组必须同时覆盖字面形态与 `[base+idx*4]` 形态。反控：`0x7cde03` 值来自 `0x7cddff movzx eax, word ptr [ebp-0x10]`，`0x7cde4a` 回滚值来自 `0x7cddc6 mov dword ptr [ebp-0x14], eax`（入栈原值）。
- **三 helper 定名**：`0x7d67f9`（27 条/55 B/1 ret@0x7d6818）= 十进制串原地归零器（`cmp 0x30`/`cmp 0x39` 双界 + `sub al,0x30` + 遇 `0x3b` 后缀左移）；`0x7d4bf0`（52 条/134 B/**4 ret**@0x7d4cc1/0x7d4cce/0x7d4cd7/0x7d4cdf）= strcpy 变体（魔数 `0x7efefeff`/`0x81010100` + 四路尾写）；`0x7c93e8` = free(void*)（`0x7cd9f5` 加锁 → `0x7cf7bd` 查块 → `0x7cf7e8` 归还 → `0x7cda56` 解锁）。
- **两套分配入口**：`0x7d3374`（56 条/141 B/1 ret@0x7d33fc）= calloc 包装，**乘数取入口 [esp+0x14] 与 [esp+0x20]**（cdecl 折算后，非第 1、2 实参），向上 16 字节对齐后用**未对齐乘积** `ebx` 与 `[0x87c584]=0x3f8` 比较分派：`<=` 走 `0x7cfb13`，`>` 走 `KERNEL32.dll.HeapAlloc [0x7e1278]`，成功后 `0x7d75e0` 清零。`0x7c9430`（6 条/18 B/1 ret@0x7c9441）= 另一分配入口（`push [0xb782c4]` + `call 0x7c9442`），**与 `0x7d3374` 调用站点集合不相交**。
- **静态模板三件套**：`[0x87d620]` 初值 `0x87d5f0`；`0x87d5f0/0x87d5f4/0x87d5f8` = `0x87d5e8`（串 `"."`）/`0xb78594`/`0xb78594`。`[0x87c1e0]` 初值 `0x87c1e8`；`0x87c1e8` 起 7 dword 指向 `Sun`/`Mon`/`Tue`/`Wed`/`Thu`/`Fri`/`Sat`。**`0xb78594` 在 `.data` 的 BSS 区（`.data` vsize 0x367be4 > rawsize 0x6c000，`r2o` 返回 None），只作立即数上界（`0x7db051 cmp esi,0xb78594`），内存写点 0 处**。
- **`0x7daf28` 的 62 个站点全分组**：MONETARY 装载器 15 + TIME 装载器 43 + LC_NUMERIC 3 + LC_CTYPE 1 = **62，无遗漏**，调用面完全被 locale 族包住。
- **判据**：主会话 `_r215/v6.py` 14 断言 0 FAIL、`v7.py` 5 断言 0 FAIL、`v8.py` 6 断言 0 FAIL、`v9.py` 5 断言 0 FAIL、`x1.py` **8 断言 0 FAIL**（对审计 #693 四条 FALSE 的独立复算）。执行员 `#690`（hy4，PASS=12 FAIL=2，两 FAIL 均为**卡面前提被实测推翻**）、`#691`（hy4，48 回合/6.13′，PASS=15 FAIL=2，无 OVERTIME，两 FAIL 同属卡面前提错：回边目标等于下界、`0xb78594` 写点 0）。审计 `#693`（deepseek 只读，`_r215/audit/a1.{py,txt}`）**16 TRUE / 4 FALSE**，主会话 `x1.py` 逐条复算后判定：**C6/C7/C14/C18 四条的 FALSE 均系审计自身判据瑕疵，不成立**——C7 报的 `0x7c8d2e`/`0x7cd699`/`0x7cddb2` 是**位移字段地址而非指令起始**（该三处字节解码为 `cwde`），X1 复算指令起始确为 `0x7c8d2c`/`0x7cd697`/`0x7cddaf`；C18 未折算 `push ebx`/`push esi`/`push edi` 造成的 esp 位移，X3 按 cdecl 折算后两乘数实为入口 `[esp+0x14]`/`[esp+0x20]`；C6 的数据依据由 X2/X2b/X2c 补齐（分类表第 k 槽回调指针恰为对应回调、名串前缀 `LC_` 自证、同一 `edi` 兼作 12 字节表索引与 4 字节槽索引）；C14 由 X4/X5 补齐（各有 **3 处** 0x7c93e8 站点、四点同构成立）。
- **落盘**：R14_COMMON §2.261 CR 保持 1081；GOAL §1311 CR 保持 337；LEAD_LOCK QZAD CR 保持 137；STATUS_BOARD 第 215 轮 CR 保持 0（开局 247 行 < 260 ⇒ 未归档，归档 CR 保持 2952）。
"""

b=open(P,'rb').read()
sha=hashlib.sha256(b).hexdigest(); cr=b.count(b'\r')
print('old CR=%d(exp %d) sha=%s(exp %s)'%(cr,CR_EXP,sha[:12],OLD_SHA[:12]))
assert cr==CR_EXP and sha==OLD_SHA
bak=os.path.join(BK,'GOAL_THREE_TARGETS_20261018.md.before_r215_s1311_%s.bak'%datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
fd=os.open(bak,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644); os.write(fd,b); os.close(fd)
assert hashlib.sha256(open(bak,'rb').read()).hexdigest()==sha
print('backup OK',bak)
add=body.encode('utf-8'); assert b'\r' not in add
open(P,'wb').write(b+add)
rb=open(P,'rb').read()
print('new CR=%d LF=%d bytes=%d sha=%s PREFIX_OK=%s'%(rb.count(b'\r'),rb.count(b'\n'),len(rb),hashlib.sha256(rb).hexdigest()[:12],rb.startswith(b)))
assert rb.count(b'\r')==CR_EXP and rb.startswith(b)
print('READBACK_OK=True')
