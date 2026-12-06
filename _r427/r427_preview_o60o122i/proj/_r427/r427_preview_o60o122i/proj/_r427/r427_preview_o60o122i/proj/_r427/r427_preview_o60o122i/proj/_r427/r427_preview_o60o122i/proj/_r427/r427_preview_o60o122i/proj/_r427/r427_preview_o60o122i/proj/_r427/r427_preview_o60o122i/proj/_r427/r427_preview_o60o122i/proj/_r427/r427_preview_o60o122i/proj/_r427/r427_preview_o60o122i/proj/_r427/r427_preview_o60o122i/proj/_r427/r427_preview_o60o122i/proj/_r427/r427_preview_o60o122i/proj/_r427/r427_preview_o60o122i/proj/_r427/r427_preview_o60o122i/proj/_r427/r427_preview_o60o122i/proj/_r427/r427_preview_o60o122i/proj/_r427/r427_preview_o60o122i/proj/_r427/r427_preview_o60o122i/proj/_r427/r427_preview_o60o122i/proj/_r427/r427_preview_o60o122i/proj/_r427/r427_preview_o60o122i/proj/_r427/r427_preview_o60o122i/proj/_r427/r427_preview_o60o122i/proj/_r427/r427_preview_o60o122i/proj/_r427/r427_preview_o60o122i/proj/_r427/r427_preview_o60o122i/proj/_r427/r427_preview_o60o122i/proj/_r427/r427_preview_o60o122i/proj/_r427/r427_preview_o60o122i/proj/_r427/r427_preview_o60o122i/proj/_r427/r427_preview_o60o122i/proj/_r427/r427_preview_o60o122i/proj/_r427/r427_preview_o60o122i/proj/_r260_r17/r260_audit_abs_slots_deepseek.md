# R260 审计（只读复核）：177 个 .data 绝对地址槽 = 静态全局对象的地址

- 角色：audit / 家族 deepseek / model work/cn:deepseek-v4.1-flash
- 目标：`ra2bench/gamemd.exe`，PE32，ImageBase 0x400000，sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- 方法：capstone 5.0.7 线性反汇编 + skipdata（detail=False），全 .text 一次流式过；仅读，未写仓库任何文件。
- 段事实（pefile）：`.text` va 0x401000 rawlen 0x3e0000 vsize 0x3df38d；`.data` va 0x812000 raw 0x812000..0x87e000（0x6c000）但 vsize 0x367be4 → **0x2fbbe4 字节为零初始化尾巴**；虚表集 1214 项，0x7e1668..0x7fa498。
- 反汇编覆盖：1392592 条（含 65 段 skipdata），覆盖 0x401000..0x7e038d = 整个 .text vsize，无空洞。

## 结论总表

| 主张 | 裁定 | 我实测 |
|---|---|---|
| 1 写侧计数 1934/341/177/171 | **CONFIRMED** | 1934 / 341 / 177 / 171（簇直方图 {1:165, 2:6}，最大簇 2） |
| 2 静态性（0x812000 表 + 循环体） | **CONFIRMED**（两处措辞需订正） | push 立即数与循环字节逐字节吻合；表 1 实为 3945 dword（首元素 0）；表 2 跨度 5 dword |
| 3 ctor 在启动表里 171/172，唯一例外 0xabfda0 | **171 = CONFIRMED；"172" 不可复现；"唯一例外" REFUTED** | 表内 171/177；启动表规则下例外 **6 个**，非 1 个；表 ∪ atexit 表 = **177/177** |
| 4 this 证据 164/177、5213、负控 0/177 | **5213 与 164/177 CONFIRMED；负控 "0/177" 不可稳定复现** | 5213 / 164；20 次随机负控得 0..13（均值≈3.7），非恒 0 |
| 5 读取侧 18939/457/127/直方图/负控 0 | **CONFIRMED**（须注明基数寄存器限 edx） | 18941 / 457 / 127 / {0x10:255, 0x8:198, 0x0:2, 0xc:1, 0x48:1} / 负控 20 次全 0 |
| 6 "槽 = 对象基址" | **需弱化（PLAUSIBLE，附 1 条字节反例）** | 176/177 成立；0x884d00 = 0x87f7e8 + 0x5518，是子对象 |

---

## 主张 1：1934 / 341 / 177 / 171 —— CONFIRMED

- 形态 'mov DWORD PTR ds:<abs>,imm32' 对齐条数 = **1934**（insn.size==10 且 bytes[0:2]==c7 05，全 .text）。
- 其中 imm32 ∈ 1214 虚表集 = **341**。
- 341 条写到 **177** 个不同 .data 目标（distinct (dst,imm) = 328，说明 13 个目标被两个不同 vptr 写过）。
- 177 个目标按 4 字节无间隔聚类 = **171** 簇，直方图 {1:165, 2:6}（165 + 6×2 = 177 ✓）。

补充事实（作者未述，支持其结论）：
- 177 个槽地址区间 **0x87f5d8..0xb77f78**，全部 > .data 文件映像末端 0x87e000，即**全部落在 .data 的零初始化尾巴里**。这正好解释为何文件里看不到任何 vptr——vptr 只在运行期由 ctor 装入。
- 每槽写次数直方图 {1:22, 2:152, 3:2, 9:1}（9 次的是 0xabfda0）。
- 原始字节里 `c7 05` 出现 **1971** 次，比 1934 多 37 次（落在指令中部/未对齐处）。作者报的 1934 是"对齐解码"口径，正确；若有人用裸 grep 会得到 1971 而对不上。

最小复算命令：
```bash
python3 - <<'EOF'
import pefile,json
from capstone import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase
s={x.Name.decode().rstrip('\0'):x for x in pe.sections}
r=open('ra2bench/gamemd.exe','rb').read();t=s['.text']
tb=r[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData];tva=IB+t.VirtualAddress
V={i['V'] for i in json.load(open('_r255_r17/m7.json'))}
md=Cs(CS_ARCH_X86,CS_MODE_32); W=[]
for i in md.disasm(tb,tva):
    if i.size==10 and i.bytes[:2]==b'\xc7\x05':
        W.append((int.from_bytes(i.bytes[2:6],'little'),int.from_bytes(i.bytes[6:10],'little')))
vw=[w for w in W if w[1] in V]; tg=sorted({w[0] for w in vw})
cl=1
for a,b in zip(tg,tg[1:]):
    if b-a!=4: cl+=1
print(len(W),len(vw),len(tg),cl)   # -> 1934 341 177 171
EOF
```

## 主张 2：启动表与循环体 —— CONFIRMED（两处措辞订正）

逐字节核对（0x7cbdb8 起）：

```
0x7cbdba  push 0x815dbc        ; 68 bc5d8100
0x7cbdc4  call 0x7cbed3        ; e8 0a010000
0x7cbdc9  push 0x815da4        ; 68 a45d8100
0x7cbdce  push 0x812000        ; 68 00208100
0x7cbdd3  call 0x7cbed3        ; e8 fb000000
0x7cbdd8  add  esp,0x10
```

（注意：0x7cbdc4 的两个 push 在其上方 0x7cbdba/0x7cbdbd 之前的 0x7cbdb8 call eax 之后；cdecl 参数序为 end, begin。）

0x7cbed3 循环体：

```
0x7cbed3  push esi
0x7cbed4  mov  esi,[esp+8]          ; begin
0x7cbed8  cmp  esi,[esp+0xc]        ; end   <-- 边界比较
0x7cbedc  jae  0x7cbeeb
0x7cbede  mov  eax,[esi]
0x7cbee0  test eax,eax
0x7cbee2  je   0x7cbee6
0x7cbee4  call eax
0x7cbee6  add  esi,4
0x7cbee9  jmp  0x7cbed8
0x7cbeeb  pop  esi
0x7cbeec  ret
```

主张给出的 `mov eax,[esi] / test / je +2 / call eax / add esi,4` **完全吻合**，"逐个调用非零元素、遇界停止"成立，且边界判据是 `cmp esi,[esp+0xc]; jae`（[begin,end) 半开区间）。

两处订正：
1. 表 1 范围 [0x812000, 0x815da4) = **3945 个 dword**，不是 3944；首元素 `0x812000 = 0`，其余 **3944 个非零且全部落在 .text**（0x403ce0..0x7bc950，全不重复）。作者用"push 0x812000 与 push 0x815da4 定界"是对的，只是首个 dword 是空位/终止哨兵。
2. "0x815da8..0x815dbc 的 4 元素表"：该跨度是 0x14 字节 = **5 个 dword** = `[0x0, 0x7c979c, 0x7cb33d, 0x7d386a, 0x7d9fac]`。因循环跳过 0，**实际被调用的确实是 4 个**，只是字面上是 5 槽。表 2 终止符 0 在 0x815dbc。启动集合并大小 = 3944 + 4 = **3948**。

## 主张 3：171/172 与"唯一例外" —— 171 CONFIRMED，"172" 不可复现，"唯一例外" REFUTED

- 函数切分按作者规则（ret/retf/hlt/int3/无条件 jmp 切块 + jmp 转发 thunk 独立成块 + 去前导 nop/int3 填充），得 47110 块。
- 341 条槽写分布到 313 个不同入口函数。
- **171 个槽至少有 1 个槽写的入口函数落在启动表中 = 171/177**，与作者数完全一致（CONFIRMED）。
- 但 341 个槽写站点中只有 179 个的入口在启动表里（其余 162 条来自非启动表登记的函数），"172 个有构造期绝对形态写"这个中间量我复现不出来：我的读法是 **177/177 个槽都有 vtable 绝对形态写**，171 是"启动表登记"口径的数，172 则无对应口径。建议作者把 172 的来源写清。

**REFUTED："唯一的例外是 0xabfda0"**。按作者的启动表规则，例外是 **6 个**：

| 槽 | 槽写入口函数 | 在启动表 | 在 atexit 表 |
|---|---|---|---|
| 0x87f7e8 | 0x40d1b0 | 否 | **是** |
| 0x884d00 | 0x40d1b0 | 否 | **是** |
| 0xa83d24 | 0x4e7e50 | 否 | **是** |
| 0xa8ece0 | 0x4e7de0 | 否 | **是** |
| 0xac4f58 | 0x6429a0 | 否 | **是** |
| 0xabfda0 | 0x5d5ac0（主）+ 0x5d5b20/0x5d5e10/… | 否 | **0x5d5b20 是** |

（atexit 表判据：`push <fn>` 紧接 `call 0x7c978a`；该函数共 336 个调用点、登记 68 个函数。）

所以：
- 严格"启动表"口径：**171/177**，例外 6 个 —— 作者的"171"对，"唯一的例外"错。
- "启动表 ∪ atexit 表"口径：**177/177，例外 0 个**。作者漏掉了 atexit 这条登记通道。
- 作者的**字面主张**（0xabfda0 是唯一例外）被证伪；但**精神**部分成立：唯一一个其**主构造函数**（0x5d5ac0，唯一调用者 0x5d7d22）在两条登记通道里都不出现的槽，确实只有 0xabfda0（它的另一次写 0x5d5b28 来自 atexit 登记的 0x5d5b20）。
- 另：151 个非启动表入口函数中有 141 个在 ±64B 内存在一个启动表地址，说明大量"非登记入口"只是同一函数体的填充偏移切块差异，不是真的没登记。

## 主张 4：this 证据 —— 5213 与 164/177 CONFIRMED；负控 "0/177" 不可稳定复现

- 全库 `mov ecx,imm32` 站点 = 13041；其中 imm 落在 177 槽上 = **5213**（CONFIRMED，精确）。
- 命中槽数 = **164/177**（CONFIRMED，精确）。
- 未命中的 13 个槽：0x884d00, 0x887064, 0x8870cc, 0x887134, 0x88718c, 0x887214, 0x89f524, 0xa83d24, 0xa8e8c8, 0xa8efc8, 0xabefd8, 0xb2d7f0, 0xb2d928。
- 严重集中：**0x87f7e8 独占 3693/5213（70.8%）**，top5 合计 4371（83.9%），只被引用 1 次的槽有 18 个。所以"5213 处"这个量级实际由极少数槽支撑，写结论时不宜当作 164 个槽各 30 余次的均匀分布。
- **负控不成立**：作者报"177 个随机 .data 对齐地址 0/177"。我用同一定义跑 20 次独立随机：file-backed .data 得 `0,9,6,2,2,4,0,1,5,1,1,1,0,4,13,1,1,1,1,10`（均值≈3.7，最大 13），whole-.data 得 0..1。均匀期望值 19.5。也就是说 **0 只在约 30% 的种子下出现**，作者拿到的是单种子幸运值。数量级差异（5213 vs ~4）依然压倒性，结论方向不变，但"负控 = 0"这个具体数字不该写进台账。

## 主张 5：读取侧 —— CONFIRMED，但必须补一条口径说明

- `call/jmp dword ptr [reg(+disp)]` 形态：我解码得 **18941** 条（作者 18939，差 2，属反汇编边界差异）。裸字节口径（ff /2,/4 且 modrm 为内存、无 SIB、非 disp32 绝对）会得 26864，所以作者用的必然是解码口径。
- 严格站点规则（同一块内向前回溯遇 `mov reg,ds:<槽>` 且中间无 call、无对 reg 的其他写）：
  - **不限基数寄存器 = 560 站点 / 136 槽**，disp {0x0:2, 0x8:285, 0xc:3, 0x10:269, 0x48:1}
  - **限 base = edx = 457 站点 / 127 槽**，disp **{0x10:255, 0x8:198, 0x0:2, 0xc:1, 0x48:1}** —— 与作者逐项吻合（255+198+2+1+1 = 457 ✓）
  - 限 base = eax = 103 站点 / 74 槽，disp {0x8:87, 0xc:2, 0x10:14}
- 即：**作者报的 457/127/直方图是"base 寄存器 = edx"的子集口径**，作者没写出这个限定。这不是造数，但复算者按字面"遇 mov reg 即可"会得 560/136 而以为对不上。建议补"（base=edx）"。
- 负控：同一规则下 20×177 随机 file-backed .data = 全 0（20/20），whole-.data 有 1 次得 1。**作者负控 0 成立**（此处方向与主张 4 相反，说明严格规则确实有强鉴别力）。

## 主张 6：分类学结论 —— 需要弱化，并给出一条具体字节证据

主张原文已含"（或静态全局对象内的子对象地址）"，这个措辞本身**成立**；但更强的表述"槽地址本身就是对象地址"必须弱化为"**176 个槽是对象基址，1 个槽是子对象地址**"。字节证据如下。

### 反例：0x884d00 是 0x87f7e8 + 0x5518 的子对象

```
0x40d1b0  push esi
0x40d1b1  push edi
0x40d1b2  mov dword ptr [0x87f7e8], 0x7e1964   ; c705 e8f78700 64197e00
0x40d1bc  mov dword ptr [0x884d00], 0x7e195c   ; c705 004d8800 5c197e00
```

`_r255_r17/m7.json` 中：
- `0x7e1964` → voff = **0**，`.?AVMouseClass@@`（基址表）
- `0x7e195c` → voff = **21784 = 0x5518**，`.?AVMouseClass@@`（同一类的子对象表）

且 `0x87f7e8 + 0x5518 = 0x884d00`，**两个槽都是本批 177 槽的成员**。同一函数 0x40d1b0 先装基址表、再装位于 base+0x5518 的子对象表。这与"槽 = 对象基址"直接冲突，而与"槽 = 静态子对象地址"一致。

旁证：`mov ecx,0x87f7e8` 有 **3693** 处，`mov ecx,0x884d00` 有 **0** 处 —— 代码从不把 0x884d00 当 this，它正是主张 4 那 13 个未命中槽之一。若把 0x884d00 报成"静态全局对象基址"，会与 3693:0 的 this 用法矛盾。

### 支持面（为什么弱化只需 1 项，而不是推翻）

- 341 条槽写里 **340 条装入 voff = 0 的基址表**，只有上述 1 条（0x40d1bc）装入 voff = 0x5518。而 m7 里 voff ≠ 0 的条目有 260/1214，说明子对象表在清单中并不稀缺、却几乎没被这些槽使用 → 176/177 的"槽 = 对象基址"是很强的。
- 相邻 4 字节槽对（6 组）装入的都是**同类族但不同层**的基址表，例如：
  - 0x887064/0x887068 → 0x7e1b04 `.??_C@…` 实为 `. ?AVGenericList@@` / 0x7e1b0c `.?AVGenericNode@@`
  - 0xb0c110/0xb0c114 → 0x7f4108 `.?AVSwizzleManagerClass@@` / 0x7f4134 `.?V?$DynamicVectorClass@VSwizzlePointerClass@@@@`
  这些是"宿主 + 内嵌容器"式的并列全局，不是子对象偏移，故不构成额外弱化点。
- 177 个槽全部位于 .data 零初始化尾巴（≥0x87e000），且没有任何 `a3`/`89 05` 形态把运行期指针写进这些槽（0 处），说明它们只被 vptr 绝对形态写触碰。

### 因此对主张 6 的裁定

- "177 个槽是静态全局对象（或对象内子对象）的地址" —— **CONFIRMED**（静态证据充分）。
- "槽里存的不是对象指针、槽地址本身就是对象地址" —— 对 **176 个槽 CONFIRMED**，对 **0x884d00 REFUTED**（它是 0x87f7e8 内 +0x5518 的子对象）。
- 台账写法建议：`177 槽 = 176 个静态全局对象基址 + 1 个子对象地址（0x884d00 = MouseClass 全局 0x87f7e8 的 +0x5518 子对象）`。

---

## 复算最小命令（六条主张一锅端）

```bash
# 前置：确认目标文件与清单
sha256sum ra2bench/gamemd.exe            # 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
python3 -c "import json;d=json.load(open('_r255_r17/m7.json'));print(len(d),hex(min(i['V'] for i in d)),hex(max(i['V'] for i in d)))"
# -> 1214 0x7e1668 0x7fa498
```

主张 1/4 的完整可复算脚本见本卡上方"主张 1 最小复算命令"（输出应为 `1934 341 177 171`）。
主张 4 的 5213/164 用同一脚本把 `i.size==10 and i.bytes[:2]==c7 05` 换成 `mnemonic=='mov' and op_str 以 'ecx, 0x' 开头` 即可。
主张 5 的 457/127 必须显式限定 base 寄存器为 edx，否则得 560/136。
主张 2 直接用 `i686-w64-mingw32-objdump -d -M intel --start-address=0x7cbdb8 --stop-address=0x7cbef0 ra2bench/gamemd.exe` 即可见全部 push/call 立即数与循环体。
主张 3 的 6 个例外可直接以 `0x40d1b0 / 0x4e7e50 / 0x4e7de0 / 0x5d5ac0 / 0x6429a0` 在启动表（[0x812000,0x815da4) 与 [0x815da8,0x815dbc)）中查找，均不在；再用 `push <fn>; call 0x7c978a` 查 atexit 表，前四个与 0x5d5b20 均在。
主张 6 的字节证据：`0x40d1b2`/`0x40d1bc` 两条 `c7 05`，配合 m7 中 0x7e1964(voff=0) 与 0x7e195c(voff=0x5518)，且 0x87f7e8+0x5518=0x884d00。

## 收口

- 未修改仓库任何受管文件；/tmp 下脚本（r260_audit*.py、r260_probe*.py、r260_final.py）为只读取证用，均单次 timeout 完成后退出。
- 无残留后台进程（实测无 `python3 /tmp/r260*` 存活；全程未使用 pkill/kill -f）。
- 内存纪律：未开子代理（本轮为主会话/单代理只读复核）；反汇编全程 detail=False 流式，未驻留 Capstone 明细对象。
