# R290 证据 · HouseClass 名册与本地玩家 HouseClass* 的选择链

## 0 · 本轮开局问题与判据

问题：`[0xa83d4c]`（本地玩家 HouseClass\*，R289 已证）在 0x68ace9 处由 `[0xa8022c]+idx*4` 取得，
这个 idx 到底是什么？

候选解释：
- E1：idx 是按名查表得到的索引（表内元素是 HouseClass\*，按 HouseClass 名字匹配 `Basic/Player`）。
- E2：idx 是固定常量 0（即"始终取第 0 号 House"）。

区分观察：如果 0x50c170 内部含逐字节字符串比较循环、返回命中下标、未命中返回 -1，且调用点
把 -1 改成 0，则 E1 成立；若调用点直接写常量 0、或 0x50c170 无搜索循环，则 E2 成立。
配套判据：名册容器若是 `DynamicVectorClass<HouseClass*>`，其 Items/Count 必须在构造函数里
分别写到 this+4 / this+0x10。

## 1 · 容器身份直证（`0xa80228` = DynamicVectorClass\<HouseClass\*\>）

| 事实 | 地址 | 字节 |
|---|---|---|
| 构造器写 vptr = 0x7e9ee4 | 0x4e6cfd | `c7052802a800e49e7e00` |
| 构造器清 Items | 0x4e6ce7 | `a32c02a800` |
| 构造器清 Count | 0x4e6d11 | `a33802a800` |
| 构造器置 Growth = 0xa | 0x4e6d07 | `c7053c02a8000a000000` |
| 构造器置标志 +0xc=1 | 0x4e6cf1 | `c6053402a80001` |
| 析构改 vptr = 0x7e9f04 | 0x4e6d28 | `c7052802a800049f7e00` |

RTTI 解析（vt−4 → COL，COL+0xc → type_info，type_info+8 → 名）：
- 0x7e9ee4 → `.?AV?$DynamicVectorClass@PAVHouseClass@@@@`
- 0x7e9f04 → `.?AV?$VectorClass@PAVHouseClass@@@@`（基类视图，同对象的 vptr 切换，不是第二个容器）

字段布局实测（this = 0xa80228）：+0 vptr / +4 Items(0xa8022c) / +8 Capacity(0xa80230) /
+0xc、+0xd 两个标志字节(0xa80234/0xa80235) / +0x10 Count(0xa80238) / +0x14 Growth(0xa8023c)。

## 2 · 查表成员 0x50c170

完整语义（两条 ret，无第三条路径）：

```
50c173  a13802a800      mov  eax,[0xa80238]      ; Count
50c184  7e72            jle  -> ret -1           ; 空表直接未命中
50c186  8b2d2c02a800    mov  ebp,[0xa8022c]      ; Items
50c18c  8b7d00          mov  edi,[ebp]           ; 元素 = HouseClass*
50c192  81c7f45f0100    add  edi,0x15ff4         ; 取 HouseClass 的 inline 名字
50c19a  f2ae            repne scasb              ; 求名字长度
...                     逐字节比较（0x50c1c2 cmp bl,[esi] / 0x50c1cf cmp bl,[esi+1]）...
50c1f1  83c504          add  ebp,4               ; 步长 4
50c1f4  3bd0            cmp  edx,eax ; jl 循环
50c1fb  83c8ff          or   eax,-1             ; 未命中
50c202  c3              ret
50c206  8bc2            mov  eax,edx            ; 命中：返回下标
50c20c  c3              ret
```

入参走 ecx，被 0x50c180 存入 [esp+0x10]，随后 0x50c1ba 载入 esi 并当作**字节串**比较
（0x50c1c2 `cmp bl,byte ptr [esi]`），函数体内没有任何 `[ecx+off]` 对象字段读取。
⇒ ecx 是待查名字符串指针，不是 this 对象指针。

全语料直接调用点 8 处：0x41b17d / 0x44f8a8 / 0x4752ad / 0x51fb6d / 0x6877e9 / 0x68789b /
0x68acd4 / 0x74330f。其中 7 处紧跟 `cmp x,-1`；唯一不判空的 0x4752ad 把返回值当**移位位数**
（0x4752b7 `mov ecx,eax` / 0x4752b9 `shl edx,cl`），不构成数组下标，故不存在 -1 索引。

## 3 · 调用点 0x68acb3..0x68ad25（本轮的整链）

```
68acaa  a138b2a800      mov  eax,[0xa8b238]     ; 游戏模式
68acaf  85c0            test eax,eax
68acb1  754c            jne  0x68acff           ; 非 0 模式走另一条建屋路径
68acb3  8d4c2424        lea  ecx,[esp+0x24]     ; 目标缓冲
68acb7  6a14            push 0x14               ; 长度 20
68acb9  51              push ecx                ; 缓冲
68acba  68649f8800      push 0x889f64           ; 默认值 = 空串
68acbf  68a4bf8200      push 0x82bfa4           ; "Player"
68acc4  689cbf8200      push 0x82bf9c           ; "Basic"
68acc9  8bcf            mov  ecx,edi            ; this = INI 对象
68accb  e840dde9ff      call 0x528a10           ; 通用 INI 读
68acd0  8d4c2424        lea  ecx,[esp+0x24]
68acd4  e89714e8ff      call 0x50c170           ; 按名查 House 下标
68acd9  83f8ff          cmp  eax,-1
68acdc  7502            jne  0x68ace0
68acde  33c0            xor  eax,eax            ; 未命中 -> 下标 0
68ace0  8b152c02a800    mov  edx,[0xa8022c]
68ace6  8b0482          mov  eax,[edx+eax*4]
68ace9  a34c3da800      mov  [0xa83d4c],eax     ; 本地玩家 HouseClass*
68acee  8b4034          mov  eax,[eax+0x34]
68acf1  8b88b8000000    mov  ecx,[eax+0xb8]
68acf7  898e741c0000    mov  [esi+0x1c74],ecx
68ad0c  c682ec01000001  mov  byte [edx+0x1ec],1
68ad18  c680ed01000001  mov  byte [eax+0x1ed],1
68ad25  c781f456000000000000  mov dword [ecx+0x56f4],0
```

字符串校验：0x82bf9c = `Basic`，0x82bfa4 = `Player`，0x889f64 = 空串（默认值时 0x528bbb
`c60700` 向目标缓冲写单个 NUL）。

`0x528a10` 是通用 INI 读：5 个显式实参 + ecx=this，全语料 650 个调用点；内部对第 4 参数
（目标缓冲）做判空（0x528a18 载入 [esp+0x28] 后 0x528a1c 比较），对第 5 参数（长度）做
`cmp [esp+0x2c],2 / jl` 下限门禁。

## 4 · HouseClass 的 inline 名字字段 +0x15ff4（21 字节）

| 事实 | 地址 | 字节 |
|---|---|---|
| 构造器清首字节 | 0x4f5d41 | `889df45f0100` |
| 名字之后的下一个字节字段 +0x16009 | 0x4f5d4d | `889d09600100` |
| 0x4f62f8 拷贝 5 个 dword | 0x4f62e9 `b905` / 0x4f62f8 `f3a5` | 20 字节 |
| 0x688038 拷贝 5 个 dword + 1 字节 | 0x68802d `b905` / 0x688038 `f3a5` / 0x68803a `a4` | 21 字节 |

0x16009 − 0x15ff4 = 0x15 = 21，与"20 字符 + NUL"、与 INI 读长度 0x14 三者互洽。

## 5 · 两条建屋路径

- 0x687f10（调用点 0x68745e、0x68acff）：循环按 `[0xa8da78]` 名册逐项 `call 0x7c8e17` 分配
  0x160b8 字节对象、`call 0x4f54a0` 构造，随后按模式分流填名：
  - `[0xa8b238]==4`（0x687fce `cmp dword [0xa8b238],4` / 0x687fd5 `jne 0x68804a`）：
    落在 **jne 目标 0x68804a**，使用字面量 0x83dc8c = `<human player>`
    （0x68804a `mov edx,0x83dc8c` / 0x68804f `test edx,edx` / 0x688059 `push 0x14` /
    0x68805b push 字面量 / 0x68805f push 目标缓冲 / 0x688065 `call 0x7c91d0`）；
  - 其它模式才走 0x687fd7 分支：`0x7b66d0`（UTF-16 串构造）→ `0x7b7f90`（宽度转换）→
    `0x7b6760`（释放中间串）→ `0x7b5400`（取指针，空则回 0x889f64 空串）→ 0x688012 `call 0x7c91d0`。
  - **注意方向**：R289 起的叙述把这句写成「模式 4 用 INI 名」，实测相反 —— 模式 4 是
    `<human player>` 固定字面量（战役/单机），其它模式才用 INI 的 `[Basic] Player`。
  两条分支在同一地址 `[ebp+0x15ff4]` 上落名（0x68801f 与 0x688072 均 `lea eax,[ebp+0x15ff4]`）。
- 0x689e90（调用点 0x687853）：序言 `push ebp / mov ebp,esp / and esp,-8 / sub esp,0x34`，
  体内按表读 INI 键（0x689eb9 push 0x83de70 = `StartX`、0x689ebe push 0x83de68 = `Header`、
  0x689ed5 push 0x83de60 = `StartY`），并在 0x68acff 处回调 0x687f10。
  即 0x689e90 是「读地图/战役 House 配置（StartX/StartY）」的包装，0x687f10 才是建屋主体。

模式全局 0xa8b238：30 个 `mov dword ptr [0xa8b238],` 写站点，立即数值集合 {0,3,4,5}；
全语料 117 处 `cmp dword ptr [0xa8b238],4`，0 处与 0 比较。

## 6 · 0xa83d4c 生命周期

`mov dword ptr [0xa83d4c],` 全语料 4 处，无其它写入形态：

| 地址 | 字节 | 值 | 函数入口 | 性质 |
|---|---|---|---|---|
| 0x52d9de | `891d4c3da800` | ebx（前 0x52d9c4 `xor ebx,ebx`） | 0x52d9a0 | 每局重置清零 |
| 0x685231 | `891d4c3da800` | ebx（前 0x68522f `xor ebx,ebx`） | 0x685120 | 每局重置清零 |
| 0x688109 | `892d4c3da800` | ebp = 0x4f54a0 返回值 | 0x687f10 | 建本地 House |
| 0x68ace9 | `a34c3da800` | eax = 名册元素 | 0x689e90 | 按名选定 |

两个非零写点后 8 条内各有标志位置 1（0x68810f `+0x1ed=1`；0x68ad0c `+0x1ec=1`、
0x68ad18 `+0x1ed=1`）。0x688109 受 0x688107 `jne 0x688116` 门控，条件是 [esp+0x10]==0；
[esp+0x10] 在循环头 0x687f66 置 −1、在 0x687f88 被选中索引覆盖（0x687f97 载入后用于
0x687fa0 `mov ebx,[esi+eax*4]`），因此该门控等价于"选中的是名册第 0 项"。

## 7 · 0x50b6f0 三返回谓词（实参 HouseClass*）

```
50b6f0  a138b2a800   mov eax,[0xa8b238]
50b6f5  85c0         test eax,eax
50b6f7  751d         jne 0x50b716
50b6f9  8a81ec010000 mov al,byte [ecx+0x1ec]
50b6ff  84c0/750c    test/jne -> 返 1
50b703  8a81ed010000 mov al,byte [ecx+0x1ed]
50b70d  33c0c3       xor eax,eax ; ret      （两标志皆 0 -> 0）
50b710  b801000000c3 mov eax,1 ; ret
50b716  8b154c3da800 mov edx,[0xa83d4c]
50b71e  3bca0f94c0   cmp ecx,edx ; sete al ; ret   （模式非 0：与本地 House 同一性）
```

217 个直接调用点；该地址全语料 0 处立即数引用（不进任何 vtable，纯普通函数）。

## 8 · +0x1ec / +0x1ed / +0x1ee 跨类复用

对象写站点（排除 [esp+..] 栈局部）：+0x1ec 13 处、+0x1ed 5 处、+0x1ee 8 处。
+0x1ed 与 +0x1ee 全部为 byte 宽度；+0x1ec 混合 byte/dword（4 byte + 9 dword）。
按"所属函数首条 RTTI 立即数写"归属，+0x1ec 跨 5 个名字：
`DynamicVectorClass@PAVTagClass`、`ObjectTypeClass`、`XSurface`、
`TypeList@PBVVoxelAnimTypeClass`、以及无法归属者。⇒ 该偏移是多类复用，不是 HouseClass 专属字段；
一致性检查：全量偏移扫描里 +0x1f0 的写站点数为 14，与 +0x1ec 的 13 不同，说明扫描是按偏移精确匹配。

## 9 · 复算与门禁

- `_r290/m02_final.py` 35 PASS / 0 FAIL（链式 4 组 + 负控 4 条）
- `_r290/m03_offsets.py` 17 PASS / 0 FAIL（偏移归属 + 谓词 + 模式全局 + 生命周期 + 负控）
- `_r290/m04_namechain.py` 21 PASS / 0 FAIL（本轮开局问题的判据链）
- 三份脚本均只读 `_r281_lead/insn.tsv` 与 `_r287b/lib.py`，未重扫 .text、未开 detail、无孤儿进程
- `check_disc.py`（R166）exit 0；C16 345 节全钉 unpinned 0；C19 `6de76442/531303/R17_R131_FACTINDEX_V646`；C20 三路一致
- 交叉工具链：`i686-w64-mingw32-objdump` 对 0x68acb3..0x68ad70 的逐条输出与 Capstone 完全一致
  （0x68acd4 `call 0x50c170`、0x68ace9 `mov %eax,0xa83d4c` 等 33 条）

## 10 · 跨家族审计 #1070 与复算采纳

审计（deepseek-v4.1-flash，只读，产物 `_r290c/AUDIT_REPORT.md` 28 369 B）逐项复算 7 条命题：

| 命题 | 判定 |
|---|---|
| P1 0x50c170 按名查索引（两 ret / 步长 4 / 名字偏移 0x15ff4） | CONFIRMED（比较对象是名字字段的栈拷贝，措辞微调） |
| P2 8 调用点 / 7 处判 -1 / 0x4752ad 用移位 / -1 不作下标 | CONFIRMED（另指 2 处 `jg` 上界 +1 风险） |
| P3 0xa80228 容器身份与六偏移 | CONFIRMED（+8 Capacity 语义来自 YRpp 约定） |
| P4 0xa83d4c 写站点 | **PARTIAL**：4 个直接 mov 无误，漏一条间接写路径 |
| P5 0x50b6f0 三返回 / 217 调用 / 0 立即数引用 | CONFIRMED |
| P6 +0x1ec/+0x1ed/+0x1ee 计数与宽度 | **PARTIAL**：计数 CONFIRMED，类归属判据 REFUTED |
| P7 0xa8b238 30 写 / 值集合 / 117 处 ==4 | CONFIRMED（==0 口径需放宽） |

主会话 `_r290/m05_audit_recalc.py` 15 项 PASS / 0 FAIL 逐条复算，采纳两条订正：

1. **0xa83d4c 写站点实为 5 条**。间接路径：0x67fa04 `push 0xa83d4c` + 0x67fa09 `push 0xb0c110`
   + 0x67fa0e `call 0x6cf240`，被调方 0x6cf242 `mov edi,[esp+0x10]` 取指针、0x6cf2a8
   `c7 07 00 00 00 00` 经 edi 写 0。另 0x67f802 / 0x67f9f3 两处 push 该地址交给
   `call dword ptr [ecx+0xc]` 的虚调用（0x67f9f9），属地址外传点而非本层写。
2. **+0x1ec 类归属判据替换**。原「所属函数首条 RTTI 立即数写」在 0x4f54a0 上取到 0x4f54cf 的
   0x7ea5a4（DynamicVectorClass@PAVTagClass，成员子对象），而类 vptr 是 0x4f5dcc 的 0x7ea8a0
   （.?AVHouseClass@@，且 0x4f56e5..0x4f5dcc 之间 0 条 ret）⇒ 0x4f56e5 归属 HouseClass。
   新判据 = 宽度冲突（HouseClass 侧 byte 写 vs 0x5f7134/0x6112ec/0x665916/0x669805/0x6f2cd5 的
   dword 写）+ `call dword ptr [reg+0x1ec]` 形态（60 处）。

未被采纳的审计风险两条，复算判无害或如实登记：

- 0x6877f9 / 0x6878ab 用 `jg`（`7f 14`）而非 `jge`，名义上有 idx==Count 的 +1 越界读；
  但 0x50c170 只可能返回 0..Count−1 或 −1，且 −1 已在 0x6877f1 / 0x6878a3 被 `je` 拦走
  ⇒ idx==Count 不可达。
- 0xa8b238 的「0 处 ==0 比较」按字面成立，但存在 16 处与 ebx、16 处与 ebp、10 处与 esi、
  8 处与 edi 的寄存器 RHS 比较（RHS 普查 4:117 / ebx:16 / ebp:16 / esi:10 / edi:8 / 1:5 / 5:4 /
  3:3 / 2:1）；本表数字不改，口径风险记入 limitations。

## 11 · FACT_INDEX 升版 V646 → V648 与证据断链修复

- V647（539091 B / sha 5625a249）：F60 追加 R290 组第 (1)..(9) 段。
- V648（541185 B / sha 660ae46a）：按审计订正改写 (8) 的类归属判据与 (7) 的写站点口径，
  并新增 (10) 审计采纳段。两版均先建目录后改指针。
- 五处指针同步重钉：`_r160/facts_floors.py` 的 EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / MASTER_SHA256、
  `_r161/gate_runner.py` 的 LEDGER、`FACT_INDEX_CURRENT.md` 的版本目录 / 相对路径 / sha256 / 字节数 / 行数。
- **证据断链修复**：`facts_floors.py` D7 首跑 FAIL `lost items = 44 != 43`，缺的是
  `lead/next_re_20261117_r14/_cards/R282-C-AUDIT.md`（R282 轮派单卡，现盘缺失）。
  该文件在只读发布副本 `/home/t628/projects/ra2-campaign-forge-publish/` 中存在且
  与同批其他 R282 卡（A-SLOTSRC / B-OFF5518 / AUDIT / D-AUDIT）在两棵树间逐字节相同，
  故按原字节恢复（4742 B / sha 594233a45898ab8c…），D7 回到 lost_items 43 / lost_uniq 16。
- 门禁终态：`check_disc.py` exit 0（C16 346 节全钉 unpinned 0、C19 660ae46a/541185/V648、
  C20 三路一致）；`facts_floors.py` exit 0（D0/D5/D6/D7/D8/D9/D10 全绿）。
