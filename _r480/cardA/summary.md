# S480-R480-A · SetLastError / GetModuleHandleA 静态 IAT 调用链取证结论

## 判定

| 槽 | 真实 ff15 call 站点 | ff25 尾调 thunk | 判定 |
|---|---|---|---|
| KERNEL32.SetLastError | `0x7D1467`（1 处） | `0x7DCED4` | **H2**：存在可复算的直接调用链，函数入口 `0x7D140B`，18 个 E8 入站；EAX/错误码来源仍只能追到寄存器/局部变量或常量指针，未取得跨函数定值 |
| KERNEL32.GetModuleHandleA | `0x48DD66`、`0x7CD8E3`、`0x7CEB04`（3 处） | `0x7C8404` | **H2**：存在多处直接调用链，`0x48DD66` 与 `0x7CEB04` 的参数压栈、返回值消费域清晰；`0x7CD8E3` 入口仍缺稳定证据 |

- H4（仅导入无站点）被实测否定：两个槽都有真实 `ff15` 间接 call。
- H3（仅单点静态不足）不是主判定：至少 SetLastError 与 GetModuleHandleA 的 2 个站点满足“真实 ff15 + 宿主函数可定位 + 参数/返回值消费域”的可复算链。
- 关键限制：`0x48DD66` 与 `0x7CD8E3` 的函数入口无法稳定判定（前者在 384 字节回看窗内无 ret/int3/E8 目标，后者无 E8 入站）；对其入口不预估。

## 1. PE 独立推导（未使用 0xBE 锚点）

- 文件：`ra2bench/gamemd.exe`
- sha256：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- ImageBase `0x400000`；`.text` RVA `0x1000` / Raw `0x1000` / RawSize `0x3E0000`；EP `0x3CD80F`

| 导入 | KERNEL32 idx | hint | FirstThunk(RVA) | OriginalFirstThunk(RVA) | IAT VA = Base + FT + idx*4 |
|---|---:|---:|---:|---:|---:|
| SetLastError | 121 | `0x271` | `0x3E10D0` | `0x793150` | `0x7E12B4` |
| GetModuleHandleA | 92 | `0x126` | `0x3E10D0` | `0x793150` | `0x7E1240` |
| HeapFree（正控） | 107 | `0x19F` | `0x3E10D0` | `0x793150` | `0x7E127C` |

IAT 推导与 pefile `imp.address` 逐项一致。两个目标槽的 idx/hint 也与调度卡期望值一致。

导入名称表附近字节（hint + 名称）：

- SetLastError：`71025365744c6173744572726f720000`（`02 71` + `SetLastError\0`）
- GetModuleHandleA：`26014765744d6f64756c6548616e646c65410000`（`01 26` + `GetModuleHandleA\0`）
- IAT 槽 16 字节：
  - SetLastError `7c0d41008c0d41009a0d4100ae0d4100`
  - GetModuleHandleA `3cfa400060fa400050fa400000fa4000`
- Lookup 槽 16 字节：
  - SetLastError `02467900124679002046790034467900`
  - GetModuleHandleA `22447900364479004844790058447900`

原始 6 字节全部与 IAT VA 直译一致：`ff15b4127e00`、`ff25b4127e00`、`ff1540127e00`、`ff2540127e00`。

## 2. 全 .text 裸锚扫描与正反控

扫描范围：`tb = raw[0x1000 : 0x1000+0x3E0000]`，模式 `FF 15 / FF 25 + IAT VA (little-endian)`，逐字节滑动指针。

| 槽 | ff15 命中数 / 地址 | ff25 命中数 / 地址 |
|---|---|---|
| SetLastError | 1：`0x7D1467` | 1：`0x7DCED4` |
| GetModuleHandleA | 3：`0x48DD66`、`0x7CD8E3`、`0x7CEB04` | 1：`0x7C8404` |
| HeapFree（正控） | 4：`0x7C9428`、`0x7CFAAC`、`0x7CFEA9`、`0x7D034F` | 1：`0x7DCE62` |

反控（两个目标槽全部为 0）：`IAT+1`、`IAT+2`、末字节置 `01`、值 `0xDEADBEEF`，对 `FF15`/`FF25` 各 4 组共 16 组，命中数全 0。HeapFree 正控 >0，证明扫描方法有效。

逐地址 capstone detail 解码：6 个站点全部为真实间接 call/jmp，操作数均为 `dword ptr [IAT VA]`；相邻字节流未出现数据误匹配。ff25 站点位于连续的 IAT 尾调表中（相邻 `ff25` 指向相邻 IAT 槽），是典型 import thunk，不是普通函数内调用点。

## 3. 站点上下文与消费域

### SetLastError

- `0x7D1467`：`call dword ptr [0x7E12B4]`（`ff15b4127e00`）
  - 后续 `8bc6 mov eax, esi` → `5f pop edi` → `5e pop esi` → `c3 ret`
  - 参数来自此前已压栈的 EAX（`SetLastError(dwErrorCode)` 的 stdcall 入参）；站点前的数值定值在 384 字节线性窗内被前驱 `ret` 打断，未取得跨函数常量。
  - 稳定函数入口 `0x7D140B`（前驱 ret 后首指令），E8 入站 18 次，示例：`0x7C9CCE`、`0x7CB49D`、`0x7CB4AA`、`0x7CB915`、`0x7CD4A5`、`0x7D168E`、`0x7D1697`、`0x7D4881`。
  - 不把紧随 ret 后的 `mov eax,[0x87C7A8]` / `cmp eax,-1` 当作该函数错误码来源；那属于下一函数。
- `0x7DCED4`：`jmp dword ptr [0x7E12B4]`，位于连续 thunk 表；入口候选 `0x7DCE62`（HeapFree 正控同表起点），E8 入站 0，视为尾调跳板。

### GetModuleHandleA

- `0x48DD66`：`call dword ptr [0x7E1240]`
  - 参数来自常量指针压栈 `push 0x81D80C`（调用前已在栈上，窗口可见其前一条 `call 0x4068E0` 与 `add esp,4`），返回 `test eax,eax` / `je 0x48DE0D`；随后 `push 0x81D80C; push eax; call [0x7E1250]`（第二次 API 调用，EAX 作为句柄参数），再 `mov esi,eax; test esi,esi`。
  - 模块句柄消费域清晰：返回句柄被测试并作为下一调用参数；最终 `esi` 承接第二次调用结果。
  - 入口仍缺稳定证据：384 字节回看窗无 ret/int3，且无 E8 目标落在该窗内可覆盖站点。
- `0x7CD8E3`：`call dword ptr [0x7E1240]`
  - 紧随 `push eax; call 0x6BB9A0`，返回写入 `mov [ebp-0x60],eax`，再 `push eax; call 0x7CBDDC`；模块句柄作为实参传入两个内部函数。
  - 入口仍缺稳定证据：前驱边界 `0x7CD80F`，E8 入站 0。
- `0x7CEB04`：`call dword ptr [0x7E1240]`
  - 函数入口 `0x7CEAFF` 处直接 `push 0x7F988C`，该常量指向字符串 `KERNEL32`（capstone detail + ASCII 解引用实测）；此前完整的 `push 0x7F9870` 不在本函数入口边界内，不作为本站点实参。
  - 稳定函数入口 `0x7CEAFF`（前驱 `ret` 于 `0x7CEAF9` 后首指令），E8 入站 1 次：`0x7C8F4B`。
  - 调用前可见 `c9 c3 33 c0 c9 c3` 等 ret/int3 片段；静态消费链完整。
- `0x7C8404`：`jmp dword ptr [0x7E1240]`，连续 thunk 表尾调；入口候选 `0x7C8362`，E8 入站 0。

## 4. 方法与边界

1. 只做 t628 本机静态取证；未启动 `gamemd.exe`，未做 Win32/DirectDraw 注入。
2. 全 .text 仅用 `bytes.find` 原始字节扫描；capstone `detail=True` 仅用于逐站点与紧邻小窗口解码，未对全段一次性开 detail。
3. 函数入口定位采用两类证据：`E8` 直接调用目标且中间无 ret/int3/jmp；或线性扫描前驱 ret/int3 后首指令。只有“单一候选 + E8 入站 >0”标为 `stable_entry=true`。
4. 未取得稳定入口的站点（0x48DD66、0x7CD8E3、两个 ff25 thunk）明确写“仍缺稳定证据”，不预估地址。
5. SetLastError 的 EAX 错误码常量未能跨函数定值：唯一站点里 EAX 是 stdcall 入参，函数前方被 ret 切断；这是本卡可复算证据的已知边界，不影响 H2 判定（真实 call 站点与宿主函数已复算）。

## 5. 复算命令与产物

```bash
cd /home/t628/projects/ra2-campaign-forge
python3 _r480/cardA/forensic.py
```

产物：

- `_r480/cardA/forensic.py`：一次运行输出全部 PE 推导、裸锚正反控、站点 detail、入口/E8、自测。
- `_r480/cardA/evidence.json`：完整结构化证据（含 sha256、导入槽字节、命中地址、控制组、上下文、provenance、入口、自测）。
- `_r480/cardA/summary.md`：本结论。

最终自测：`ALL_SELFTESTS_PASS = True`（sha256、3 个导入的 IAT 一致性、idx*4 公式、2 个卡的 idx/hint、16 组反控全 0、HeapFree 正控非零全部通过）。
