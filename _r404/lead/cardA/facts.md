# R404 Card A · IStream 字段 [esi+0x7c] 写入点与 vtable 基址来源 — 取证结论

## 裁决：H3（本函数创建对象，经分配点写入该字段）

证据全部来自静态 PE/字节/Capstone 反汇编；未启动 gamemd.exe，未开运行期推断。
产物：`evidence.json`（50 KiB+ 结构化证据）、`commands.log`（600+ 行完整取证输出）、`forensic_a.py`（可复算脚本）。

---

## 1. 被测对象与 PE 映射校验

- 文件：`ra2bench/gamemd.exe`，size=实测见 `evidence.json.meta.size`，
  SHA-256=`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
- `.text`：VA `0x401000`（ImageBase `0x400000` + RVA `0x1000`），raw_ptr `0x1000`。
- VA→文件偏移实测：`0x407b61→0x7b61`、`0x407c4c→0x7c4c`、`0x407c63→0x7c63`、
  `0x407c6b→0x7c6b`、`0x407c6e→0x7c6e`、`0x408610→0x8610`，全部落在 `.text`，段映射一致。

## 2. 最关键 5 条地址+hex 证据

1. **esi 来源 / thiscall 入口**：`0x407b63: 8b f1` → `mov esi, ecx`。
   稳定对象 = 入口 `ecx`（this 指针）；`edi` 同时来自入口 `edx`（`0x407b66: 8b fa`）。
2. **释放旧接口**：`0x407b9b: 8b 4e 7c` 读旧 `[esi+0x7c]`，`0x407ba2: 8b 01` 取 vtable，
   `0x407ba6: ff 10` 调 `[eax]`（Release），`0x407ba8: 89 6e 7c`（`mov [esi+0x7c], ebp`）清零。
   证明函数入口时字段由**上层构造并传入**，但本函数随后**会重写**它（否定 H2）。
3. **分配点 #1 + 写入**：`0x407bb1: 6a 24`（push `0x24` = 36 字节）→ `0x407bb3: e8 5f 12 3c 00`
   `call 0x7c8e17`（分配器：`6a 01; push [esp+8]; call 0x7c9442` 的堆分配包装）→
   `0x407bc0: 8b c8` `mov ecx,eax` → `0x407bc2: e8 b9 4e 25 00` `call 0x65ca80`
   （构造函数：`mov [eax], 0x7f0904` 写入 vtable）→ **`0x407bcd: 89 46 7c`**
   `mov [esi+0x7c], eax`。这是一条完整的分配→构造→字段落地链。
4. **分配点 #2 + 写入（离 0x408610 最近的一次）**：`0x407bf3: 6a 6c`（push `0x6c` = 108 字节）→
   `0x407bf5: e8 1d 12 3c 00` `call 0x7c8e17` → `0x407c02: 8b c8` → `0x407c04: e8 e7 bd 06 00`
   `call 0x4739f0`（构造函数：`mov dword ptr [esi], 0x7e16b0` 写入 vtable）→
   **`0x407c0d: 89 46 7c`** `mov [esi+0x7c], eax`。
   之后 `0x407c10/0x407c29/0x407c3b/0x407c4c/0x407c60` 全是读，直到 `0x407c6e` 虚调用。
5. **vtable 装载链（调用点）**：`0x407c60: 8b 4e 7c`（`mov ecx,[esi+0x7c]`）→
   `0x407c6b: 8b 01`（`mov eax,[ecx]`，eax=IStream vtable 基址）→
   `0x407c6e: ff 50 28`（`call [eax+0x28]`）。`ecx` 在 0x407c6b 前最后一次赋值就是 0x407c60。
   `0x407c63: 89 96 9c 00 00 00` `mov [esi+0x9c],edx` 独立于该链，写的是 0x408610 结果字段。

## 3. 窗口内统计（0x407b61..0x407cfc，143 条指令）

| 控制项 | 实测值 |
|---|---|
| `[esi+0x7c]` 写次数 | **4**（`0x407ba8`, `0x407bcd`, `0x407beb`, `0x407c0d`） |
| `[esi+0x7c]` 读次数 | **8**（`0x407b9b`, `0x407bde`, `0x407bee`, `0x407c10`, `0x407c29`, `0x407c3b`, `0x407c4c`, `0x407c60`） |
| `[esi+0x9c]` 写次数 | 1（`0x407c63`） |
| `[esi]` (disp=0) 访问 | 0 |
| HeapAlloc/CoCreateStream 类**命名**调用 | 0（符号表无这些 API 名；分配以 `call 0x7c8e17` 包装形式出现，见上） |
| `call 0x7c8e17` | 2（`0x407bb3`, `0x407bf5`） |

## 4. 全 .text 交叉引用（disasm_lite 分块 64KB，命中后单独 detail）

- 扫描范围 `.text` 0x401000..0x7e1000，共 4,063,232 字节；`[esi+0x7c]` lite 命中 58 处，
  detail 分类后写 27 处（完整清单见 `evidence.json.xrefs.esi_7c_hits`）。
- 本函数 4 处写全部在 27 处写清单内（正向控制通过）。
- `call 0x407b61` 直接调用点：**0**（该入口可能通过虚表/间接调用到达，属后续待补证据）。
- `call 0x408610` 全段仅 2 处：`0x401837` 与 `0x407c51`。

## 5. 候选假设排除

| 假设 | 结论 | 依据 |
|---|---|---|
| H1 调用者装配字段 | **部分成立但非本轮最佳**：入口确有旧字段由上层构造（`0x407b9b` 读到非 0 并 Release），但在调用 `0x408610` 之前**本函数自己重写**了它 | 4 条窗口内写指令 |
| H2 本函数只消费 | **排除** | 4 写 vs 8 读，写发生在消费点之前 |
| H3 本函数创建/替换对象 | **采纳** | `0x407bb3`/`0x407bf5` 两处分配 + 构造函数 + `0x407bcd`/`0x407c0d` 写入 |
| H4 证据不足 | 排除（对目标问题证据充分） | 装载链、写入点、esi 来源均有字节级证据 |

## 6. 仍缺证据（不编造）

- 0x7c8e17 分配器的底层实现（0x7c9442）未展开到 HeapAlloc/CoCreateStream 级别，
  符号表 0 命中，不能断言具体 CRT/COM API 名称；只能证明是“分配 size 参数并返回指针”的调用。
- 0x407b61 函数入口本身的符号名未知；`call 0x407b61` 直接引用为 0，调用者需经间接调用或 RVA 表追查。
- vtable 基址 `0x7f0904`（构造 #1）与 `0x7e16b0`（构造 #2）的符号名/接口类型未解析，
  是否确为 IStream 取决于间接调用约定；字节证据只证明写了 vtable 指针并随后 `[eax+0x28]` 调用。

## 7. 复算方法

```bash
cd /home/t628/projects/ra2-campaign-forge/_r404/lead/cardA
python3 forensic_a.py          # 全量重跑，写 evidence.json 与 stdout
sha256sum ../../../ra2bench/gamemd.exe
```

脚本每轮读原始文件，只读方式；无派生二进制修改。
