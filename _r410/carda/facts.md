# R410 · Card A · 0xa83d10 字段 +0x18/+0x24/+0x3c 静态取证

## 判定：H2

`0xa83d10` 的 `+0x18`（数组基址）与 `+0x24`（元素数）在 .text 中**从未被写入**，仅被读取。字段由运行期构造/成员调用路径填充，静态不可见。

## 哈希与节表（实测）

- exe: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- exe size = 4825360，sha256 = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- .text sha256 = `bf9d56aea20a9e52432bbc152e8ff08d334712955e2689455770b8333779908e`
- imagebase = `0x400000`，.text VA = `0x1000`，virtual_size = `0x35f000`，raw_off = `0x1000`，raw_size = `0x35e600`，扫描 2209792 字节
- 复算脚本：`trace_fields.py`（同目录，一次运行产出全部产物）

## 最关键证据

| 项 | 实测值 |
|---|---|
| `b9 10 3d a8 00` = `mov ecx,0xa83d10` | **114**（全部为 ecx 立即数加载） |
| `lea reg,[0xa83d10]`（8d /r + disp32） | **0** |
| `mov reg,0xa83d10`（reg≠ecx） | **0** |
| 绝对 `0xa83d28` (+0x18) 读 / 写 | **1 / 0** |
| 绝对 `0xa83d34` (+0x24) 读 / 写 | **2 / 0** |
| 绝对 `0xa83d4c` (+0x3c) 读 / 写 | **198 / 1** |
| 正控 `10 3d a8 00` 原始命中 | **114**（= mov ecx 114 + 其它形式 0） |
| 反控 `11 3d a8 00` | **0** |
| ecx 加载后 64B 内 +0x18/+0x24 写 | **0** 窗口 |
| H3 rep stosd（edi=obj 后 32B） | **0** |
| 寄存器 `[reg+0x18]`/`[reg+0x24]` 写总数（全 .text） | **5640**，均与 0xa83d10 引用无关（lea/mov 非ecx 加载为 0） |

唯一 +0x18 读：`0x4e7e50  a1 28 3d a8 00  mov eax,[0xa83d28]`
+0x24 读：`0x6b6530`、`0x6b65e5  a1 34 3d a8 00  mov eax,[0xa83d34]`
对应写：**无**。

## +0x3c 语义（全局当前活动对象指针缓存）

唯一写点 `0x68ace9  a3 4c 3da800  mov dword ptr [0xa83d4c],eax`：

```
0x68ace0  8b152c02a800  mov edx, dword ptr [0xa8022c]
0x68ace6  8b0482        mov eax, dword ptr [edx + eax*4]     ; 索引取表项指针
0x68ace9  a34c3da800    mov dword ptr [0xa83d4c], eax        ; 写全局缓存
0x68acee  8b4034        mov eax, dword ptr [eax + 0x34]
0x68acf1  8b88b8000000  mov ecx, dword ptr [eax + 0xb8]
0x68acf7  898e741c0000  mov dword ptr [esi + 0x1c74], ecx
0x68ad04  8b154c3da800  mov edx, dword ptr [0xa83d4c]        ; 读回
0x68ad0c  c682ec01000001 mov byte ptr [edx + 0x1ec], 1
```

全 .text 另有 **198** 处读该地址。语义：`0xa83d4c` 是一处选定后写入、供大量后续代码读取的"当前活动对象"全局指针缓存；写入值为全局索引表 `[0xa8022c]` 的一个表项。

## 已排除解释

- **H1 排除**：绝对写 `0xa83d28`/`0xa83d34` 均为 0；无 lea/mov 非 ecx 加载（0 条），不存在寄存器基址写；114 个 ecx 加载后 64B 窗口内无 +0x18/+0x24 写。
- **H3 排除**：无 `bf 10 3d a8 00`（mov edi,imm）立即数加载；edi 加载后 32B 内 `rep stosd`（f3 ab）命中 0。注意 `0x7207ff mov edi,ecx` 是函数内 `this` 传递，不是立即数加载。
- **H4 排除**：三类区分观察（绝对写、寄存器写、批量初始化）全为 0，引用模式单一（114×mov ecx + call），证据足以判定 H2。

## 补充观察：114 次引用的调用去向

114 处 `mov ecx,0xa83d10` 之后紧跟直接 call 的目标集中于 `0x720590`–`0x721290` 一组方法。最高频：`0x720b20`×22、`0x720ea0`×20、`0x721210`×16、`0x720bb0`×7、`0x720fd0`×6、`0x7207f0`×2。这是 `this=0xa83d10` 的成员函数派发模式——初始化逻辑（写 +0x18/+0x24）封装在成员调用内部，不表现为对这两个偏移的静态写指令。

## 仍缺证据 / 边界

- 静态取证无法确认运行期由哪个具体成员调用首次写入 +0x18/+0x24；需动态采样或符号辅助，超出本卡只读反汇编边界。
- 全 .text 从节首线性 `disasm_lite` 会在数据/对齐字节处失同步（114 锚点仅解码出 1 条），因此锚点按字节模式定位后逐点对齐解码；该失同步已记录于 `evidence.json` 的 `lineal_lite.desync=true`。
- 本卡仅做静态反汇编，未启动 gamemd.exe，未修改任何 R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE 文件。
