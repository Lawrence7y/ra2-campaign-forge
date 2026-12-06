# S479-R479-A · GetLastError / GetProcAddress KERNEL32 IAT 静态闭合

## 元信息

- 目标: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- 大小: 4825360 bytes; SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (期望一致: True)
- ImageBase: `0x00400000`; .text VA `0x00401000..0x007e038d` (size `0x3df38d`, file_off `0x00001000`)
- 工具: capstone 5.0.7 / pefile 2024.8.26; 静态口径，不启动 gamemd.exe，全段仅 raw bytes.find，命中点单独 detail 解码

## 1. PE import 独立推导

| 名称 | idx | hint | IAT VA |
|---|---:|---:|---:|
| GetLastError | 76 | 0x11a | 0x007e1200 |
| GetProcAddress | 96 | 0x13e | 0x007e1250 |
| HeapFree | 107 | 0x19f | 0x007e127c |

与调度卡给定 idx76/hint0x11a/0x7E1200、idx96/hint0x13e/0x7E1250 完全一致。

## 2. 原始 thunk / 裸锚 / 全 .text 命中

| 名称 | slot | 原始 thunk 16B (file) | 裸锚 | 命中数 |
|---|---:|---|---|---:|
| GetLastError | 0x007e1200 | `68f8400056f8400044f8400034f84000` | `ff1500127e00` | 71 |
| GetProcAddress | 0x007e1250 | `2afa400016fa40007cfe4000f0f94000` | `ff1550127e00` | 4 |
| HeapFree | 0x007e127c | `640c4100b20c4100960c4100c40c4100` | `ff157c127e00` | 4 |

命中地址列表:
- **GetLastError** (71): 0x00407642, 0x0040955e, 0x00479adb, 0x00479b36, 0x00479b7b, 0x00479c72, 0x00479cb8, 0x00479cf8, 0x00479d2e, 0x0047a160, 0x0047a51a, 0x0047a53c, 0x0047a5e6, 0x0047a678, 0x0047a784, 0x0047a98f, 0x0048ddac, 0x0048ddf7, 0x0049f5e1, 0x004a817c, 0x004c896c, 0x004cb51d, 0x004cb550, 0x00527bd7, 0x0053df5d, 0x0064df22, 0x00651764, 0x0065ca29, 0x0065cc81, 0x0065ccc2, 0x0065cd86, 0x0065cf9a, 0x0065cfe3, 0x0065d03f, 0x0065d0b8, 0x0065d102, 0x0065d1d7, 0x0065d382, 0x0065d3c9, 0x00663ffa, 0x00664674, 0x006bbe6a, 0x006bbf66, 0x0077474f, 0x0077482f, 0x0077492c, 0x007749ec, 0x00774aea, 0x00774c1e, 0x00774c9a, 0x007750c0, 0x00775213, 0x007753e2, 0x007b8598, 0x007cc37a, 0x007cc59a, 0x007cd439, 0x007d08c8, 0x007d0998, 0x007d0ece, 0x007d0efb, 0x007d140d, 0x007d2b15, 0x007d3122, 0x007d494c, 0x007d53d1, 0x007d5609, 0x007d76d4, 0x007d9630, 0x007dad67, 0x007daf64
- **GetProcAddress** (4): 0x0048dd7a, 0x004aecea, 0x006bc391, 0x007ceb14
- **HeapFree** (4): 0x007c9428, 0x007cfaac, 0x007cfea9, 0x007d034f

注: 三个 slot 在文件中的原始 thunk 字节呈现为指向 .text 区 (0x40xxxx) 的值，属二进制当前落盘状态；本轮只报告字节事实，不对其运行期语义升格。

## 3. 正反控

| 名称 | real anchor | 错锚+1 | 错锚+2 | 末字节01 | deadbeef | 判定 |
|---|---:|---:|---:|---:|---:|---|
| GetLastError | 71 | 0 | 0 | 0 | 0 | PASS |
| GetProcAddress | 4 | 0 | 0 | 0 | 0 | PASS |
| HeapFree | 4 | 0 | 0 | 0 | 0 | PASS |

错锚定义: 同一 ff15 前缀，slot 低 4 字节解析为 slot+1 / slot+2；末字节01: ff15 后第 5 字节改为 01；deadbeef: ff15 efbeadde。全部 0，正控 >0。

## 4. 命中站点 detail 解码与 EAX/参数消费域

### GetLastError — 71 个真实 call 站点

| 站点 VA | 指令 | EAX 来源(前) | EAX 首消费(后) | Win32 错误码 | call eax |
|---:|---|---|---|---|---|
| 0x00407642 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0040955e | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x00479adb | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x00479b36 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x00479b7b | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x00479c72 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x00479cb8 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x00479cf8 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x00479d2e | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0047a160 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0047a51a | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0047a53c | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0047a5e6 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0047a678 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0047a784 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0047a98f | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0048ddac | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0048ddf7 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0049f5e1 | `call dword ptr [0x7e1200]` | - | `cmp eax, 0xb7` | ERROR_ALREADY_EXISTS(0xb7) | - |
| 0x004a817c | `call dword ptr [0x7e1200]` | - | `cmp eax, 0x15` | ERROR_NOT_READY(0x15) | - |
| 0x004c896c | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x004cb51d | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x004cb550 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x00527bd7 | `call dword ptr [0x7e1200]` | - | `mov eax, dword ptr [esp + 0x90]` | - | - |
| 0x0053df5d | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0064df22 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x00651764 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0065ca29 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0065cc81 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0065ccc2 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0065cd86 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0065cf9a | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0065cfe3 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0065d03f | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0065d0b8 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0065d102 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0065d1d7 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0065d382 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0065d3c9 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x00663ffa | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x00664674 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x006bbe6a | `call dword ptr [0x7e1200]` | - | `cmp eax, 0xb7` | ERROR_ALREADY_EXISTS(0xb7) | - |
| 0x006bbf66 | `call dword ptr [0x7e1200]` | - | `cmp eax, 0xb7` | ERROR_ALREADY_EXISTS(0xb7) | - |
| 0x0077474f | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0077482f | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x0077492c | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x007749ec | `call dword ptr [0x7e1200]` | - | `cmp eax, 0x3e4` | ERROR_NO_DATA(0x3e4) | - |
| 0x00774aea | `call dword ptr [0x7e1200]` | - | `cmp eax, 0x3e5` | ERROR_IO_PENDING(0x3e5) | - |
| 0x00774c1e | `call dword ptr [0x7e1200]` | - | `cmp eax, 0x3e4` | ERROR_NO_DATA(0x3e4) | - |
| 0x00774c9a | `call dword ptr [0x7e1200]` | - | `cmp eax, 0x3e5` | ERROR_IO_PENDING(0x3e5) | - |
| 0x007750c0 | `call dword ptr [0x7e1200]` | - | `cmp eax, 0x3e5` | ERROR_IO_PENDING(0x3e5) | - |
| 0x00775213 | `call dword ptr [0x7e1200]` | - | `cmp eax, 0x3e5` | ERROR_IO_PENDING(0x3e5) | - |
| 0x007753e2 | `call dword ptr [0x7e1200]` | - | `cmp eax, 0x3e5` | ERROR_IO_PENDING(0x3e5) | - |
| 0x007b8598 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x007cc37a | `call dword ptr [0x7e1200]` | - | `cmp eax, 0x7a` | ERROR_INSUFFICIENT_BUFFER(0x7a) | - |
| 0x007cc59a | `call dword ptr [0x7e1200]` | - | `cmp eax, 0x7a` | ERROR_INSUFFICIENT_BUFFER(0x7a) | - |
| 0x007cd439 | `call dword ptr [0x7e1200]` | - | `xor eax, eax` | - | - |
| 0x007d08c8 | `call dword ptr [0x7e1200]` | - | `cmp eax, esi` | - | - |
| 0x007d0998 | `call dword ptr [0x7e1200]` | - | `test eax, eax` | - | - |
| 0x007d0ece | `call dword ptr [0x7e1200]` | - | `mov dword ptr [ebp + 8], eax` | - | - |
| 0x007d0efb | `call dword ptr [0x7e1200]` | - | `mov dword ptr [ebp + 8], eax` | - | - |
| 0x007d140d | `call dword ptr [0x7e1200]` | - | `mov edi, eax` | - | - |
| 0x007d2b15 | `call dword ptr [0x7e1200]` | - | `mov edi, eax` | - | - |
| 0x007d3122 | `call dword ptr [0x7e1200]` | - | `mov esi, eax` | - | - |
| 0x007d494c | `call dword ptr [0x7e1200]` | - | `mov esi, eax` | - | - |
| 0x007d53d1 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x007d5609 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x007d76d4 | `call dword ptr [0x7e1200]` | - | `xor eax, eax` | - | - |
| 0x007d9630 | `call dword ptr [0x7e1200]` | - | `push eax` | - | - |
| 0x007dad67 | `call dword ptr [0x7e1200]` | - | `mov edi, eax` | - | - |
| 0x007daf64 | `call dword ptr [0x7e1200]` | - | `cmp eax, 0x7a` | ERROR_INSUFFICIENT_BUFFER(0x7a) | - |

代表性上下文(逐指令):

- 站点 `0x00407642`
  - prev: 
  - call: `0x00407642  ff1500127e00           call dword ptr [0x7e1200]`
  - post: `0x00407648  50                     push eax`; `0x00407649  56                     push esi`; `0x0040764a  6800100000             push 0x1000`; `0x0040764f  ff1504127e00           call dword ptr [0x7e1204]`
  - 参数压栈: 
- 站点 `0x0040955e`
  - prev: 
  - call: `0x0040955e  ff1500127e00           call dword ptr [0x7e1200]`
  - post: `0x00409564  50                     push eax`; `0x00409565  56                     push esi`; `0x00409566  6800100000             push 0x1000`; `0x0040956b  ff1504127e00           call dword ptr [0x7e1204]`
  - 参数压栈: 

### GetProcAddress — 4 个真实 call 站点

| 站点 VA | 指令 | EAX 来源(前) | EAX 首消费(后) | Win32 错误码 | call eax |
|---:|---|---|---|---|---|
| 0x0048dd7a | `call dword ptr [0x7e1250]` | - | `mov esi, eax` | - | - |
| 0x004aecea | `call dword ptr [0x7e1250]` | - | `test eax, eax` | - | - |
| 0x006bc391 | `call dword ptr [0x7e1250]` | - | `test eax, eax` | - | YES |
| 0x007ceb14 | `call dword ptr [0x7e1250]` | - | `test eax, eax` | - | YES |

代表性上下文(逐指令):

- 站点 `0x0048dd7a`
  - prev: 
  - call: `0x0048dd7a  ff1550127e00           call dword ptr [0x7e1250]`
  - post: `0x0048dd80  8bf0                   mov esi, eax`; `0x0048dd82  85f6                   test esi, esi`; `0x0048dd84  746f                   je 0x48ddf5`; `0x0048dd86  68f0d78100             push 0x81d7f0`
  - 参数压栈: 
- 站点 `0x004aecea`
  - prev: 
  - call: `0x004aecea  ff1550127e00           call dword ptr [0x7e1250]`
  - post: `0x004aecf0  85c0                   test eax, eax`; `0x004aecf2  7441                   je 0x4aed35`; `0x004aecf4  33c9                   xor ecx, ecx`; `0x004aecf6  8d542408               lea edx, [esp + 8]`
  - 参数压栈: 
- 站点 `0x006bc391`
  - prev: 
  - call: `0x006bc391  ff1550127e00           call dword ptr [0x7e1250]`
  - post: `0x006bc397  85c0                   test eax, eax`; `0x006bc399  7418                   je 0x6bc3b3`; `0x006bc39b  ffd0                   call eax`; `0x006bc39d  6a07                   push 7`
  - 参数压栈: 

## 5. 函数入口与 E8 入站

- .text 原始 0xE8 计数: 81715; rel32 落在 .text 内且目标去重: 7279。
- GetLastError: 稳定入口定位 31 / 71; 不可判定 40; 命中站点本身作为 E8 目标 0 个。
- GetProcAddress: 稳定入口定位 1 / 4; 不可判定 3; 命中站点本身作为 E8 目标 0 个。

口径: 仅当向上 0x600 内存在 E8 入站>=1、带常见 prologue (55 8b ec / 53 / 81 ec)、且线性反汇编无 HLT/INT3 断裂并到达该 call 时，才认定稳定入口；否则记不可判定，不预估。网格/HLT 碎片化导致多数站点入口仍缺稳定证据。

## 6. 判定

| 假设 | 结论 | 依据 |
|---|---|---|
| GetLastError H2 直接调用链 | 支持 | 真实 call 71 处；具体错误码消费 14 处；动态解析 call eax 0 处；正反控 PASS=True |
| GetLastError H3 仅 IAT 无站点 | 否定 | 全 .text raw 命中 71，全部精确解码为 call dword ptr [slot] |
| GetLastError H4 入口不可判定 | 部分保留 | 稳定入口 31，不可判定 40 |
| GetProcAddress H2 直接调用链 | 支持 | 真实 call 4 处；具体错误码消费 0 处；动态解析 call eax 2 处；正反控 PASS=True |
| GetProcAddress H3 仅 IAT 无站点 | 否定 | 全 .text raw 命中 4，全部精确解码为 call dword ptr [slot] |
| GetProcAddress H4 入口不可判定 | 部分保留 | 稳定入口 1，不可判定 3 |

**总判定**: H2 成立 — GetLastError 与 GetProcAddress 两个槽均有真实 x86 call 站点，且 EAX 消费域可构成具体 Win32 错误码比较与 GetProcAddress→call eax 动态解析链；H3 被否定；H4 仅保留于函数入口/入站归属这一层面（网格碎片化，缺稳定证据，不预估）。

## 7. 自测

- 全部通过: True (27/27)
- 未通过项: 

## 8. 可复算命令

```bash
cd /home/t628/projects/ra2-campaign-forge
python3 _r479/cardA/forensic.py > /dev/null   # 重跑一次生成 summary.md 与 evidence.json
python3 -c "import json;d=json.load(open('_r479/cardA/evidence.json'));print(d['verdict']);print('selftest_all_pass=',d['selftest_all_pass'])"
```

- 取证脚本自耗时: 4.45s
