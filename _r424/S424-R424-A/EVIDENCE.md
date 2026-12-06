# S424-R424-A　0x47a9d0 / 0x47ae10 写表对象的 this 槽传播静态实证

## META
- utc: 2026-12-06T07:55:21Z
- exe: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- expected: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- sha256_match: True
- rounds: 17
- elapsed_seconds: 231
- overtime: NO_OVERTIME
- 轮次说明：本文件由 3 条 Python 一次性取证命令生成（初始全量取证、栈配平/虚表复核、同槽反证闭合）；未使用运行期推断。

## 1 段表
| name | VA | VSize | RawOff | RawSize |
|---|---|---|---|---|
| .text | 0x00401000 | 0x3df38d | 0x1000 | 0x3e0000 |
| .rdata | 0x007e1000 | 0x30074 | 0x3e1000 | 0x31000 |
| .data | 0x00812000 | 0x367be4 | 0x412000 | 0x6c000 |
| .rsrc | 0x00b7a000 | 0x18128 | 0x47e000 | 0x19000 |
| .detour | 0x00b93000 | 0x2718 | 0x497000 | 0x3000 |

## 2 0x47a9d0 入口至 ret 逐指令反汇编
- 0x0047a9d0 `56` push esi
- 0x0047a9d1 `8bf1` mov esi, ecx
- 0x0047a9d3 `e84871fbff` call 0x431b20
- 0x0047a9d8 `8b442408` mov eax, dword ptr [esp + 8]
- 0x0047a9dc `8bce` mov ecx, esi
- 0x0047a9de `50` push eax
- 0x0047a9df `c6465400` mov byte ptr [esi + 0x54], 0
- 0x0047a9e3 `c70668167e00` mov dword ptr [esi], 0x7e1668
- 0x0047a9e9 `e822040000` call 0x47ae10
- 0x0047a9ee `8bc6` mov eax, esi
- 0x0047a9f0 `5e` pop esi
- 0x0047a9f1 `c20400` ret 4
### 2.1 所有对 [esi]/[ecx]/[ebx] 的写入
- 0x0047a9df c6465400 mov byte ptr [esi + 0x54], 0
- 0x0047a9e3 c70668167e00 mov dword ptr [esi], 0x7e1668
- 0x0047aa0c c6465400 mov byte ptr [esi + 0x54], 0
- 0x0047aa10 c70668167e00 mov dword ptr [esi], 0x7e1668
- 0x0047aa38 c6465400 mov byte ptr [esi + 0x54], 0
- 0x0047aa3c c70668167e00 mov dword ptr [esi], 0x7e1668
- 0x0047aacc 8b4604 mov eax, dword ptr [esi + 4]
- 0x0047aacf 8b3e mov edi, dword ptr [esi]
- 0x0047ab61 f3a5 rep movsd dword ptr es:[edi], dword ptr [esi]
- 0x0047ab68 f3a4 rep movsb byte ptr es:[edi], byte ptr [esi]
- 0x0047ab89 f3a5 rep movsd dword ptr es:[edi], dword ptr [esi]
- 0x0047ab90 f3a4 rep movsb byte ptr es:[edi], byte ptr [esi]
- 0x0047abd6 f3a5 rep movsd dword ptr es:[edi], dword ptr [esi]
- 0x0047abdf f3a4 rep movsb byte ptr es:[edi], byte ptr [esi]
- 0x0047ac1e f3a5 rep movsd dword ptr es:[edi], dword ptr [esi]
- 0x0047ac25 f3a4 rep movsb byte ptr es:[edi], byte ptr [esi]
- 0x0047ac82 894604 mov dword ptr [esi + 4], eax
- 0x0047ac85 c70600000000 mov dword ptr [esi], 0
- 0x0047aca0 8b01 mov eax, dword ptr [ecx]
- 0x0047aca8 8b01 mov eax, dword ptr [ecx]

### 2.2 所有 E8/FF call 目标
- 0x0047a9d3 e84871fbff call -> 0x431b20
- 0x0047a9e9 e822040000 call -> 0x47ae10
- 0x0047aa03 e81871fbff call -> 0x431b20
- 0x0047aa16 e825aa3300 call -> 0x7b5440
- 0x0047aa1e e8ed030000 call -> 0x47ae10
- 0x0047aa33 e8e870fbff call -> 0x431b20
- 0x0047aa85 ff1508127e00 call -> FF 间接
- 0x0047aa9a ff1500137e00 call -> FF 间接
- 0x0047aab5 e8b674fbff call -> 0x431f70
- 0x0047aad6 e80de93400 call -> 0x7c93e8
- 0x0047aadf e859e03400 call -> 0x7c8b3d
- 0x0047ab2b e8d8a83500 call -> 0x7d5408
- 0x0047ab98 e825f13400 call -> 0x7c9cc2
- 0x0047ac33 e8d8f93400 call -> 0x7ca610
- 0x0047ac54 e877d40200 call -> 0x4a80d0
- 0x0047ac71 e8a1e13400 call -> 0x7c8e17
- 0x0047ac7d e886a73500 call -> 0x7d5408
- 0x0047acc1 e80ad40200 call -> 0x4a80d0

### 2.3 写 vptr 0x7e1668 字节锚点
- 0x47a9e3: `c70668167e00` == `c70668167e00` ? True
- 0x47aa10: `c70668167e00` == `c70668167e00` ? True

## 3 0x47ae10 入口至 ret 逐指令反汇编
- 0x0047ae10 `8b442404` mov eax, dword ptr [esp + 4]
- 0x0047ae14 `81ec04010000` sub esp, 0x104
- 0x0047ae1a `53` push ebx
- 0x0047ae1b `55` push ebp
- 0x0047ae1c `56` push esi
- 0x0047ae1d `57` push edi
- 0x0047ae1e `8bd9` mov ebx, ecx
- 0x0047ae20 `50` push eax
- 0x0047ae21 `e85a70fbff` call 0x431e80
- 0x0047ae26 `8a4354` mov al, byte ptr [ebx + 0x54]
- 0x0047ae29 `84c0` test al, al
- 0x0047ae2b `0f85bf000000` jne 0x47aef0
- 0x0047ae31 `a110e48900` mov eax, dword ptr [0x89e410]
- 0x0047ae36 `85c0` test eax, eax
- 0x0047ae38 `0f84b2000000` je 0x47aef0
- 0x0047ae3e `6a00` push 0
- 0x0047ae40 `8bcb` mov ecx, ebx
- 0x0047ae42 `e8c970fbff` call 0x431f10
- 0x0047ae47 `84c0` test al, al
- 0x0047ae49 `0f85a1000000` jne 0x47aef0
- 0x0047ae4f `8b2d10e48900` mov ebp, dword ptr [0x89e410]
- 0x0047ae55 `85ed` test ebp, ebp
- 0x0047ae57 `7474` je 0x47aecd
- 0x0047ae59 `8b7d04` mov edi, dword ptr [ebp + 4]
- 0x0047ae5c `83c9ff` or ecx, 0xffffffff
- 0x0047ae5f `33c0` xor eax, eax
- 0x0047ae61 `8d542410` lea edx, [esp + 0x10]
- 0x0047ae65 `f2ae` repne scasb al, byte ptr es:[edi]
- 0x0047ae67 `f7d1` not ecx
- 0x0047ae69 `2bf9` sub edi, ecx
- 0x0047ae6b `8bc1` mov eax, ecx
- 0x0047ae6d `8bf7` mov esi, edi
- 0x0047ae6f `8bfa` mov edi, edx
- 0x0047ae71 `8d542410` lea edx, [esp + 0x10]
- 0x0047ae75 `c1e902` shr ecx, 2
- 0x0047ae78 `f3a5` rep movsd dword ptr es:[edi], dword ptr [esi]
- 0x0047ae7a `8bc8` mov ecx, eax
- 0x0047ae7c `33c0` xor eax, eax
- 0x0047ae7e `83e103` and ecx, 3
- 0x0047ae81 `f3a4` rep movsb byte ptr es:[edi], byte ptr [esi]
- 0x0047ae83 `8bbc2418010000` mov edi, dword ptr [esp + 0x118]
- 0x0047ae8a `83c9ff` or ecx, 0xffffffff
- 0x0047ae8d `f2ae` repne scasb al, byte ptr es:[edi]
- 0x0047ae8f `f7d1` not ecx
- 0x0047ae91 `2bf9` sub edi, ecx
- 0x0047ae93 `8bf7` mov esi, edi
- 0x0047ae95 `8bfa` mov edi, edx
- 0x0047ae97 `8bd1` mov edx, ecx
- 0x0047ae99 `83c9ff` or ecx, 0xffffffff
- 0x0047ae9c `f2ae` repne scasb al, byte ptr es:[edi]
- 0x0047ae9e `8bca` mov ecx, edx
- 0x0047aea0 `4f` dec edi
- 0x0047aea1 `c1e902` shr ecx, 2
- 0x0047aea4 `f3a5` rep movsd dword ptr es:[edi], dword ptr [esi]
- 0x0047aea6 `8bca` mov ecx, edx
- 0x0047aea8 `8d442410` lea eax, [esp + 0x10]
- 0x0047aeac `83e103` and ecx, 3
- 0x0047aeaf `50` push eax
- 0x0047aeb0 `f3a4` rep movsb byte ptr es:[edi], byte ptr [esi]
- 0x0047aeb2 `8bcb` mov ecx, ebx
- 0x0047aeb4 `e8c76ffbff` call 0x431e80
- 0x0047aeb9 `6a00` push 0
- 0x0047aebb `8bcb` mov ecx, ebx
- 0x0047aebd `e84e70fbff` call 0x431f10
- 0x0047aec2 `84c0` test al, al
- 0x0047aec4 `7516` jne 0x47aedc
- 0x0047aec6 `8b6d00` mov ebp, dword ptr [ebp]
- 0x0047aec9 `85ed` test ebp, ebp
- 0x0047aecb `758c` jne 0x47ae59
- 0x0047aecd `8b842418010000` mov eax, dword ptr [esp + 0x118]
- 0x0047aed4 `8bcb` mov ecx, ebx
- 0x0047aed6 `50` push eax
- 0x0047aed7 `e8a46ffbff` call 0x431e80
- 0x0047aedc `8b13` mov edx, dword ptr [ebx]
- 0x0047aede `8bcb` mov ecx, ebx
- 0x0047aee0 `ff5204` call dword ptr [edx + 4]
- 0x0047aee3 `5f` pop edi
- 0x0047aee4 `5e` pop esi
- 0x0047aee5 `5d` pop ebp
- 0x0047aee6 `5b` pop ebx
- 0x0047aee7 `81c404010000` add esp, 0x104
- 0x0047aeed `c20400` ret 4
### 3.1 this 来源 / 字段写入 / 调用目标
- this 来源：`0x47ae1e mov ebx, ecx`（入口 ecx 即调用者传入 this），随后 `mov ecx, ebx` 反复恢复调用约定。
- call 0x0047ae21 -> 0x431e80 (e85a70fbff)
- call 0x0047ae42 -> 0x431f10 (e8c970fbff)
- call 0x0047aeb4 -> 0x431e80 (e8c76ffbff)
- call 0x0047aebd -> 0x431f10 (e84e70fbff)
- call 0x0047aed7 -> 0x431e80 (e8a46ffbff)
- call 0x0047aee0 -> FF 间接 (ff5204)
- call 0x0047aef4 -> FF 间接 (ff5004)
- call 0x0047af15 -> 0x4325c0 (e8a676fbff)
- call 0x0047af2a -> FF 间接 (ff5040)
- call 0x0047af42 -> FF 间接 (ff5208)
- call 0x0047af48 -> 0x431f70 (e82370fbff)
- call 0x0047af56 -> 0x431e80 (e8256ffbff)
- call 0x0047af5e -> 0x431f70 (e80d70fbff)
- call 0x0047af8f -> FF 间接 (ff1500137e00)
- call 0x0047afcf -> FF 间接 (ff1508127e00)

### 3.2 对 0x7e1668 / 0x7e16b0 / 0x7e3a2c 的写入命中
- NONE（该 0x200 窗口内未出现这三个常量的写入；0x7e1668 写表在 0x47a9d0/0x47aa00/0x47aa30 中）

## 4 全 .text 直接 E8 调用点
- 0x47a9d0: total=13 sites=['0x764a33', '0x764daa', '0x778756', '0x778a3d', '0x779740', '0x779843', '0x779950', '0x779a53', '0x779b63', '0x779ca3', '0x779de3', '0x779f23', '0x77a0f7']
- 0x47ae10: total=7 sites=['0x473a1f', '0x473a6b', '0x473eb9', '0x473f71', '0x473fcc', '0x47a9e9', '0x47aa1e']

## 5 21 个 0x47af10 调用点：96 字节窗口粗扫表
说明：窗口起点=callsite-96。若 `lea ecx,[esp+X]` 位于窗口起点之前，粗扫的 '最后 ecx 装入' 会失真；表后附精确按指令起点回溯的配平结论（第 7 节），以第 7 节为准。
| af10_call | 窗口内构造 call | 窗口内 ctor ecx | af10 ecx(粗扫) | 窗口内 E8 序列 |
|---|---|---|---|---|
| 0x765098 | NONE | unknown | [esp + 0x60] | 0x765038->0x40e320 0x765041->0x40e320 0x765057->0x40e340 0x765088->0x47aa30 0x765098->0x47af10 |
| 0x7650c8 | NONE | unknown | [esp + 0x60] | 0x765088->0x47aa30 0x765098->0x47af10 0x7650a2->0x431f10 0x7650af->0x65d150 0x7650b8->0x4325c0 0x7650c8->0x47af10 |
| 0x76517e | NONE | unknown | [esp + 0xb8] | 0x76512a->0x7b4630 0x765141->0x527640 0x76514a->0x7b46f0 0x76515f->0x527640 0x76516b->0x47aa30 0x76517e->0x47af10 |
| 0x765249 | NONE | unknown | [esp + 0x5c] | 0x7651e9->0x40e320 0x7651f2->0x40e320 0x765208->0x40e340 0x765239->0x47aa30 0x765249->0x47af10 |
| 0x765279 | NONE | unknown | [esp + 0x5c] | 0x765239->0x47aa30 0x765249->0x47af10 0x765253->0x431f10 0x765260->0x65d150 0x765269->0x4325c0 0x765279->0x47af10 |
| 0x765339 | NONE | unknown | [esp + 0xb4] | 0x7652ea->0x7b4630 0x7652f1->0x7b4ed0 0x7652fa->0x7b46f0 0x76530b->0x527640 0x765314->0x7b46f0 0x765326->0x47aa30 0x765339->0x47af10 |
| 0x765498 | NONE | unknown | [esp + 0x54] | 0x765438->0x40e320 0x765441->0x40e320 0x765457->0x40e340 0x765488->0x47aa30 0x765498->0x47af10 |
| 0x7654c8 | NONE | unknown | [esp + 0x54] | 0x765488->0x47aa30 0x765498->0x47af10 0x7654a2->0x431f10 0x7654af->0x65d150 0x7654b8->0x4325c0 0x7654c8->0x47af10 |
| 0x76553e | NONE | unknown | [esp + 0xac] | 0x7654e0->0x4325c0 0x7654f1->0x431b80 0x7654ff->0x7b4630 0x765516->0x527640 0x76551f->0x7b46f0 0x76552b->0x47aa30 0x76553e->0x47af10 |
| 0x765597 | NONE | unknown | [esp + 8] | 0x76553e->0x47af10 0x76554f->0x526420 0x765566->0x431b80 0x76556f->0x5256f0 0x765587->0x47aa30 0x765597->0x47af10 |
| 0x7655c8 | NONE | unknown | unknown |  |
| 0x76957a | NONE | unknown | [esp + 0xb8] | 0x769567->0x47aa30 0x76957a->0x47af10 |
| 0x769b3b | NONE | unknown | [esp + 0xc0] | 0x769ae2->0x529820 0x769aeb->0x7b46f0 0x769af4->0x7b46f0 0x769b0c->0x7b46f0 0x769b15->0x7b46f0 0x769b3b->0x47af10 |
| 0x769b5f | NONE | unknown | [esp + 0xb8] | 0x769b0c->0x7b46f0 0x769b15->0x7b46f0 0x769b3b->0x47af10 0x769b4c->0x526420 0x769b5f->0x47af10 |
| 0x778786 | 0x778756->0x47a9d0 ecx=[esp + 0x68] | [esp + 0x68] | [esp + 0x68] | 0x778736->0x7b4620 0x77873f->0x7b66c0 0x778748->0x7b66c0 0x778756->0x47a9d0 0x778760->0x431f10 0x77876d->0x65d150 0x778776->0x4325c0 0x778786->0x47af10 |
| 0x778a7b | 0x778a3d->0x47a9d0 ecx=[esp + 0x88] | [esp + 0x88] | [esp + 0x84] | 0x778a3d->0x47a9d0 0x778a4c->0x431f10 0x778a5c->0x65d150 0x778a68->0x4325c0 0x778a7b->0x47af10 |
| 0x779875 | 0x779843->0x47a9d0 ecx=[esp + 0x4c] | [esp + 0x4c] | [esp + 0x48] | 0x779817->0x431b80 0x779843->0x47a9d0 0x77984f->0x431f10 0x77985c->0x65d150 0x779865->0x4325c0 0x779875->0x47af10 |
| 0x779a85 | 0x779a53->0x47a9d0 ecx=[esp + 0x4c] | [esp + 0x4c] | [esp + 0x48] | 0x779a27->0x431b80 0x779a53->0x47a9d0 0x779a5f->0x431f10 0x779a6c->0x65d150 0x779a75->0x4325c0 0x779a85->0x47af10 |
| 0x779cd5 | 0x779ca3->0x47a9d0 ecx=[esp + 0x54] | [esp + 0x54] | [esp + 0x50] | 0x779c7e->0x431b80 0x779ca3->0x47a9d0 0x779caf->0x431f10 0x779cbc->0x65d150 0x779cc5->0x4325c0 0x779cd5->0x47af10 |
| 0x779f55 | 0x779f23->0x47a9d0 ecx=[esp + 0x54] | [esp + 0x54] | [esp + 0x50] | 0x779efe->0x431b80 0x779f23->0x47a9d0 0x779f2f->0x431f10 0x779f3c->0x65d150 0x779f45->0x4325c0 0x779f55->0x47af10 |
| 0x77a127 | 0x77a0f7->0x47a9d0 ecx=[esp + 0x60] | [esp + 0x60] | [esp + 0x64] | 0x77a0cd->0x7b4940 0x77a0d8->0x7b5b30 0x77a0e1->0x5176b0 0x77a0f7->0x47a9d0 0x77a101->0x431f10 0x77a10e->0x65d150 0x77a117->0x4325c0 0x77a127->0x47af10 |

## 6 0x47a9d0 this 槽传播与返回值
| addr | bytes | instruction | 说明 |
|---|---|---|---|
| 0x0047a9d0 | 56 | push esi | push esi：保存调用者 esi；esp = E-4 |
| 0x0047a9d1 | 8bf1 | mov esi, ecx | mov esi,ecx：入口 this(ecx) -> esi |
| 0x0047a9d3 | e84871fbff | call 0x431b20 | call 0x431b20（stdcall ret N，此处不显式清理 esp） |
| 0x0047a9d8 | 8b442408 | mov eax, dword ptr [esp + 8] | mov eax,[esp+8]：读取第 1 个显式参数（相对入口 esp 为 E+4） |
| 0x0047a9dc | 8bce | mov ecx, esi | mov ecx,esi：this 回 ecx |
| 0x0047a9de | 50 | push eax | push eax：压入显式参数 |
| 0x0047a9df | c6465400 | mov byte ptr [esi + 0x54], 0 | mov byte [esi+0x54],0：写 this 字段 |
| 0x0047a9e3 | c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov dword [esi],0x7e1668：写 vptr |
| 0x0047a9e9 | e822040000 | call 0x47ae10 | call 0x47ae10：this 仍由 esi 持有，mov ecx,esi 已在 0x47a9dc 完成 |
| 0x0047a9ee | 8bc6 | mov eax, esi | mov eax,esi：返回值 = this |
| 0x0047a9f0 | 5e | pop esi | pop esi：恢复 esp |
| 0x0047a9f1 | c20400 | ret 4 | ret 4：stdcall 返回并弹 1 个参数 |

- 外部栈槽存储：无 `mov [esp+...], ecx/esi`；仅 0x47a9d0 `push esi`（保存寄存器）与 0x47a9df/0x47a9e3 写 this 指向的对象字段。
- 作为 call 参数传出：0x47a9de `push eax` 传的是参数值，不是 this；0x47a9e9 `call 0x47ae10` 以 ecx=this 传入。
- 作为返回值传出：`0x47a9ee mov eax,esi` → `0x47a9f1 c2 04 00 ret 4`，返回 eax=this（对象指针）。
- 结论：0x47a9d0 的 this **没有**被写入任何外部栈槽；它只在函数内部经 ecx/esi 传递，并作为返回值/ecx 参数传出。

## 7 精确栈配平（按指令起点回溯，唯一采信口径）
对象地址口径：`lea ecx,[esp+X]` 执行时 ecx 固化为 `ESP_at_lea + X`，后续 push/call 不改变 ecx。窗口起点 ESP=0，所有 E8 按实测 callee-cleanup（stdcall, 每 call 后 caller ESP -=4）配平。

| af10 | ctor | ctor lea: ESP+X -> obj | af10 lea: ESP+X -> obj | 同对象地址 |
|---|---|---|---|---|
| 0x778786 | 0x778756->0x47a9d0 | 0x77874d: -12+0x68 = +92 | 0x77877b: -36+0x68 = +68 | NO |
| 0x778a7b | 0x778a3d->0x47a9d0 | 0x778a32: -224+0x88 = -88 | 0x778a6d: -244+0x84 = -112 | NO |
| 0x779875 | 0x779843->0x47a9d0 | 0x77983f: -12+0x4c = +64 | 0x77986a: -32+0x48 = +40 | NO |
| 0x779a85 | 0x779a53->0x47a9d0 | 0x779a4f: -12+0x4c = +64 | 0x779a7a: -32+0x48 = +40 | NO |
| 0x779cd5 | 0x779ca3->0x47a9d0 | 0x779c9f: -8+0x54 = +76 | 0x779cca: -28+0x50 = +52 | NO |
| 0x779f55 | 0x779f23->0x47a9d0 | 0x779f1f: -8+0x54 = +76 | 0x779f4a: -28+0x50 = +52 | NO |
| 0x77a127 | 0x77a0f7->0x47a9d0 | 0x77a0f3: -16+0x60 = +80 | 0x77a123: -44+0x64 = +56 | NO |

- 7 个候选点中仅 0x778786 的 ecx 字面偏移相同（均 `[esp+0x68]`），但两处 lea 时 ESP 相差 +24，对象绝对地址 +92 vs +68（相差 24 字节），仍为不同槽；其余 6 个字面偏移即不同。
- 结论：21 个 0x47af10 调用点中，**不存在**任一可静态配平的“0x47a9d0 构造对象同槽”实例。禁止把同名寄存器/相同字面偏移直接当成数据流等价。

## 8 虚表与 0x47af10 本体反证
- 0x7e1668: `501940004019400010ae470050d16500` dwords=['0x401950', '0x401940', '0x47ae10', '0x65d150']
- 0x7e16b0: `a019400040194000c03f470050d16500` dwords=['0x4019a0', '0x401940', '0x473fc0', '0x65d150']
- 0x7e3a2c: `1026430040194000801e430050d16500` dwords=['0x432610', '0x401940', '0x431e80', '0x65d150']
- 0x7e1668+4 的 dword = 0x401940（==0x47af10 ? False）；0x7e1668+8 = 0x47ae10。
- 0x47af10 首指令：
  - 0x0047af10 53 push ebx
  - 0x0047af11 56 push esi
  - 0x0047af12 57 push edi
  - 0x0047af13 8bf1 mov esi, ecx
  - 0x0047af15 e8a676fbff call 0x4325c0
  - 0x0047af1a 8b5c2410 mov ebx, dword ptr [esp + 0x10]
  - 0x0047af1e 85db test ebx, ebx
  - 0x0047af20 750b jne 0x47af2d
  - 0x0047af22 8b06 mov eax, dword ptr [esi]
  - 0x0047af24 53 push ebx
  - 0x0047af25 53 push ebx
  - 0x0047af26 6a02 push 2
  - 0x0047af28 8bce mov ecx, esi
  - 0x0047af2a ff5040 call dword ptr [eax + 0x40]
  - 0x0047af2d 8a4654 mov al, byte ptr [esi + 0x54]
  - 0x0047af30 8b7c2414 mov edi, dword ptr [esp + 0x14]
  - 0x0047af34 84c0 test al, al
  - 0x0047af36 751b jne 0x47af53
  - 0x0047af38 83ff02 cmp edi, 2
  - 0x0047af3b 7416 je 0x47af53
  - 0x0047af3d 8b16 mov edx, dword ptr [esi]
  - 0x0047af3f 53 push ebx
  - 0x0047af40 8bce mov ecx, esi
  - 0x0047af42 ff5208 call dword ptr [edx + 8]
  - 0x0047af45 57 push edi
  - 0x0047af46 8bce mov ecx, esi
  - 0x0047af48 e82370fbff call 0x431f70
  - 0x0047af4d 5f pop edi
  - 0x0047af4e 5e pop esi
  - 0x0047af4f 5b pop ebx
- 0x47aa00 是第二个写 0x7e1668 的构造入口（`call 0x7b5440; push eax; call 0x47ae10`），0x47aa30 是第三个仅写表不调 0x47ae10 的入口。
- 含义：0x47af10 不是 0x7e1668 虚表的直接槽；即使对象 vptr = 0x7e1668，其 +4 槽也不是 0x47af10。

## 9 正反控（同命令输出）
- POS 0x47a9e3: `c70668167e00` == c70668167e00
- POS 0x47aa10: `c70668167e00` == c70668167e00
- POS 0x47a9d3 E8 `e84871fbff` -> 0x431b20 == 0x431b20 ? True
- NEG 0x7e1669: `1940` is `c706` ? False
- NEG .text 中 `c70668167e00` 全量命中数 = 7
- NEG 0x47a9d1 不作为指令起点：控制性声明，不采信。

## 10 结论表
| 假设 | 支持证据 | 仍缺证据 / 反证 | 判定 |
|---|---|---|---|
| H1（独立构造入口且 this 与下游 0x47af10 同槽） | 0x47a9d0/0x47aa00 确为 `push esi; mov esi,ecx; ... mov [esi],0x7e1668; call 0x47ae10; mov eax,esi; ret 4` 的独立构造样式；13 个 E8 调用点。 | 21 个 0x47af10 调用点只有 7 个在 96 字节窗口内出现 0x47a9d0；精确配平后 7/7 绝对槽不同（含字面相同的 0x778786: 92 vs 68）。0x47a9d0 不把 this 写入任何外部栈槽。 | **不成立**（静态同槽实例=0） |
| H2（写表只是局部初始化，this 未传播到 0x47af10） | 0x47a9d0 仅经 ecx/esi 内部传播；外部出口只有 eax 返回值与 ecx 调用参数；0x47ae10 同理由 ebx 持有 this。 | 无法证明所有 13 个 0x47a9d0 调用者的对象后续都完全不进入 0x47af10（例如跨函数返回值传递）；但这不是本卡要求的 96 字节窗口同槽证据。 | **部分支持**（在窗口口径内成立） |
| H3（静态证据不足 / 跨 stdcall 栈平衡或间接调用限制不能闭合） | 存在 `call dword ptr [edx+4]` 间接调用；0x7e1668+4 并非 0x47af10；96 字节窗口对多数 callsite 截断。 | 本卡要求的 21 点同槽判定已通过精确配平完成（0 实例），但“对象经 eax 返回值跨函数传入 0x47af10”的全程序数据流不在本卡窗口内。 | **保留边界**：不强行闭合跨函数传播 |

- **显式回答**：21 个 0x47af10 调用点中，可静态配平的“独立构造同槽”实例数 = 0。
- **H3 边界**：本结论只覆盖直接 E8 调用点 + 96 字节窗口 + 绝对栈槽配平；不覆盖跨函数返回值传播、间接调用与运行期动态分派。

## 11 收尾统计
- lines=698
- elapsed_seconds_measured=2.39
- rounds: 17
- overtime: NO_OVERTIME
