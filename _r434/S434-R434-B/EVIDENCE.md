# S434-R434-B 0x47AAC0 与 0x47ADC0 清表函数字段布局独立复核 · EVIDENCE

## 元信息
- 任务编号：S434-R434-B（角色 executor / 家族 hy4 / provider magpie-anthropic / model work/cn:hy4flash-free）
- 取证方式：单次 Python 脚本运行，capstone detail=True 仅作用于两处小区间 + 一处反控区间；未启动 gamemd.exe，未做运行期推断
- 实际轮次：`__ACTUAL_ROUNDS__`（主会话回填）
- 实际轮次：7（任务2437，请80） | OVERTIME：无
- EXE：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- 期望 sha256：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- 实测 sha256：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` — **PASS**
- 文件大小：4825360 字节；VA→raw 映射：VA-0x400000
- 区间：A=[0047AAC0,0047AB10) 长 0x50；B=[0047ADC0,0047AE02) 长 0x42；合计 0x92 (<0x100)
- 归一化规则：全局头绝对 disp32 0089E410 → A5A5A5A5；入口绝对 VA → B4B4B4B4；call rel32 → 5A5A5A5A（目标身份另以 VA 序列单独对比）

### 函数A 主干反汇编 [0047AAC0,0047AB10) 请求长度=0x50 实读=80 指令覆盖=80
```text
0047AAC0  56                       push     esi
0047AAC1  8B 35 10 E4 89 00        mov      esi, dword ptr [0x89e410]
0047AAC7  85 F6                    test     esi, esi
0047AAC9  74 23                    je       0x47aaee
0047AACB  57                       push     edi
0047AACC  8B 46 04                 mov      eax, dword ptr [esi + 4]
0047AACF  8B 3E                    mov      edi, dword ptr [esi]
0047AAD1  85 C0                    test     eax, eax
0047AAD3  74 09                    je       0x47aade
0047AAD5  50                       push     eax
0047AAD6  E8 0D E9 34 00           call     0x7c93e8
0047AADB  83 C4 04                 add      esp, 4
0047AADE  56                       push     esi
0047AADF  E8 59 E0 34 00           call     0x7c8b3d
0047AAE4  83 C4 04                 add      esp, 4
0047AAE7  8B F7                    mov      esi, edi
0047AAE9  85 FF                    test     edi, edi
0047AAEB  75 DF                    jne      0x47aacc
0047AAED  5F                       pop      edi
0047AAEE  C7 05 10 E4 89 00 00 00 00 00 mov      dword ptr [0x89e410], 0
0047AAF8  B9 1C E4 89 00           mov      ecx, 0x89e41c
0047AAFD  5E                       pop      esi
0047AAFE  E9 0D 00 00 00           jmp      0x47ab10
0047AB03  90                       nop      
0047AB04  90                       nop      
0047AB05  90                       nop      
0047AB06  90                       nop      
0047AB07  90                       nop      
0047AB08  90                       nop      
0047AB09  90                       nop      
0047AB0A  90                       nop      
0047AB0B  90                       nop      
0047AB0C  90                       nop      
0047AB0D  90                       nop      
0047AB0E  90                       nop      
0047AB0F  90                       nop      
```
**操作数明细（字段/调用依据）**：
- 0047AAC0 push esi :: REG esi size=4
- 0047AAC1 mov esi, dword ptr [0x89e410] :: REG esi size=4; MEM [0x89e410] disp=9036816 size=4
- 0047AAC7 test esi, esi :: REG esi size=4; REG esi size=4
- 0047AAC9 je 0x47aaee :: IMM 0x47AAEE size=4
- 0047AACB push edi :: REG edi size=4
- 0047AACC mov eax, dword ptr [esi + 4] :: REG eax size=4; MEM [esi+0x4] disp=4 size=4
- 0047AACF mov edi, dword ptr [esi] :: REG edi size=4; MEM [esi] disp=0 size=4
- 0047AAD1 test eax, eax :: REG eax size=4; REG eax size=4
- 0047AAD3 je 0x47aade :: IMM 0x47AADE size=4
- 0047AAD5 push eax :: REG eax size=4
- 0047AAD6 call 0x7c93e8 :: IMM 0x7C93E8 size=4
- 0047AADB add esp, 4 :: REG esp size=4; IMM 0x4 size=4
- 0047AADE push esi :: REG esi size=4
- 0047AADF call 0x7c8b3d :: IMM 0x7C8B3D size=4
- 0047AAE4 add esp, 4 :: REG esp size=4; IMM 0x4 size=4
- 0047AAE7 mov esi, edi :: REG esi size=4; REG edi size=4
- 0047AAE9 test edi, edi :: REG edi size=4; REG edi size=4
- 0047AAEB jne 0x47aacc :: IMM 0x47AACC size=4
- 0047AAED pop edi :: REG edi size=4
- 0047AAEE mov dword ptr [0x89e410], 0 :: MEM [0x89e410] disp=9036816 size=4; IMM 0x0 size=4
- 0047AAF8 mov ecx, 0x89e41c :: REG ecx size=4; IMM 0x89E41C size=4
- 0047AAFD pop esi :: REG esi size=4
- 0047AAFE jmp 0x47ab10 :: IMM 0x47AB10 size=4
**节点字段偏移访问集合（base=esi, 无 index）**：[esi], [esi+0x4]
**全部内存操作数**：0047AAC1:[0x89e410](disp=9036816), 0047AACC:[esi+0x4](disp=4), 0047AACF:[esi](disp=0), 0047AAEE:[0x89e410](disp=9036816)
**调用序列（按地址顺序）与目标 rel32 验算**：
- call@0047AAD6 -> 007C93E8 | 指令长=5 | 字节rel32=+3467533 | 期望=target-(ip+len)=+3467533 | OK
- call@0047AADF -> 007C8B3D | 指令长=5 | 字节rel32=+3465305 | 期望=target-(ip+len)=+3465305 | OK
**调用目标 VA 序列**：007C93E8 -> 007C8B3D
**栈帧指令**：0047AAC0 push esi; 0047AACB push edi; 0047AAD5 push eax; 0047AADB add esp, 4; 0047AADE push esi; 0047AAE4 add esp, 4; 0047AAED pop edi; 0047AAFD pop esi
**出口**：终止指令=0047AAFE jmp 0x47ab10 | 类型=tail-jmp->0047AB10 | 代码段长度=0x43 | 尾部填充=全 nop(13 条) | 边界=0047AB10 | 正控=PASS
**head 槽写指令**：0047AAEE mov [head],IMM 0x0
**ecx 设置指令**：0047AAF8 mov ecx, 0x89e41c
### 函数B 主干反汇编 [0047ADC0,0047AE02) 请求长度=0x42 实读=66 指令覆盖=66
```text
0047ADC0  56                       push     esi
0047ADC1  8B 35 10 E4 89 00        mov      esi, dword ptr [0x89e410]
0047ADC7  85 F6                    test     esi, esi
0047ADC9  74 2B                    je       0x47adf6
0047ADCB  57                       push     edi
0047ADCC  8B 46 04                 mov      eax, dword ptr [esi + 4]
0047ADCF  8B 3E                    mov      edi, dword ptr [esi]
0047ADD1  85 C0                    test     eax, eax
0047ADD3  74 09                    je       0x47adde
0047ADD5  50                       push     eax
0047ADD6  E8 0D E6 34 00           call     0x7c93e8
0047ADDB  83 C4 04                 add      esp, 4
0047ADDE  56                       push     esi
0047ADDF  E8 59 DD 34 00           call     0x7c8b3d
0047ADE4  83 C4 04                 add      esp, 4
0047ADE7  8B F7                    mov      esi, edi
0047ADE9  85 FF                    test     edi, edi
0047ADEB  75 DF                    jne      0x47adcc
0047ADED  89 3D 10 E4 89 00        mov      dword ptr [0x89e410], edi
0047ADF3  5F                       pop      edi
0047ADF4  5E                       pop      esi
0047ADF5  C3                       ret      
0047ADF6  C7 05 10 E4 89 00 00 00 00 00 mov      dword ptr [0x89e410], 0
0047AE00  5E                       pop      esi
0047AE01  C3                       ret      
```
**操作数明细（字段/调用依据）**：
- 0047ADC0 push esi :: REG esi size=4
- 0047ADC1 mov esi, dword ptr [0x89e410] :: REG esi size=4; MEM [0x89e410] disp=9036816 size=4
- 0047ADC7 test esi, esi :: REG esi size=4; REG esi size=4
- 0047ADC9 je 0x47adf6 :: IMM 0x47ADF6 size=4
- 0047ADCB push edi :: REG edi size=4
- 0047ADCC mov eax, dword ptr [esi + 4] :: REG eax size=4; MEM [esi+0x4] disp=4 size=4
- 0047ADCF mov edi, dword ptr [esi] :: REG edi size=4; MEM [esi] disp=0 size=4
- 0047ADD1 test eax, eax :: REG eax size=4; REG eax size=4
- 0047ADD3 je 0x47adde :: IMM 0x47ADDE size=4
- 0047ADD5 push eax :: REG eax size=4
- 0047ADD6 call 0x7c93e8 :: IMM 0x7C93E8 size=4
- 0047ADDB add esp, 4 :: REG esp size=4; IMM 0x4 size=4
- 0047ADDE push esi :: REG esi size=4
- 0047ADDF call 0x7c8b3d :: IMM 0x7C8B3D size=4
- 0047ADE4 add esp, 4 :: REG esp size=4; IMM 0x4 size=4
- 0047ADE7 mov esi, edi :: REG esi size=4; REG edi size=4
- 0047ADE9 test edi, edi :: REG edi size=4; REG edi size=4
- 0047ADEB jne 0x47adcc :: IMM 0x47ADCC size=4
- 0047ADED mov dword ptr [0x89e410], edi :: MEM [0x89e410] disp=9036816 size=4; REG edi size=4
- 0047ADF3 pop edi :: REG edi size=4
- 0047ADF4 pop esi :: REG esi size=4
- 0047ADF6 mov dword ptr [0x89e410], 0 :: MEM [0x89e410] disp=9036816 size=4; IMM 0x0 size=4
- 0047AE00 pop esi :: REG esi size=4
**节点字段偏移访问集合（base=esi, 无 index）**：[esi], [esi+0x4]
**全部内存操作数**：0047ADC1:[0x89e410](disp=9036816), 0047ADCC:[esi+0x4](disp=4), 0047ADCF:[esi](disp=0), 0047ADED:[0x89e410](disp=9036816), 0047ADF6:[0x89e410](disp=9036816)
**调用序列（按地址顺序）与目标 rel32 验算**：
- call@0047ADD6 -> 007C93E8 | 指令长=5 | 字节rel32=+3466765 | 期望=target-(ip+len)=+3466765 | OK
- call@0047ADDF -> 007C8B3D | 指令长=5 | 字节rel32=+3464537 | 期望=target-(ip+len)=+3464537 | OK
**调用目标 VA 序列**：007C93E8 -> 007C8B3D
**栈帧指令**：0047ADC0 push esi; 0047ADCB push edi; 0047ADD5 push eax; 0047ADDB add esp, 4; 0047ADDE push esi; 0047ADE4 add esp, 4; 0047ADF3 pop edi; 0047ADF4 pop esi; 0047AE00 pop esi
**出口**：终止指令=0047AE01 ret  | 类型=ret | 代码段长度=0x42 | 尾部填充=无(0 条) | 边界=0047AE02 | 正控=PASS
**head 槽写指令**：0047ADED mov [head],REG edi; 0047ADF6 mov [head],IMM 0x0
**ecx 设置指令**：∅

## 原始字节 / 归一化字节 / 逐字节差异表
- 函数A 原始：56 8B 35 10 E4 89 00 85 F6 74 23 57 8B 46 04 8B 3E 85 C0 74 09 50 E8 0D E9 34 00 83 C4 04 56 E8 59 E0 34 00 83 C4 04 8B F7 85 FF 75 DF 5F C7 05 10 E4 89 00 00 00 00 00 B9 1C E4 89 00 5E E9 0D 00 00 00 90 90 90 90 90 90 90 90 90 90 90 90 90
- 函数A 归一：56 8B 35 A5 A5 A5 A5 85 F6 74 23 57 8B 46 04 8B 3E 85 C0 74 09 50 E8 5A 5A 5A 5A 83 C4 04 56 E8 5A 5A 5A 5A 83 C4 04 8B F7 85 FF 75 DF 5F C7 05 A5 A5 A5 A5 00 00 00 00 B9 1C E4 89 00 5E E9 0D 00 00 00 90 90 90 90 90 90 90 90 90 90 90 90 90
- 函数A 归一化注记：HEAD_abs32@+0x3, HEAD_abs32@+0x30, call_rel32@+0x16, call_rel32@+0x1f
- 函数A 代码段（入口→终止指令含终止）长度=0x43；尾部填充=13 条
- 函数B 原始：56 8B 35 10 E4 89 00 85 F6 74 2B 57 8B 46 04 8B 3E 85 C0 74 09 50 E8 0D E6 34 00 83 C4 04 56 E8 59 DD 34 00 83 C4 04 8B F7 85 FF 75 DF 89 3D 10 E4 89 00 5F 5E C3 C7 05 10 E4 89 00 00 00 00 00 5E C3
- 函数B 归一：56 8B 35 A5 A5 A5 A5 85 F6 74 2B 57 8B 46 04 8B 3E 85 C0 74 09 50 E8 5A 5A 5A 5A 83 C4 04 56 E8 5A 5A 5A 5A 83 C4 04 8B F7 85 FF 75 DF 89 3D A5 A5 A5 A5 5F 5E C3 C7 05 A5 A5 A5 A5 00 00 00 00 5E C3
- 函数B 归一化注记：HEAD_abs32@+0x3, HEAD_abs32@+0x2f, HEAD_abs32@+0x38, call_rel32@+0x16, call_rel32@+0x1f
- 函数B 代码段（入口→终止指令含终止）长度=0x42；尾部填充=0 条

### 原始逐字节差异（公共前缀内） 共 23 处
| 偏移 | A | B |
|---:|:---:|:---:|
| +0xA | 23 | 2B |
| +0x18 | E9 | E6 |
| +0x21 | E0 | DD |
| +0x2D | 5F | 89 |
| +0x2E | C7 | 3D |
| +0x2F | 05 | 10 |
| +0x30 | 10 | E4 |
| +0x31 | E4 | 89 |
| +0x32 | 89 | 00 |
| +0x33 | 00 | 5F |
| +0x34 | 00 | 5E |
| +0x35 | 00 | C3 |
| +0x36 | 00 | C7 |
| +0x37 | 00 | 05 |
| +0x38 | B9 | 10 |
| +0x39 | 1C | E4 |
| +0x3A | E4 | 89 |
| +0x3B | 89 | 00 |
| +0x3D | 5E | 00 |
| +0x3E | E9 | 00 |
| +0x3F | 0D | 00 |
| +0x40 | 00 | 5E |
| +0x41 | 00 | C3 |

### 归一化逐字节差异（公共前缀内） 共 18 处
| 偏移 | A | B |
|---:|:---:|:---:|
| +0xA | 23 | 2B |
| +0x2D | 5F | 89 |
| +0x2E | C7 | 3D |
| +0x2F | 05 | A5 |
| +0x33 | A5 | 5F |
| +0x34 | 00 | 5E |
| +0x35 | 00 | C3 |
| +0x36 | 00 | C7 |
| +0x37 | 00 | 05 |
| +0x38 | B9 | A5 |
| +0x39 | 1C | A5 |
| +0x3A | E4 | A5 |
| +0x3B | 89 | A5 |
| +0x3D | 5E | 00 |
| +0x3E | E9 | 00 |
| +0x3F | 0D | 00 |
| +0x40 | 00 | 5E |
| +0x41 | 00 | C3 |

### 函数体（入口→终止指令含终止）归一化差异：公共长度 0x42；A 体长=0x43，B 体长=0x42 共 18 处
| 偏移 | A | B |
|---:|:---:|:---:|
| +0xA | 23 | 2B |
| +0x2D | 5F | 89 |
| +0x2E | C7 | 3D |
| +0x2F | 05 | A5 |
| +0x33 | A5 | 5F |
| +0x34 | 00 | 5E |
| +0x35 | 00 | C3 |
| +0x36 | 00 | C7 |
| +0x37 | 00 | 05 |
| +0x38 | B9 | A5 |
| +0x39 | 1C | A5 |
| +0x3A | E4 | A5 |
| +0x3B | 89 | A5 |
| +0x3D | 5E | 00 |
| +0x3E | E9 | 00 |
| +0x3F | 0D | 00 |
| +0x40 | 00 | 5E |
| +0x41 | 00 | C3 |

## 正反控制（同一命令输出）
- 正控A：区间末字节=90 90 90 90；终止指令=0047AAFE jmp 0x47ab10；类型=tail-jmp->0047AB10；代码段长度=0x43；尾部填充=全 nop(13)；PASS（ret 或等价出口 tail-jmp，且对齐代码段边界）
- 正控B：区间末字节=00 00 5E C3；终止指令=0047AE01 ret ；类型=ret；代码段长度=0x42；尾部填充=全 nop(0)；PASS（ret 或等价出口 tail-jmp，且对齐代码段边界）
- 反控虚构区间 [0047AAC1,0047AB11)：请求长度=0x50 实读=80 覆盖=79 指令数=35 非法/'.byte'=0 末条=nop  终止指令=无
- 反控判定：PASS：未产生有效函数形态（期望不产生有效函数反汇编）
- 长度校验：A 实读==请求 True；B 实读==请求 True；反控 实读==请求 True
- 反控前 4 条：
```text
0047AAC1  8B 35 10 E4 89 00        mov      esi, dword ptr [0x89e410]
0047AAC7  85 F6                    test     esi, esi
0047AAC9  74 23                    je       0x47aaee
0047AACB  57                       push     edi
```

## 对比结论依据
1. 归一化全域字节相同：False（A 长=80，B 长=66）
2. 函数体（入口→终止指令含终止）归一化字节完全相同：False（A 体长=0x43，B 体长=0x42，公共段差异=18）
3. 节点字段偏移集合相同：True（A=[0, 4]；B=[0, 4]）
4. 调用目标 VA 序列相同：True（A=['007C93E8', '007C8B3D']；B=['007C93E8', '007C8B3D']）
5. 出口类型相同：False（A=tail-jmp->0047AB10；B=ret）
6. head 槽写指令序列相同：False（A=['0047AAEE mov [head],IMM 0x0']；B=['0047ADED mov [head],REG edi', '0047ADF6 mov [head],IMM 0x0']）
7. ecx 设置指令序列相同：False（A=['0047AAF8 mov ecx, 0x89e41c']；B=[]）
8. 栈帧 push/pop 序列相同：False（A=['push esi', 'push edi', 'push eax', 'add esp, 4', 'push esi', 'add esp, 4', 'pop edi', 'pop esi']；B=['push esi', 'push edi', 'push eax', 'add esp, 4', 'push esi', 'add esp, 4', 'pop edi', 'pop esi', 'pop esi']）
9. 两区间出口均为 ret/等价且对齐边界：True
10. 全部 call rel32 验算：True

## 结论
- **H2 片段同构：仅清表主干（遍历+两次释放+head 置零）同构，但存在实质差异——head 写指令形式不同、ecx 尾调用设置多/少一条、出口类型不同(ret vs tail-jmp)、栈帧 push/pop 序列不同、归一化字节存在差异；R433 的'逐字节同构'结论须收窄为'清表主干同构'。**
- 关键差异解读（基于实测字节，不猜测符号名/类名）：
  - 函数A 在 head 归零后有 `mov ecx, 0x89E41C` + `pop esi` + `jmp 0x47AB10`（区间末），即带 ecx 参数的**尾跳**出口；函数B 在 head 归零后为 `pop esi; ret`（空表路径）与 `mov [head],edi; pop edi; pop esi; ret`（遍历路径）的**直接返回**出口。
  - 两函数节点字段偏移集均为 {[esi], [esi+4]}（next=[esi], 串指针=[esi+4]），释放调用序列均为 0x7C93E8 → 0x7C8B3D，rel32 全部验算 OK；主干确为同构。
  - 函数A 的区间 [0047AAC0,0047AB10) 以 jmp 0x47AB10 结束（尾跳目标恰为区间末），后随 13 条 nop 填充；函数B 以 ret 结束、无填充。故正控 A 需按'等价出口 tail-jmp'判定，非 invalid boundary。
- 仍缺证据：未做任何运行期验证（卡内禁止）；调用目标仅记录为 VA，未反查符号/语义；未扩窗检查 0x47AB10 尾跳目标与 0x89E41C 槽语义（卡内禁止扩窗）；入口绝对地址归一化仅覆盖本区间内实际出现的引用；尾部 nop 填充未做跨函数归属判定。

## 备注
- 本文件为 S434-R434-B 唯一允许写入的产物；未修改 R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE。
- 实际轮次与 OVERTIME 字段保留占位，由主会话回填。
