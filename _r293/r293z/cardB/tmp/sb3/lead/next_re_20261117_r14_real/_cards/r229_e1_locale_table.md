# R229 E1 · locale 折叠/排序层三底层 + 0xb78298 表写入者

## 0 环境与方法

工作目录 /home/t628/projects/ra2-campaign-forge；目标 ra2bench/gamemd.exe，PE32，ImageBase 0x400000。辅助库 _r229_r17/lib_r229.py。全程 detail=False / disasm_lite，无任何整段 detail=True。

.text 实测范围：TEXT_VA0=0x401000，raw_end=0x7e1000，vsz_end=0x7e038d，rawlen=0x3e0000。全 .text 流式 build_endmap 得 1394161 条指令；0x7c8000..0x7e1000 子域 37539 条。E8 站点全部经 build_endmap 的 ends 映射复核，131 个站点 0 个不在指令边界上。

## 1 三函数定体

### 0x7cb063
CFG 指令 78 条（来源：cfg 返回列表首尾 0x7cb063/0x7cb12e；入口字节 55 8b ec 51 83 3d a0 82 b7 00 @0x7cb063）。范围 0x7cb063..0x7cb12e。ret 1 个：0x7cb12d，字节 c3，c3 无 imm16，stdcall/cdecl 由调用方清栈；arg 读 [ebp+8]（@0x7cb073 字节 8b 45 08、@0x7cb090 字节 8b 5d 08），[ebp+0xa] 是同一入参第 2 字节（@0x7cb0d9 字节 80 65 0a 00、@0x7cb0e8 字节 80 65 09 00），最大 [ebp+]=0x10（来源：CFG 全表扫描 [ebp+N]）；无 [esp+N]。推定入参数 1 个 4 字节指针（其字节 [0]/[1]/[9]/[a] 被读写）。
call 2 个：0x7cb0a9 字节 e8 63 62 00 00，rel +25187 -> 0x7d1311；0x7cb106 字节 e8 b7 5f 00 00，rel +24503 -> 0x7d10c2。

### 0x7cd9f5
CFG 指令 37 条（入口字节 55 8b ec 51 8b 45 08 @0x7cd9f5）。范围 0x7cd9f5..0x7cda56。ret 1 个：0x7cda55 字节 c3，imm16 无。arg 读 [ebp+8]（@0x7cd9f8 字节 8b 45 08），最大 [ebp+]=8；无 [esp+N]。推定 1 个 4 字节参数。
call 7 个：0x7cda10 e8 1b ba ff ff -> 0x7c9430（rel -17893）；0x7cda1e e8 f4 fe ff ff -> 0x7cd917（rel -268）；0x7cda26 e8 ca ff ff ff -> 0x7cd9f5（rel -54，自递归）；0x7cda32 ff 15 f4 11 7e 00 -> IAT 0x7e11f4（静态 dword 0x40f89c）；0x7cda3c e8 a7 b9 ff ff -> 0x7c93e8（rel -18009）；0x7cda44 e8 0d 00 00 00 -> 0x7cda56（rel +13）；0x7cda4d ff 15 e8 11 7e 00 -> IAT 0x7e11e8（静态 dword 0x40f8d8）。

### 0x7cda56
CFG 指令 7 条（入口字节 55 8b ec 51 8b 45 08 @0x7cda56）。范围 0x7cda56..0x7cda6b。ret 1 个：0x7cda6a 字节 c3，imm16 无。arg 读 [ebp+8]（@0x7cda59 字节 8b 45 08），最大 [ebp+]=8；无 [esp+N]。推定 1 个参数。
call 1 个：0x7cda63 ff 15 ec 11 7e 00 -> IAT 0x7e11ec（静态 dword 0x40f8c0）。

三函数 ret 全部为 c3、无 c2，参数按 cdecl 口径由调用方清栈；三函数各自最大 [ebp+] 来自 CFG 全表 [ebp+N] 枚举（来源分别为 0x7cb0d9 字节 80 65 0a 00 / 0x7cd9f8 字节 8b 45 08 / 0x7cda59 字节 8b 45 08）。

## 2 E8 直接 call 站点（全 .text）

总计 131 个站点，全部 5 字节 E8 rel32 且经 one() 确认为 call 指令、经 build_endmap 确认在真实指令边界（sites_not_in_endmap=0）。按目标分组：
- 0x7cb063：5 个。0x7c8db4 e8 aa 22 00 00，0x7c8dbe e8 a0 22 00 00，0x7cb040 e8 1e 00 00 00，0x7cd735 e8 29 d9 ff ff，0x7cd73f e8 1f d9 ff ff。
- 0x7cd9f5：55 个。0x7c8a99 e8574f0000，0x7c8d90 e8604c0000，0x7c93f3 e8fd450000，0x7c947e e872450000，0x7c9812 e8de410000，0x7cb033 e8bd290000，0x7cb267 e889270000，0x7cb416 e8da250000，0x7cb435 e8bb250000，0x7cbb90 e8601e0000，0x7cbc14 e8dc1d0000，0x7cbec3 e82d1b0000，0x7cc2d3 e81d170000，0x7cc46e e882150000，0x7cca63 e88d0f0000，0x7cd465 e88b050000，0x7cd4e4 e80c050000，0x7cd710 e8e0020000，0x7cda26 e8caffffff，0x7cdb37 e8b9feffff，0x7d06c1 e82fd3ffff，0x7d0f82 e86ecaffff，0x7d1080 e870c9ffff，0x7d16c0 e830c3ffff，0x7d2daf e841acffff，0x7d33a5 e84ba6ffff，0x7d3407 e8e9a5ffff，0x7d348d e863a5ffff，0x7d38ad e843a1ffff，0x7d39c5 e82ba0ffff，0x7d48fe e8f290ffff，0x7d49b5 e83b90ffff，0x7d4a9f e8518fffff，0x7d4ceb e8058dffff，0x7d4d10 e8e08cffff，0x7d4d35 e8bb8cffff，0x7d4fae e8428affff，0x7d573f e8b182ffff，0x7d5797 e85982ffff，0x7d77a4 e84c62ffff，0x7d93ac e84446ffff，0x7d93e4 e80c46ffff，0x7d96d5 e81b43ffff，0x7d9da6 e84a3cffff，0x7dc397 e85916ffff，0x7dd01f e8d109ffff，0x7dd16d e88308ffff，0x7dd1da e81608ffff，0x7dd1f6 e8fa07ffff，0x7dd31b e8d506ffff，0x7dd3f5 e8fb05ffff，0x7ddd36 e8bafcfeff，0x7ddf09 e8e7fafeff，0x7de051 e89ff9feff，0x7de15f e891f8feff。
- 0x7cda56：71 个。0x7c8aaf e8a24f0000，0x7c8de1 e8704c0000，0x7c940d e844460000，0x7c9419 e838460000，0x7c948d e8c4450000，0x7c982f e822420000，0x7cb050 e8012a0000，0x7cb2ed e864270000，0x7cb468 e8e9250000，0x7cb487 e8ca250000，0x7cbbd1 e8801e0000，0x7cbc26 e82b1e0000，0x7cbecc e8851b0000，0x7cc2f6 e85b170000，0x7cc491 e8c0150000，0x7ccb08 e8490f0000，0x7cd4d2 e87f050000，0x7cd5a7 e8aa040000，0x7cd770 e8e1020000，0x7cda44 e80d000000，0x7cdc93 e8befdffff，0x7cdd43 e80efdffff，0x7d06d7 e87ad3ffff，0x7d1026 e82bcaffff，0x7d1030 e821caffff，0x7d109d e8b4c9ffff，0x7d10a7 e8aac9ffff，0x7d16d8 e879c3ffff，0x7d16f8 e859c3ffff，0x7d2e62 e8efabffff，0x7d33b4 e89da6ffff，0x7d3477 e8daa5ffff，0x7d3622 e82fa4ffff，0x7d3914 e83da1ffff，0x7d39e2 e86fa0ffff，0x7d495c e8f590ffff，0x7d49a4 e8ad90ffff，0x7d49e4 e86d90ffff，0x7d49f6 e85b90ffff，0x7d4a02 e84f90ffff，0x7d4ab8 e8998fffff，0x7d4ad0 e8818fffff，0x7d4b50 e8018fffff，0x7d4d07 e84a8dffff，0x7d4d1c e8358dffff，0x7d4d66 e8eb8cffff，0x7d4eb5 e89c8bffff，0x7d4fa0 e8b18affff，0x7d4fc0 e8918affff，0x7d5785 e8cc82ffff，0x7d57f3 e85e82ffff，0x7d77c3 e88e62ffff，0x7d93ff e85246ffff，0x7d94b5 e89c45ffff，0x7d96f0 e86143ffff，0x7d9dc9 e8883cffff，0x7dc3dc e87516ffff，0x7dc3e8 e86916ffff，0x7dc3f5 e85c16ffff，0x7dd041 e8100affff，0x7dd0d9 e87809ffff，0x7dd1ba e89708ffff，0x7dd1e8 e86908ffff，0x7dd204 e84d08ffff，0x7dd329 e82807ffff，0x7dd407 e84a06ffff，0x7ddd58 e8f9fcfeff，0x7dddf4 e85dfcfeff，0x7ddf5b e8f6fafeff，0x7de069 e8e8f9feff，0x7de171 e8e0f8feff。

站点总表落盘：/tmp/r229_e1_calls.txt（135 行，sha256 294f51d1b672cf91b280976554a5bb4295186afac216505c7686555aef73edef）。注意 0x7cda26 与 0x7cda44 既是 0x7cd9f5 体内的 call（见 §1），也是全局站点。

## 3 0xb78298 表全部引用点

方法：build_endmap(0x7c8000,0x7e1000) 得 37539 条真实指令边界，逐条 insn_at 后筛选 op_str 含 0xb7829x..0xb782dx。计数 91 条。下列按 disp 分组，地址后括号为字节 hex 和解读。

disp=+0（基址，3 条，均 LEA/取址非内存读写）：
0x7c8d2c (8d 05 98 82 b7 00) lea eax,[0xb78298]；0x7cd697 (8d 05 98 82 b7 00) lea eax,[0xb78298]；0x7cddaf (8d 1c bd 98 82 b7 00) lea ebx,[edi*4+0xb78298] 带变址。

disp=+8 = 0xb782a0（29 条，全部为读，无写，详见 §4）；
disp=+12 = 0xb782a4：0x7d6830 (83 3d a4 82 b7 00 00) cmp dword [0xb782a4],0，读；
disp=+16 = 0xb782a8：0x7d6627 (39 1d a8 82 b7 00) cmp dword [0xb782a8],ebx，读；
disp=+20 = 0xb782ac：0x7d60b5 (83 3d ac 82 b7 00 00) cmp dword [0xb782ac],0，读；
disp=+24 = 0xb782b0（下列全部读）：
0x7cc36a (ff 35 b0 82 b7 00) push dword [0xb782b0]；0x7cc3c9 (ff 35 b0 82 b7 00) push；0x7cc3f3 (ff 35 b0 82 b7 00) push；0x7cc52f (ff 35 b0 82 b7 00) push；0x7cc572 (ff 35 b0 82 b7 00) push；0x7cc5c3 (ff 35 b0 82 b7 00) push；0x7cc628 (ff 35 b0 82 b7 00) push；0x7cdde0 (a1 b0 82 b7 00) mov eax,[0xb782b0]；0x7cde1c (a3 b0 82 b7 00) mov [0xb782b0],eax 写；0x7cde4f (a3 b0 82 b7 00) mov [0xb782b0],eax 写；0x7d1182 (a1 b0 82 b7 00) mov eax,[...]；0x7d3669 (a1 b0 82 b7 00) mov eax,[...]；0x7d4e02 (ff 35 b0 82 b7 00) push；0x7d4e3b (ff 35 b0 82 b7 00) push；0x7d6abd (39 1d b0 82 b7 00) cmp dword [0xb782b0],ebx；0x7d6ace (68 b0 82 b7 00) push 0xb782b0 立即数取址（非内存读）；0x7d6b54 (ff 35 b0 82 b7 00) push；0x7d7819 (ff 35 b0 82 b7 00) push；0x7d97cf (a1 b0 82 b7 00) mov eax,[...]；0x7d9e4f (ff 35 b0 82 b7 00) push；0x7d9e8f (ff 35 b0 82 b7 00) push；0x7da18a (a1 b0 82 b7 00) mov eax,[...]；0x7da376 (a1 b0 82 b7 00) mov eax,[...]；0x7da7f6 (a1 b0 82 b7 00) mov eax,[...]；0x7dc54e (a1 b0 82 b7 00) mov eax,[...]；0x7dc665 (a1 b0 82 b7 00) mov eax,[...]。写者 2 条：0x7cde1c 与 0x7cde4f。
disp=+28 = 0xb782b4：0x7cde26 (a3 b4 82 b7 00) mov [0xb782b4],eax 写；
disp=+32 = 0xb782b8：0x7cdfc2 (68 b8 82 b7 00) push 0xb782b8 立即数取址；0x7ce00c (68 b8 82 b7 00) push 0xb782b8 立即数取址；
disp=+36 = 0xb782bc：0x7cdfd8 (0f b7 05 bc 82 b7 00) movzx eax,word [0xb782bc] 读；
disp=+40 = 0xb782c0：0x7cdfdf (a3 c0 82 b7 00) mov [0xb782c0],eax 写；0x7ce024 (68 c0 82 b7 00) push 0xb782c0 立即数取址；
disp=+44 = 0xb782c4：0x7c9430 (ff 35 c4 82 b7 00) push dword [0xb782c4] 读；0x7d1059 (83 3d c4 82 b7 00 00) cmp dword [0xb782c4],0 读；0x7d33d5 (83 3d c4 82 b7 00 00) cmp dword [0xb782c4],0 读；
disp=+48 = 0xb782c8：0x7d06ca (8b 35 c8 82 b7 00) mov esi,[...] 读；0x7d06d2 (a3 c8 82 b7 00) mov [0xb782c8],eax 写；0x7d06e2 (a1 c8 82 b7 00) mov eax,[...] 读；0x7d06e8 (a1 c8 82 b7 00) mov eax,[...] 读；
disp=+52 = 0xb782cc：0x7d10ea (39 3d cc 82 b7 00) cmp dword [0xb782cc],edi 读；0x7d110e (89 1d cc 82 b7 00) mov [0xb782cc],ebx 写；0x7d112e (c7 05 cc 82 b7 00 02 00 00 00) mov dword [0xb782cc],2 写；0x7d114d (a1 cc 82 b7 00) mov eax,[...] 读；
disp=+56 = 0xb782d0：0x7d2bb6 (83 3c 85 d0 82 b7 00 00) cmp dword [eax*4+0xb782d0],0 读；0x7d2bc0 (8d 3c 85 d0 82 b7 00) lea edi,[eax*4+0xb782d0] 取址；
disp=+64 = 0xb782d8：0x7d3605 (83 3d d8 82 b7 00 00) cmp dword [0xb782d8],0 读；0x7d3633 (83 25 d8 82 b7 00 00) and dword [0xb782d8],0 写；0x7d363f (c7 05 d8 82 b7 00 01 00 00 00) mov dword [0xb782d8],1 写；0x7d3654 (c7 05 d8 82 b7 00 01 00 00 00) mov dword [0xb782d8],1 写；0x7d366e (c7 05 d8 82 b7 00 01 00 00 00) mov dword [0xb782d8],1 写；
disp=+68 = 0xb782dc（溢出子域，一并列出）：0x7d4991 (8b 3d dc 82 b7 00) mov edi,[...] 读；0x7d4997 (89 35 dc 82 b7 00) mov [0xb782dc],esi 写；0x7d49c2 (8b 35 dc 82 b7 00) mov esi,[...] 读；0x7d49c8 (b8 dc 82 b7 00) mov eax,0xb782dc 立即数取址；0x7d4a8b (8b 1d dc 82 b7 00) mov ebx,[...] 读；0x7d4a91 (bf dc 82 b7 00) mov edi,0xb782dc 立即数取址。

完整逐条表落盘：/tmp/r229_e1_out2.txt（175 行，sha256 611cbae9e976dd7f6c9964b4ba137d2157e37e92560c7a316fa0a2803edc86e2）。

## 4 0xb78298+8 = 0xb782a0 语义与写者

门的形式已实测确认：
- 函数 0x7cd680 内 0x7cd697 lea eax,[0xb78298]（8d 05 98 82 b7 00），紧随 0x7cd69d cmp dword ptr [eax+8],0（83 78 08 00），0x7cd6a1 jne 0x7cd6f1（75 4e）；非零走已初始化路径，为零走 0x7cd6a3 起的初始化路径（mov bh,0x41 / mov bl,0x5a / mov dh,0x20 等）。
- 函数 0x7c8d20 内 0x7c8d2c lea eax,[0xb78298]（8d 05 98 82 b7 00），紧随 0x7c8d32 cmp dword ptr [eax+8],0（83 78 08 00），0x7c8d36 jne 0x7c8d73（75 3b）；为零走 0x7c8d38 mov al,0xff（b0 ff）起的初始化路径。
语义：0xb782a0 是表 +8 的「是否已初始化」布尔门，0=未初始化、非0=已初始化，与调度卡描述一致。

写的站点：全 .text 1394161 条指令的流式扫描结果，0xb782a0 作为内存操作数的引用共 29 条，全部为读（cmp dword [0xb782a0],reg/0，push dword [0xb782a0]，mov eax,[0xb782a0]）；以 0xb782a0 为目标的写指令 0 条。29 条引用地址：0x7c97d6、0x7c9846、0x7c98e1、0x7caff7、0x7cb067、0x7cb100、0x7cc329、0x7cc3d7、0x7cc4cd、0x7cc604、0x7d3985、0x7d3a08、0x7d3a51、0x7d6aab、0x7d77e2、0x7d97a4、0x7d9e05、0x7da254、0x7dcfcc、0x7dd031、0x7dd0b1、0x7dd100、0x7ddcdf、0x7ddd48、0x7dddcc、0x7dde92、0x7de014、0x7de08e、0x7de0d5（每条字节与助记符见 /tmp/r229_e1_out2.txt §GATE）。
基址寄存器的 +8 路径也检查过：0x7c8000..0x7e1000 内 lea reg,[0xb78298] 共 3 条（0x7c8d2c/0x7cd697/0x7cddaf），前两条其后 [reg+8] 仅 0x7c8d32 与 0x7cd69d 两处 cmp，均读；第三条变址 lea 后 30 条内无 [ebx+8] 访问。0xb782a0 字节模式 a0 82 b7 00 出现在真实指令边界 0 次。

结论：写 0xb782a0 的站点 = 无（NOT-ESTABLISHED 的不确定项：静态 .text 内找不到显式写入者，初始化可能由 .data 静态初值、隐式写别名字址（如 mov [eax+8] 经非本表基址）、或运行时外部模块完成；现有静态证据不足以判定由谁写入，故「写入者是谁」写 NOT-ESTABLISHED）。

## 5 正控/负控

正控：重读 @0x7cb067 的 6 字节，bytes_at(0x7cb067,6) = 83 3d a0 82 b7 00，与 §4 表中 cmp dword [0xb782a0],0 的字节一致；另两次跨脚本重读 @0x7cb063 = 55 8b ec 51 83 3d a0 82、@0x7cd69d = 83 78 08 00，均一致。

负控：断言「0xb782a0 无任何写站点」。验证方式：全 .text build_endmap 1394161 条逐条检查 op_str 首操作数为 [0xb782a0] 且助记符属于 mov/add/sub/and/or/xor/inc/dec/neg/not/shift/xchg/c7/pop 的候选数 = 0；再对 0x7c8000..0x7e1000 子域 37539 条独立复算，gate_writer_count=0；再以原始字节 a0 82 b7 00 扫全 .text 求落在真实指令边界的个数 = 0；并对 3 条 lea reg,[0xb78298] 后 30 条指令查 [reg+8]，只有 2 条 cmp 读。四路一致，故「无写站点」成立。

## 6 产物落盘

完整计数与检查清单：
/tmp/r229_e1_out.txt（299 行，sha256 5db46bc1bb64079d1931a08730f8d746cd30b80f4ae991e9cf9efcb7cbac2304）
/tmp/r229_e1_out2.txt（175 行，sha256 611cbae9e976dd7f6c9964b4ba137d2157e37e92560c7a316fa0a2803edc86e2）
/tmp/r229_e1_out3.txt（22 行，sha256 1c4f9091fc91ad0a03349edc12279ff059e1f499f3f67e6919f75aa922eff5a2）
/tmp/r229_e1_out4.txt（29 行，sha256 9f5ae5a9018019f02666984f5794b4752f1757ebc5f723e8c9405ff449f30043）
/tmp/r229_e1_calls.txt（135 行，sha256 294f51d1b672cf91b280976554a5bb4295186afac216505c7686555aef73edef）
