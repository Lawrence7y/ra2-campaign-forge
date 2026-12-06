=== S430-R430-CARD-AUDIT EVIDENCE (audit role, family=hy4) ===
审计对象: _r430/S430-R430-A/EVIDENCE.md (Card A), _r430/S430-R430-B/EVIDENCE.md (Card B)
EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
映射: VA -> raw = VA - 0x400000 (调度卡指定映射; 本样本 .text RVA=RAW=0x1000, ImageBase=0x400000, 两映射对 .text 一致)
SHA256 measured = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256 expected = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
sha_match = True ; filesize = 4825360 ; capstone = (5,0,1280)
取证方式: 单次 Python, 全段用 disasm_lite 分块(0x10000)或定址短窗; 命中点才 detail=True; 未整段 detail 展开。
工具注意: 本 capstone 的 regs_write() 仅含隐式写, 显式目的寄存器写由 operand.access & CS_AC_WRITE 判定后复算。

--- 挑战 1 (Card A: 四处写站点 H3=4; 最近 ret 粗定入口可能 misalign) ---

[A-锚点] 四处真实站点字节 (c706/c700 + 2c3a7e00): 4/4 成立
  card 0x431a87 -> real 0x431a8a raw12=c7062c3a7e00ff15303a7e00  mov dword ptr [esi], 0x7e3a2c
  card 0x431b78 -> real 0x431b78 raw12=c7002c3a7e00c39053568bf1  mov dword ptr [eax], 0x7e3a2c
  card 0x431b89 -> real 0x431b89 raw12=c7062c3a7e003bc37414385e  mov dword ptr [esi], 0x7e3a2c
  card 0x432614 -> real 0x432619 raw12=c7062c3a7e003bc37414385e  mov dword ptr [esi], 0x7e3a2c
  => PASS (与 Card A [2] 一致, 含 +3/+0/+0/+5 校正)

[A-入口误对齐] 粗入口 (上一 ret+1) 落在 padding, 真实代码入口在其后 NOP 滑过处:
  site 0x431a8a: entry=0x431a25 bytes[entry-8,entry+8)=f7f65ec333c05ec39090909090909090
                 0x431a24=ret; 0x431a25..0x431a2b=90(nop); 真实前缀 0x431a30=53568bf133db (push ebx;mov ebx,esi;xor ebx,ebx)
  site 0x431b78: entry=0x431b14 bytes=048bc65e5bc204009090909090909090
                 0x431b11=ret 4; 0x431b14..0x431b1b=90; 真实前缀 0x431b1e=8bc183caff33c9 (mov eax,ecx;or eax,-1;xor ecx,ecx)
  site 0x431b89: entry=0x431b7f bytes=50c7002c3a7e00c39053568bf133db8b
                 0x431b7e=ret; 0x431b7f=90; 真实前缀 0x431b80=53568bf133db8b46 (push ebx;mov ebx,esi;xor ebx,ebx;...)
  site 0x432619: entry=0x43260e bytes=c3e894a622005ec3909053568bf133db
                 0x43260d=ret; 0x43260e=90; 真实前缀 0x432610=53568bf133db8b46
  => CHALLENED(Card A 的 misalign 警告成立且可具体化): 四处粗入口均指到 NOP 填充; 至少 0x431b7f/0x43260e 的真实入口=粗入口+1, 且 E8 直调证实 (见下)。
     Card A 把这 4 点的 [entry,site) 截断点前移了 1..11 字节, 导致部分目的寄存器定义在窗口内被截掉。

[A-被误排除的定义] 复算 (operand.access 判写, detail 仅用于定址指令解码):
  site 0x431a8a dst=esi:
    IN[0x431a25,0x431a8a) defs=1: 0x431a32 mov esi,ecx (8bf1)  <-- Card A 称 "NO write to esi" 不成立
    EXCL["0x43198a",0x431a25) defs=7: DEF_POP x5 (0x4319b1,0x4319c7,0x431a07,0x431a1f,0x431a23),
      0x4319d6 mov esi,ecx, 0x431a11 mov esi,[ecx+0xc]
    WIDE[0x4317? .. site) 0x400 窗口 defs=18, DETERMINISTIC(lea esp/mov imm)=0
  site 0x431b78 dst=eax:
    IN[0x431b14,0x431b78) defs=1: 0x431b20 mov eax,ecx (8bc1)  <-- Card A 称 "NO write to eax" 不成立
    EXCL[0x431a78,0x431b14) defs=7: 0x431ad3 xor eax,eax (DEF_FIXED), 0x431ad7/0x431ad9 sbb,
       0x431a9f/0x431ae2 mov eax,[esi], 0x431ae9/0x431b0d mov eax,esi
    WIDE 0x400 窗口 DETERMINISTIC=11 (含 0x4318f1/0x431947/0x431971/0x4319d1 lea eax,[esp+X], 及 0x431ad3 xor eax,eax)
  site 0x431b89 dst=esi:
    IN[0x431b7f,0x431b89) defs=1: 0x431b82 mov esi,ecx (8bf1)  <-- Card A 称 "NO write to esi" 不成立
    EXCL[0x431a89,0x431b7f) defs=2: 0x431aeb/0x431b0f pop esi
    WIDE 0x400 窗口 DETERMINISTIC=0
  site 0x432619 dst=esi:
    IN[0x43260e,0x432619) defs=1: 0x432612 mov esi,ecx (8bf1)  <-- Card A 称 "NO write to esi" 不成立
    EXCL[0x432219,0x43260e) defs=7: pop esi x6 + 0x4325c1 mov esi,ecx
    WIDE 0x400 窗口 DETERMINISTIC=0
  => 结论: 4 处均存在 Card A 漏报的 [粗入口,site) 内目的寄存器定义 (均为 mov dst,ecx), 但均为"寄存器到寄存器"传递 (DEF_REG),
     源 ecx 未在窗口内定型; 这不把 H3 直接降为 H1/H2, 只否定 "NO write at all" 的陈述。

[A-确定性定义] lea reg,[esp+X] / mov reg,imm 在 [entry,site) 内: 0/4 处; 在 [site-0x400,site) 内: site 0x431b78 有 11 条
     (0x4318f1/0x431947/0x431971/0x4319d1 lea eax,[esp+X]; 0x4318d0/0x43190f/0x431920/0x431933/0x431a21/0x431ad3 xor eax,eax),
     其余 3 处 0 条。但这些确定性定义均在粗入口之前(上一函数/不同基本块), 不能作为当前 [entry,site) 的来源。
     => 部分 PASS: "至少一处可确定 lea/mov imm" 在放宽窗口下成立(0x431b78), 在 Card A 自身的截断窗口下 0 处成立。

[A-直调验证] E8 rel32 全段扫描: total_E8 = 81715
  coarse entry 0x431a25: exact=0, near±8=0
  coarse entry 0x431b14: exact=0, near±8=0
  coarse entry 0x431b7f: exact=0, near±8=251 (全部指向 0x431b80)
  coarse entry 0x43260e: exact=0, near±8=0
  => 0x431b80 bytes=53568bf133db8b46 (标准 push ebx;mov ebx,esi;xor ebx,ebx 前缀), 251 个直接调用者确认真实入口=0x431b80。
     0x432610 同构前缀但无直调证据; 0x431a30/0x431b1e 为可见前缀但无直调证据。
     => CHALLENED: Card A 的 "coarse ret boundary may not equal true function entry" 成立; 至少 0x431b89 站点所属函数入口可定为 0x431b80 (非 0x431b7f)。

[A-裁决] 挑战 1 = CHALLENED(部分):
  PASS: 四处写站点字节锚点、4/4 粗入口 misalign 警告、[entry,site) 内无 lea esp/mov imm 确定性定义。
  CHALLENED: "目的寄存器来源全部不可判 (H3=4)" 的论据 ("NO write to dst between entry and site") 错误 —— 4/4 存在被漏报的 mov dst,ecx;
             且粗入口截断确实误排除了窗口内定义(0x431a32/0x431b20/0x431b82/0x432612)。H3 最终归类保留(ecx 源未定型), 但 Card A 的证据链不成立。

--- 挑战 2 (Card B: 六处 0x89e410 命中均为全局槽写入/清空, 非 vptr 写; H1 否定, H2 部分, H3 保留) ---

[B-六站点逐点复算] 全 PASS:
  0x47aaee raw12=c70510e4890000000000b91c  mov dword ptr [0x89e410], 0    dst_abs=True disp=9036816 src=imm0
  0x47ac98 raw12=893510e48900eb6e8b0185c0  mov dword ptr [0x89e410], esi   dst_abs=True disp=9036816 src=reg
  0x47acf6 raw12=893510e48900eb108b0185c0  mov dword ptr [0x89e410], esi   dst_abs=True disp=9036816 src=reg
  0x47ad79 raw12=893510e489005f5ec38b0185  mov dword ptr [0x89e410], esi   dst_abs=True disp=9036816 src=reg
  0x47aded raw12=893d10e489005f5ec3c70510  mov dword ptr [0x89e410], edi   dst_abs=True disp=9036816 src=reg
  0x47adf6 raw12=c70510e48900000000005ec3  mov dword ptr [0x89e410], 0    dst_abs=True disp=9036816 src=imm0
  6/6 op0=MEM(base=None,index=None,disp=0x89e410,size=4); op1=imm0 或 reg; vptr_value_write=0/6。

[B-全段引用分类] 0x10000 分块 lite 全段扫描, 引用 0x89e410 的指令共 15 条:
  WRITE_ABS = 6 (上列六点)
  READ_ABS  = 9: 0x47aac1,0x47ac8b,0x47ace9,0x47ad6c,0x47adc1,0x47ae31,0x47ae4f,0x47b020,0x52c3a8
  VPtr_WRITE(mov [reg],0x89e410) = 0 (全段细查); c7-family imm32 前缀扫描候选=2, 均为写绝对地址 0x89e410。
  => PASS: "六命中均为全局槽写入/清空, 无 vptr 写" 成立。

[B-Card B 的语义解释] 结构性事实 (不升格符号):
  0x47adc1 mov esi,[0x89e410] ; 0x47adcf mov edi,[esi]     (全局槽取回对象再取首字段)
  0x47ac7a/0x47acd4/0x47ad5c mov esi,eax ; 前置 call 0x7c8e17 @0x47ac71/0x47accf
  0x47ac85/0x47ace3 mov dword ptr [esi],0 (写 esi 指向对象首字段为 0)
  => H1 否定(6点目标均为绝对内存 0x89e410, 非对象 vptr), H2 部分成立(edi 路径经全局槽), H3 保留(esi 来自调用返回, 静态不可判)。
     注意: "全局槽" 是内存地址分类; 未由台账/符号证明 0x89e410 的语义(vtable/全局对象指针等), 不得升格。

[B-共现复算] c70668167e00 在 [0x47a800,0x47ae00) 命中 3 处: 0x47a9e3, 0x47aa10, 0x47aa3c; c70068167e00 = 0 处。
  仅 0x47aaee 的 ±0x100 窗口内共现(2处: 0x47aa10, 0x47aa3c); 其余 5 点共现=0。
  => PASS: Card B section3 的共现计数与距离描述一致, 且 "仅 1/6 有前序共现" 成立。

[B-裁决] 挑战 2 = PASS(结构层面):
  六站点字节/编码/目标绝对地址 disp=9036816/源 imm0 或 reg 全部复算一致; 全段无 mov [reg],0x89e410;
  H1 否定/H2 部分/H3 保留的分类与可见指令证据相容, 但 H2/H3 的具体对象语义仍属启发式, 不升格为事实。

--- 总表 ---
| challenge | verdict | key evidence |
|---|---|---|
| Card A 锚点字节 (4 站点) | PASS | 4/4 c706/c700+2c3a7e00 |
| Card A misalign 警告 | PASS(CHALLENED Card A) | 4/4 粗入口=NOP; 0x431b80 有 251 个 E8 直调 |
| Card A "无目的寄存器写" | CHALLENED | 4/4 有 mov dst,ecx @0x431a32/0x431b20/0x431b82/0x432612 |
| Card A "至少一处确定性定义" | 部分 PASS | [site-0x400,site) 只有 0x431b78 有 11 条; [entry,site) 0 条 |
| Card B 六站点绝对地址写 | PASS | 6/6 disp=9036816, src=imm0/reg |
| Card B 无 vptr 写 | PASS | 全段 VPtr_WRITE=0 |
| Card B H1/H2/H3 分类 | PASS(结构层) | 语义不升格 |

--- placeholder fields for lead to fill ---
actual_rounds: __PENDING__
OVERTIME: __PENDING__
elapsed_seconds: __PENDING__
=== 审计结束 ===
