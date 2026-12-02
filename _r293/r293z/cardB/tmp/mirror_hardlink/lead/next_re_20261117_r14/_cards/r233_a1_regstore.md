# R233 执行卡 a1（hy4 免费）· 954+260 虚表的「寄存器中介」写入形态全普查

## 环境
- 工作目录 /home/t628/projects/ra2-campaign-forge，二进制 ra2bench/gamemd.exe（PE32，ImageBase 0x400000）。
- 已有共享库 /home/t628/projects/ra2-campaign-forge/_r232_r17/lib.py，可直接 import（先 sys.path.insert(0, 该目录)）。提供：
  bytes_at(va,n) / dword(va) / u16 / u8 / cstr / sec_of(va) / off_of / insn_at(va) -> (va,size,mnem,ops) 或 None / cfg / extent(entry) -> (start,end,n,insns) / fmt(insn) / e8_sites(lo,hi) -> 生成器 (site,target) / EM_STARTS（1394161 条权威指令起点，已排序 list）/ stream_sites(lo,hi) 只遍历起点落在 [lo,hi) 的指令。
  TEXT_VA0 / TEXT_VA1 是 .text 区间。
- 防 OOM 硬红线：不得 md.detail=True，不得对整段 .text 调 md.disasm()。只用 stream_sites / insn_at。
- 脚本必须带正反控自测；所有数字实测，不许预估。

## 已知事实（不要重复测量，直接用）
- symbols.json 里 988 个类、954 个带 vtable_va（读取方式：json.load(open(lib.BASE + '/out/reverse/symbols.json'))['classes']，vtable_va 是十六进制字符串）。
- R232 实测：952/954 个虚表被「字面立即数直存」形态写入对象偏移 0，共 4616 处，编码为 mov dword ptr [mem], imm32。未被字面形态命中的两个是 0x7f7a1c 与 0x7f7aec。
- 本轮已由主会话确认：这两个虚表其实被「寄存器中介」形态写入：0x7b19c8 处 mov edx, 0x7f7a1c，随后 0x7b19de 与 0x7b19f3 分别 mov dword ptr [esi+8], edx 与 mov dword ptr [esi+0x20], edx；同理 0x7b2dba 处 mov edx, 0x7f7aec，随后 0x7b2ddd 与 0x7b2e08 分别 mov dword ptr [esi+0x3f338], edx 与 mov dword ptr [esi+0x3f550], edx。
  ⇒ 你的任务是把这种形态做成全量普查。

## 任务（一条命令跑完，输出全部证据）
1. 用 stream_sites(TEXT_VA0, TEXT_VA1) 单遍扫描，收集两类事件：
   A 类（字面直存）：mnem 为 mov，操作数形如 "dword ptr [ ... ], 0xNNNN"，右侧是十六进制立即数。记下 (site, 目标地址 va, 立即数)。统计其中立即数落在 .rdata 区间的条数，作为与 R232 的 4616 对表基准（区间取 lib 里的 sec_rdata，即 0x7e1000 起 0x30074 长；这是既有口径，照抄即可）。
   B 类（寄存器中介）：mnem 为 mov，形如 "reg, 0xNNNN"（reg 是 eax/ebx/ecx/edx/esi/edi/ebp 之一，操作数不含量方括号），立即数落 .rdata 区间。对每条 B 类，取其后最多 12 条权威指令（用 EM_STARTS 顺序推进），找第一条同寄存器作写入源的存储指令，形如 "dword ptr [ ... ], reg"，且 reg 等于 B 类里的寄存器，且存储目标里不再出现该寄存器（排除 [esi+esi*2] 之类）。命中则记为 (B_site, 立即数, 存储 site, 存储操作数, base 寄存器, disp)。
2. 用真实虚表集合（954 个 vtable_va）过滤：给出
   - 954 个虚表里，被 A 类覆盖的个数与被 B 类覆盖的个数与并集个数；
   - 只用 B 类才覆盖到的虚表清单（必须包含 0x7f7a1c 与 0x7f7aec；若不含，写出实际覆盖它们的站点，并说明为何形态判定不同）；
   - 两个例外虚表各自的全部 B 类命中（site / 立即数 / 存储指令 site / 操作数文本 / base / disp）。
3. 另做一张「扩展集合」表：把 R232 的签名扫描集合按下面判据重算（本卡只要求你独立算一遍并给数，不要照抄 1214）：
   对 .rdata 区间内每 4 字节对齐位置 V，判 V 是虚表起点，当且仅当：dword(V) 落在 .text、dword(V-4) 落在 .rdata、且 dword(dword(V-4)+0xc) 落在 .rdata 或 .data、且该地址 +8 起的 3 字节等于 ".?A"。
   给出计数与「集合内被 B 类覆盖」的个数，以及全部 B 类命中的 base 寄存器分布与 disp 值分布（top 20）。
4. 另给一个「多槽写入」判据：对每个 B 类命中，若同一寄存器在同一函数内被存入多个不同 disp（如 0x7b19c8 那例的 +8 与 +0x20），列出这些多槽组的清单（按 B_site 分组，给出 disp 列表）。这是多重继承基类子对象构造的可复算痕迹，务必给全。
5. 正反控：
   - 正控：A 类的 .rdata 立即数条数必须与 R232 的 4616 同一量级（允许 ±40 的差异，因为 R232 的收集口径是把所有 dword ptr 直存都记下后再按区间过滤），并把两者差值明细写出来（最多 20 条样例）。
   - 反控 1：把 .rdata 区间右移 0x400000（改成 0xbe1000 起），B 类命中必须为 0。
   - 反控 2：对 0x7b19c0 函数体内把 base 寄存器换成 edi 重判，必须 0 命中（证明 base 匹配不虚）。

## 输出纪律
- 脚本写 /home/t628/projects/ra2-campaign-forge/_r233_r17/e1/run.py，结果同时写 e1/out.txt 并打印 stdout。
- 每条结论必须带 (site 地址, 指令文本) 可跳转证据。不确定写 UNKNOWN 并说明缺什么。
- 卡面与产出文件内不要出现反引号。不要修改 _r232_r17 下任何文件。
