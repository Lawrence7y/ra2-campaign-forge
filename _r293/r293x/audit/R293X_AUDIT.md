# R293X 跨家族审计报告（角色=audit，家族=deepseek，provider=magpie-anthropic，model=work/cn:deepseek-v4.1-flash）

- 审计对象：卡A（_r293/r293x/cardA/，主张 A1..A4）、卡B（_r293/r293x/cardB/，主张 B1..B3）、主会话复算（_r293/r293x/lead_recalc.py / lead_recalc.txt / lead_recalc_summary.json）。
- 纯只读：未启动 gamemd.exe，未修改 R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE，仅在本目录写入 r293x_final.py、r293x_final.txt 与本报告。
- 权威数据：PE ra2bench/gamemd.exe（.text BASE=0x401000，raw=0x1000，vsize=0x3df38d，覆盖 0x401000..0x7e038d，无空洞）；指令表 _r281_lead/insn.tsv（1392706 行，0 间隙，首行 0x401000，末行 0x7e038c 收尾于 0x7e038d）。字节以 PE raw 切片为权威，TSV 供指令边界，call 目标按 va+5+signed32 重算。
- 输入 sha256：
  - gamemd.exe 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
  - insn.tsv 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
  - out/reverse/symbols.json 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
  - lead_recalc.py eec1e26d55ab3ab630626470fe0e110d4bd215d5a8fbcc5a4270da446ee190ff（注：本目录早前一次记录的 b0875b46 为旧版，当前磁盘版本为 eec1e26d）
- 审计脚本 sha256：_r293/r293x/audit/r293x_final.py b10e46268d9e1613e7ef9322d32635113851ec10ab6ca2ec32c7b266599295c6；输出 _r293/r293x/audit/r293x_final.txt 959b59015e50405306e47d635a5354fd6820ab612294dc0236f2e548a41928bf。

## 0. 总结论

| 主张 | 判定 | 一句话 |
|---|---|---|
| A1 | PARTIAL | 28 条/c3@0x58be15/894838/c6404a01 全部成立；但"前一 ret 0x58bdbf"是错的（0x58bdbf 是 nop，真前一 ret 在 0x58bda3，中间 0x58bda4..0x58bdb8 是跳转表） |
| A2 | CONFIRMED | 恰 4 个 E8 直达调用者，且全文件无 jmp、无 4 字节指针引用 |
| A3 | PARTIAL | 72 字节覆盖与 8 字节缺口成立；但主会话"23 个偏移"是解析漏项的口径错误，真实不同位移起点为 25 个 |
| A4 | PARTIAL | 函数内缺口写 0 成立；"调用后 20 条内唯一同对象写 +0x4a"中的"同对象"不成立（该 +0x4a 写的是 0x58c2c0 返回的网格槽，不是刚构造的对象） |
| B1 | CONFIRMED | 70 条、255 字节连续、PE/TSV 0 失配、ret 2、E8 6 |
| B2 | CONFIRMED | 6 处字节正确；ECX 基址链确实落到 [0xabed10]+idx*0x50；EAX 基址确为 0x578290 的返回值，且可静态定为"环形队列头元素弹出" |
| B3 | CONFIRMED | 0x59e2ea=8b4c1138、0x59e2f2=8b4838（卡片 8b4038 字面错）、0x5f1966=8b4e38 基 ESI 为异对象 |

本审计 37 项检查：PASS=36，FAIL=1（唯一 FAIL 即 A1 的 0x58bdbf 主张）。主张级：CONFIRMED 4 项（A2/B1/B2/B3），PARTIAL 3 项（A1/A3/A4），REFUTED 0 项。

主会话 lead_recalc 自报 26 PASS / 0 FAIL，但其中至少两项通过无实质鉴别力或口径错误，不能作为闭环依据，见第 3 节。

## 1. 逐条复算

### A1 —— PARTIAL

成立部分（C04..C07、C10）：
- 函数体 0x58bdc0..0x58be15 共 28 条，字节 86，逐条连续，PE 与 TSV 28/28 完全一致。
- 末条 0x58be15 = c3（ret），体间无其它 ret。
- 0x58bdef = 894838 = mov dword ptr [eax + 0x38], ecx（清零）。
- 0x58be0e = c6404a01 = mov byte ptr [eax + 0x4a], 1。

不成立部分（C08、C09）：
- 0x58bdbf 的指令是 90 nop，不是 ret。主张 A1 与 lead 的 A_ctor_prev_ret_58bdbf 共同错在这一条。
- 真正的"前一个 ret"在 0x58bda3（c3）。0x58bda4..0x58bdb8 不是代码而是 5 项跳转表，目标分别 0x58bd8c / 0x58bd95 / 0x58bd9e / 0x58bd95 / 0x58bd95，全部 < 0x58bdc0，随后 0x58bdbd..0x58bdbf 三个 nop 对齐到 0x58bdc0。因此函数边界结论本身（0x58bdc0 是独立函数入口）仍然成立，只是"前一 ret"这个锚点错了。

### A2 —— CONFIRMED

- 全 TSV 扫描 E8 rel32 且 va+5+signed32 == 0x58bdc0 的调用点恰 4 个：0x578ea7（e8142f0100）、0x57a109（e8b21c0100）、0x5856ff（e8bc660000）、0x585d4e（e86d600000）。与主张完全一致。
- 加严负控：jmp 到 0x58bdc0 的为 0；全文件按小端 dword 搜索 0x0058bdc0 得 0 处，即函数无函数指针/vtable 槽引用。故"直达调用者 4"在静态范围内是完备的，不只是"我扫到的 E8 有 4 个"。

### A3 —— PARTIAL（口径问题，数字需分开讲）

按字节级复算（C14、C15）：
- 25 条内存写指令，目标覆盖字节集合 = {0x00..0x03} ∪ {0x08..0x4b}，共 72 字节，上界 0x4b。
- 缺口恰为 0x04..0x07 与 0x4c..0x4f，共 8 字节，与主张及卡A一致。
- 不同位移起点（按每条写指令的 disp 去重）为 25 个：0x0、0x2、0x8、0xc、0x10、0x14、0x18、0x1c、0x20、0x24、0x28、0x2c、0x30、0x34、0x38、0x3c、0x40、0x44、0x45、0x46、0x47、0x48、0x49、0x4a、0x4b。

口径差异必须写清：
- 卡A 的"72"是字节数（等价于对象步长 0x50 减 8 字节空洞），正确。
- 主会话的"23"既不是字节数，也不是正确的 dword 起点数，而是其正则漏项后的副产物：TSV 对小于 0x10 的位移按十进制打印（0x58bdc4 行写作 mov dword ptr [eax + 8], ecx；0x58bdd9 行写作 word ptr [eax + 2], cx），lead 的正则只匹配 0x 前缀位移，于是漏掉位移 0x8 与 0x2 两处，23 = 25 - 2。若严格只取 dword 宽写，则起点集合为 25-2（两个 word/byte 类）= 23 个 dwrite 起点但组成不同，其中 0x2 属 word、0x44..0x4b 属 byte，直接按"dword 起点"称呼会与 0x45/0x46/0x47/0x49/0x4a/0x4b 六处 byte 写冲突。
- 结论：主张的"23 个偏移"应作废，替换为"25 条写指令 / 72 字节 / 缺口 8 字节 / 步长 0x50"。缺口结论不变。

### A4 —— PARTIAL

成立部分：
- 0x585cf9..0x585eda 内对缺口字节（0x04..0x07、0x4c..0x4f）的写指令数为 0。这次是按全部基址（eax/ebx/esi/ecx/edx/esp 及绝对地址 0x87f8f4/0x87f8f8/0x87f8fc/0x87f900/0x88098c/0x880990/0xabed10）逐条比对写区间与缺口交集得到，不是只按 eax 基址猜的；跨缺口写 0 处。
- 函数内对 eax 基址的写只有 3 条：0x585d83（byte [eax+0x4a]）、0x585e93（call dword ptr [eax+0x20]，间接调用不算字段写）、0x585eaa（byte [eax+0x4a]）。

不成立部分（C22）：
- "调用后 20 条内唯一同对象写 +0x4a"里的"同对象"错。路径可达性：0x585d59 之后是 fall-through 到 0x585d5d，0x585d68 处 jmp 0x585d8b 直接跳过 0x585d6a..0x585d89，其中包含 0x585d77/0x585d7b/0x585d7d/0x585d83。0x585d77 是另一分支（0x585d29 jne 0x585d77）的入口。也就是说 0x585d83 这条 +0x4a 写，只有在"0x585d03 取到的 [0xabed10] 非 0"这条分支上才会执行，且其 eax 来自 0x585d7d 调用的 0x58c2c0 返回值。
- 0x58c2c0 = lea eax,[ecx+ecx*4]; mov ecx,[0xabed10]; shl eax,4; add eax,ecx; ret，即 eax = [0xabed10] + ecx*0x50。故 0x585d83 写的是网格槽对象，不是 0x58bdc0 刚构造的那个对象（构造对象的基址是 0x585d32 的 0x7c8e17 返回值，0x585d37 存进 ebx/esi）。
- 补充：函数内 0x585eaa 还有第二个 [eax+0x4a]=1，同样作用于 0x58c2c0 返回的网格槽。
- 另外 0x585cf9..0x585cff 是 7 个 nop，真入口 0x585d00（sub esp,8）。卡A 报的 156 条含 7 条对齐填充，从真入口算起为 149 条。这不影响"函数内 0 缺口写"的结论（填充 nop 不写内存），但边界描述应订正为 0x585d00..0x585eda。

综合：A4 的"缺口被写 0 次"成立；"调用后 20 条内唯一 +0x4a 写且是同一对象"中，"唯一 +0x4a 写"在 20 条窗口内成立（0x585eaa 在窗口外），"同一对象"不成立。判 PARTIAL。

### B1 —— CONFIRMED

- 窗口 0x59e533..0x59e62f 共 70 条，字节合计 255，占跨度 255（0x59e533..0x59e632），逐条连续。
- PE 与 TSV 失配 0/70。
- ret 恰 2 条：0x59e533 c21000、0x59e62f c21000。
- E8 恰 6 条，位移重算后：0x59e543→0x578350、0x59e54d→0x578290、0x59e5a3→0x578290、0x59e5be→0x578350、0x59e5c8→0x578290、0x59e61e→0x578290。窗口内无其它 call 形式。
- 边界语境：0x59e532 为 pop ebp（上一函数尾部），0x59e632 起为 nop 填充。窗口起点 0x59e533 本身是上一函数的 ret，而非 0x59e536 起的新函数入口；0x59e536 不是任何 E8 的目标。这一点对"窗口"语义有影响，但对 B1 的计数结论无影响。

### B2 —— CONFIRMED（含基址来源链的严格验证）

6 处 +0x38 访问的字节与 PE/TSV 双向一致（C27），且窗口内不存在第 7 处 +0x38 访问（C28）：
- 0x59e57c 397138 = cmp dword ptr [ecx + 0x38], esi
- 0x59e581 897938 = mov dword ptr [ecx + 0x38], edi
- 0x59e588 897838 = mov dword ptr [eax + 0x38], edi
- 0x59e5f7 397138
- 0x59e5fc 897938
- 0x59e603 897838

ECX 基址链（第一循环，0x59e54d 起）逐步复核，与卡B 的 origin_chain 逐条相同：
  0x59e54d e83e9dfdff  call 0x578290
  0x59e552 3bc7        cmp eax, edi
  0x59e556 8b5024      mov edx, [eax + 0x24]
  0x59e559 89542428    mov [esp + 0x28], edx
  0x59e55d 0fbf4c242a  movsx ecx, word [esp + 0x2a]      （取 edx 高 16 位）
  0x59e562 0faf0ddcc28900 imul ecx, [0x89c2dc]           （乘行宽）
  0x59e569 0fbfd2      movsx edx, dx                    （取 edx 低 16 位）
  0x59e56c 03ca        add ecx, edx                     （合成格索引）
  0x59e56e 8b1510edab00 mov edx, [0xabed10]              <<< 关键：基址确从 0xabed10 载入
  0x59e574 8d0c89      lea ecx, [ecx + ecx*4]           （idx*5）
  0x59e577 c1e104      shl ecx, 4                       （idx*0x50）
  0x59e57a 03ca        add ecx, edx                     （+ [0xabed10]）
第二循环 0x59e5c8 起是同构链：0x59e5d1 8b5024 → 0x59e5d8 movsx → 0x59e5dd imul → 0x59e5e4 movsx dx → 0x59e5e7 add → 0x59e5e9 8b1510edab00 → 0x59e5ef 8d0c89 → 0x59e5f2 c1e104 → 0x59e5f5 03ca，逐步字节实测一致（C30）。

故"4 处 ECX 基来自 [0xabed10] 网格槽"是静态可判且已判定的，不是按寄存器名猜测：ecx 的每个定义点都在窗口内、前向可枚举，且中间无其它 ecx 写覆盖 0x59e57a..0x59e57c 区间（该区间内对 ecx 的写只有 0x59e574/0x59e577/0x59e57a 三条）。

EAX 基址链（第一循环 0x59e588、第二循环 0x59e603）：
- 0x59e54d..0x59e588 区间内对 eax 的"写"为 0 条（C31；0x59e552 的 cmp eax,edi 是读）。eax 唯一来源即 0x59e54d 的 call 返回值。
- 回边 0x59e5aa jne 0x59e556 重新进入循环前必先执行 0x59e5a3 的新 call 0x578290，故站点处 eax 恒为 0x578290 返回值。同理 0x59e603 处由 0x59e5c8 供给、回边 0x59e625 jne 0x59e5d1 前必执行 0x59e61e 的新 call。
- 0x578290 语义静态判定（C32）：0x578290 读 [ecx+0x114]（计数）、[ecx+0x118]（游标），主路径 0x5782bd..0x5782d4 为 lea eax,[ebp-0x7fc] / mov [ecx+0x118],eax / mov eax,[ebp] / pop / pop / ret，即返回游标所指的 dword 元素；空路径 0x5782d5 起做回绕重算再用 0x578331 段 0x578334 eax,[edx+eax*4] 取元素，第二 ret 在 0x578341。所以"队列弹出对象"这个描述在静态上站得住（环形缓冲区头元素弹出），不必标为静态不可判。
- 需注意的口径风险（不影响 B2 结论但对下游有影响）：网格槽步长与构造对象尺寸都是 0x50（网格 idx*5<<4 与 0x585d2b/0x585d2e 的 count*5<<4 同构，C33）。因此"网格槽 +0x38"与"构造对象 +0x38"是同一布局的不同实例，两者并非同一地址；4:2 的分类按基址来源成立，但若下游把它当成"两类不同字段"就会误读。

### B3 —— CONFIRMED

- 0x59e2ea 字节 8b4c1138（PE 与 TSV 双向一致）= mov ecx, dword ptr [ecx + edx + 0x38]。
- 0x59e2f2 字节 8b4838（PE=8b4838，TSV=8b4838，Capstone 反汇编 mov ecx, dword ptr [eax + 0x38]），卡片原文 8b4038 为字面错误，卡B 已自报、主会话已订正，本次独立复算确认订正方向正确（8b4038 的 modrm 0x40 会解成 [eax+disp8] 后接 0x38 作 disp，指令长度与后续 0x59e2f5 cmp ecx,edi 对不上，属自证矛盾）。
- 负控 0x5f1966 = 8b4e38 = mov ecx, dword ptr [esi + 0x38]，其上 0x5f1961 为 mov esi, ecx（ESI 是入参派生），VA 与基址均不同于 0x59e2f2，非同对象访问。
- 语义补充：0x59e301 读全局 0xaa0e18，0x59e307 把它写进弹出对象 +0x38；全局 0xaa0e18 的写者全文件仅 0x545a4a（esi）与 0x545d54（ebx）两处（C37）。这支持卡B"两句 +0x38 属不同对象"的结论（0x59e2ea 读网格槽、0x59e2f2 读弹出对象）。

## 2. PASS/FAIL 计数

- 本审计检查项：37 项，PASS=36，FAIL=1（FAIL 项 C08_A1_claim_prev_ret_58bdbf_FALSE）。
- 主张级：CONFIRMED 4（A2、B1、B2、B3），PARTIAL 3（A1、A3、A4），REFUTED 0。
- 卡A 自检 12/0、卡B 自检 14/1（其 1 个 FAIL 为自报的卡片字面 8b4038）、lead_recalc 26/0，三者中 lead 的 26 项存在 2 项无效通过，见下节。

## 3. 对主会话复算的审计意见（问题项）

1. A_ctor_prev_ret_58bdbf：判据是 rows[idx[0x58bdc0]-1][0] == 0x58bdbf，只比较了"上一条指令的起始 VA"，从未检查该指令是否为 ret 或字节是否为 c3。由于 TSV 连续无间隙，该式在任何情况下都为真，属恒真检查（无鉴别力）。实际 0x58bdbf 是 90 nop。应改为断言 rows[k][2]=='ret' and rows[k][1]==b'\xc3' 并向上回溯到真 ret。
2. ctor_offset_union 的 23 项：正则 r'\[eax(?: \+ (0x[0-9a-f]+))?\]' 只识别 0x 前缀位移，而 TSV 把小位移打成十进制（"+ 8"、"+ 2"），因此漏 0x8 与 0x2。补上后为 25 个不同位移起点；字节覆盖 72 不受影响（0x8 与 0x2 本来就在被覆盖字节集内，只是位移起点集合漏计）。
3. summary 里的 "ctor_offset_union 23 项" 与卡A 的 "72 个偏移" 并列时不加口径说明，会让下游把 23 当字节数或把 72 当起点数，必须显式标注为"25 条写指令 / 72 字节"。
4. lead 的 A_gap_04_07_absent / A_gap_4c_4f_absent 只验证"缺口不在位移起点集合里"，未验证"是否存在跨缺口的宽写"。本次用写区间与缺口的字节级交集重做，结果为 0 处，结论仍成立，但原判据偏弱。
5. lead 的 B_neg_5f1966_outside 判据写作 0x5f1966 not in idx or not (窗口包含)，前半句恒假、后半句恒真，同样属恒真式；真实负控意义应靠字节与基址差异（本报告 C36 已给）。
6. lead 未检查 0x585d83 的 eax 来源，导致"唯一同对象写"这一措辞没有被证伪的机会。建议后续把"目标对象基址来源"作为写指令的必填字段。

## 4. 可复算的最小命令（无依赖第三方反汇编对象，单次输出全部证据）

以下命令均在 /home/t628/projects/ra2-campaign-forge 下执行。按纪律，每条命令一次给出全部所需证据。

1) 全量基线（sha256 + .text 段 + TSV 无间隙）：

    python3 -c "import hashlib,pefile;E='ra2bench/gamemd.exe';r=open(E,'rb').read();p=pefile.PE(E);s=[x for x in p.sections if x.Name.rstrip(bytes(1))==b'.text'][0];print(hashlib.sha256(r).hexdigest(),hex(0x400000+s.VirtualAddress),hex(s.PointerToRawData),hex(s.Misc_VirtualSize));exec(open('_r293/r293x/audit/r293x_final.py').read())"
    （第二条直接复跑本审计脚本，输出 37 项检查与全部数字，可直接对齐第 1、2 节）

2) A1 的 0x58bdbf 证伪 + 真前一 ret + 跳转表（一条命令三件事）：

    python3 -c "import struct,pefile;E='ra2bench/gamemd.exe';r=open(E,'rb').read();p=pefile.PE(E);s=[x for x in p.sections if x.Name.rstrip(bytes(1))==b'.text'][0];B=0x400000+s.VirtualAddress;O=s.PointerToRawData;f=lambda v,n:r[O+v-B:O+v-B+n];print('58bdbf',f(0x58bdbf,1).hex());print('58bda3',f(0x58bda3,1).hex());print('jtab',[hex(struct.unpack('<I',f(0x58bda4+4*i,4))[0]) for i in range(5)]);print('entry',f(0x58bdc0,4).hex())"

3) A2 调用者完备性（E8 重算 + jmp 引用 + 全文件 dword 指针）：

    python3 -c "
    import struct
    R=[l.split('\t') for l in open('_r281_lead/insn.tsv')]
    c=[(a,b) for a,b,m,o in R if b.startswith('e8') and len(b)==10 and int(a,16)+5+struct.unpack('<i',bytes.fromhex(b)[1:5])[0]==0x58bdc0]
    print('callers',[(hex(int(a,16)),b) for a,b in c])
    print('jmp',[a for a,b,m,o in R if m=='jmp' and '0x58bdc0' in o])
    d=open('ra2bench/gamemd.exe','rb').read()
    print('dword_hits',d.count(struct.pack('<I',0x58bdc0)))
    "
    实测输出：callers 四项（0x578ea7/0x57a109/0x5856ff/0x585d4e），jmp 空，dword_hits 0。

4) A3 字节级覆盖与缺口（这条会直接暴露十进制位移陷阱）：

    python3 -c "
    import re
    R=[l.rstrip('\n').split('\t') for l in open('_r281_lead/insn.tsv')]
    C=[(int(a,16),b,m,o) for a,b,m,o in R if 0x58bdc0<=int(a,16)<=0x58be15]
    n=lambda t:int(t,16) if t.startswith('-0x') or t.startswith('0x') else int(t,10)
    W=set();S=[]
    for a,b,m,o in C:
        d=o.split(',')[0]
        x=re.match(r'^(byte|word|dword)\s+ptr\s+\[eax(?: \+ ([^\]]+))?\]$',d)
        if not x: continue
        sz={'byte':1,'word':2,'dword':4}[x.group(1)]
        disp=n(x.group(2)) if x.group(2) else 0
        S.append((hex(a),sz,hex(disp))); W.update(range(disp,disp+sz))
    print('write_insns',len(S),'distinct_disp',sorted({s[2] for s in S}))
    print('byte_union',len(W),'gap',[hex(v) for v in range(0x50) if v not in W])
    print('decimal_form_rows',[s for s in S if s[2] in ('0x2','0x8')])
    "
    实测输出：write_insns 25，distinct_disp 25 个，byte_union 72，gap 为 0x4..0x7 与 0x4c..0x4f，decimal_form_rows 为 (0x58bdc4,dword,0x8) 与 (0x58bdd9,word,0x2) —— 这两行正是 lead 漏掉的来源。

5) A4 缺口写为 0 + 0x585d83 的目标对象来源（一条命令）：

    python3 -c "import struct,pefile;E='ra2bench/gamemd.exe';r=open(E,'rb').read();p=pefile.PE(E);s=[x for x in p.sections if x.Name.rstrip(bytes(1))==b'.text'][0];B=0x400000+s.VirtualAddress;O=s.PointerToRawData;f=lambda v,n:r[O+v-B:O+v-B+n];print('58c2c0',f(0x58c2c0,15).hex());print('585d32',f(0x585d32,5).hex(),'->',hex(0x585d32+5+struct.unpack('<i',f(0x585d33,4))[0]));print('585d7d',f(0x585d7d,5).hex());print('585d83',f(0x585d83,3).hex());print('585d68',f(0x585d68,2).hex());print('585eaa',f(0x585eaa,3).hex())"
    配合 grep 定位：rg -n "585d83|585eaa|58c2c0" _r281_lead/insn.tsv

6) B1 窗口计数与字节一致（一条命令给 70/255/ret2/E8 6/失配 0）：

    python3 -c "import struct,pefile;E='ra2bench/gamemd.exe';r=open(E,'rb').read();p=pefile.PE(E);s=[x for x in p.sections if x.Name.rstrip(bytes(1))==b'.text'][0];B=0x400000+s.VirtualAddress;O=s.PointerToRawData;W=[l.rstrip().split('\t') for l in open('_r281_lead/insn.tsv') if 0x59e533<=int(l.split('\t')[0],16)<=0x59e62f];print(len(W),sum(len(bytes.fromhex(b)) for a,b,m,o in W));print('mismatch',sum(1 for a,b,m,o in W if r[O+int(a,16)-B:O+int(a,16)-B+len(bytes.fromhex(b))].hex()!=b));print('ret',[(a,b) for a,b,m,o in W if m=='ret']);print('e8',[(a,hex(int(a,16)+5+struct.unpack('<i',bytes.fromhex(b)[1:5])[0])) for a,b,m,o in W if b[:2]=='e8' and len(b)==10])"

7) B2 六处字节 + ECX 链落在 0xabed10 + EAX 无覆盖（一条命令）：

    python3 -c "import pefile;E='ra2bench/gamemd.exe';r=open(E,'rb').read();p=pefile.PE(E);s=[x for x in p.sections if x.Name.rstrip(bytes(1))==b'.text'][0];B=0x400000+s.VirtualAddress;O=s.PointerToRawData;f=lambda v,n:r[O+v-B:O+v-B+n];print([(hex(v),f(v,n).hex()) for v,n in [(0x59e57c,3),(0x59e581,3),(0x59e588,3),(0x59e5f7,3),(0x59e5fc,3),(0x59e603,3)]]);print('chain',f(0x59e56e,6).hex(),f(0x59e574,3).hex(),f(0x59e577,3).hex(),f(0x59e57a,2).hex());print('chain2',f(0x59e5e9,6).hex(),f(0x59e5ef,3).hex(),f(0x59e5f2,3).hex(),f(0x59e5f5,2).hex());print('pop',f(0x578290,6).hex(),f(0x5782cf,2).hex())"

8) B3 三处字节与负控上下文（一条命令）：

    python3 -c "import pefile;E='ra2bench/gamemd.exe';r=open(E,'rb').read();p=pefile.PE(E);s=[x for x in p.sections if x.Name.rstrip(bytes(1))==b'.text'][0];B=0x400000+s.VirtualAddress;O=s.PointerToRawData;f=lambda v,n:r[O+v-B:O+v-B+n];print([(hex(v),f(v,n).hex()) for v,n in [(0x59e2ea,4),(0x59e2f2,3),(0x5f1966,3),(0x5f1961,2),(0x59e301,6),(0x59e307,3)]]);print('aa0e18_writers');print([l.strip() for l in open('_r281_lead/insn.tsv') if 'dword ptr [0xaa0e18],' in l])"

## 5. 静态不可判项清单

本组主张中没有必须标为"静态不可判"的项。两点边界说明：

1. 0x578290 的返回值语义为"环形缓冲头部元素弹出"，这是由其自身指令序列静态推出的（字段 0x114 计数、0x118 游标、返回 [游标] 内容、空时回绕重算）；它被 253 处调用，无法静态证明每个调用者的 ecx 都是同一队列对象，但本窗口 6 处调用前均写入固定常量 ecx=0x87f7e8（0x59e53e/0x59e548/0x59e59e/0x59e5b8/0x59e5c3/0x59e619），故窗口内 4 处取的是同一队列实例，这一点是确定的。
2. 网格槽 [0xabed10] 的索引由弹出对象的 +0x24 字段高低 16 位合成，行宽取自 [0x89c2dc]（全文件 227 处引用）。索引落点是否越界、是否与 0x58bdc0 构造物重叠，纯静态无法给出实例级答案（需要运行期 [0xabed10] 与对象池的实际地址），但"基址来源是 [0xabed10]"这一点已确定。

## 6. 建议给主会话的订正清单

1. 卡A/lead 的 A1：把"前一 ret 0x58bdbf"改为"真前一 ret 0x58bda3；0x58bda4..0x58bdb8 为 5 项跳转表；0x58bdbd..0x58bdbf 为 3 个 nop 对齐"。
2. 卡A/lead 的 A3：把"23 个偏移"改成"25 条写指令、72 字节覆盖、缺口 0x04..0x07 与 0x4c..0x4f 共 8 字节、步长 0x50"，并注明 TSV 小位移为十进制是 23 的成因。
3. 卡A 的 A4：把"调用后 20 条内唯一同对象写 +0x4a"改为"调用后 20 条内仅 1 条 +0x4a 写，其对象为 0x58c2c0 返回的网格槽（[0xabed10]+esi*0x50），非本函数构造对象；函数内另有 0x585eaa 一处同类写"。
4. 卡A 的 A4 边界：0x585cf9..0x585cff 为 7 个 nop，真入口 0x585d00，指令数 149（含填充则 156）。
5. 两卡的 B 侧结论无需改动；B3 的卡片字面 8b4038 已在卡B 内订正，保持订正后的 8b4838。
6. lead_recalc.py 里两个恒真判据（A_ctor_prev_ret_58bdbf、B_neg_5f1966_outside）应替换为带操作码/字节断言的版本，否则 PASS 计数不可用作闭环。

（本报告全文无反引号。）
