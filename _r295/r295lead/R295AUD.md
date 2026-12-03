===== R295AUD CROSS-FAMILY READ-ONLY AUDIT (family=deepseek) =====
role=audit read_only=1 writes=R295AUD.md only
exe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
tsv_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
image_base=0x400000 sections=5 tsv_rows=1392706
sections=['.text 0x401000+0x3e0000 raw0x1000', '.rdata 0x7e1000+0x31000 raw0x3e1000', '.data 0x812000+0x6c000 raw0x412000', '.rsrc 0xb7a000+0x19000 raw0x47e000', '.detour 0xb93000+0x3000 raw0x497000']
method: 单次流式扫描 insn.tsv (用裸字节长度推进行边界, 不用 capstone, 不驻留全量反汇编); pefile 仅用于段表与 VA->raw 字节读取; 只保留 3 个 VA 窗口

--- A. 宿主身份 (0x52c9c4 / 0x52caf6) ---
A1 PASS tsv_row=('e8e5b10a00', 'call', '0x5d7ce0') pe_bytes=e8e5b10a00 rel32=0xab1e5 target=0x5d7ce0
A2 PASS call/jmp inbound: 52c9c4=0 [] | 52caf6=0 [] | 5d7ce0=1 ['52caf6/call']
A3 PASS cstr(825cf0)='Game Init Completed.\n' push=['52cae9:68f05c8200'] | cstr(825d08)='Init Commands\n' push=['52cad7:68085d8200']
A4 PASS loop=['base@52ca94:ecx, 0xa8d228', 'inc@52cab8:ecx, 0x70', 'bound@52cabb:ecx, 0xa8d5a8', 'jl@52cac1:0x52ca99'] | span=(0xa8d5a8-0xa8d228)=0x380 stride=0x70 iterations=8 | call_4068e0 n=2 ['52cadc', '52caee'] | immediately_preceding=['52cad7 push 0x825d08', '52cae9 push 0x825cf0']
A5 PASS host_rows=101 byte_sum=393 span=393 contiguous=True ret_rows=['52cb4c:c3'] last_row=(5425996, 'c3', 'ret', '')

--- B. 初始化器族 (0x5d7ce0) ---
B6 REFUTED card says "以实际 store 顺序为准": under that criterion the enumerated sequence must equal actual store order -> False. six VAs present=True | imm SET equal=True | VA->imm PAIRING equal=False (mismatched pairs=4) | actual_store_order=['5d7d45->7eeebc', '5d7d6c->7eeeb0', '5d7d98->7eeea4', '5d7dc4->7eee98', '5d7df0->7eee8c', '5d7e1c->7eee80'] | card_enumerated=['5d7d45->7eeebc', '5d7d6c->7eee80', '5d7d98->7eee8c', '5d7dc4->7eee98', '5d7df0->7eeea4', '5d7e1c->7eeeb0'] | pairing_mismatches(card_imm->actual_imm)=['5d7d6c:card=7eee80 actual=7eeeb0', '5d7d98:card=7eee8c actual=7eeea4', '5d7df0:card=7eeea4 actual=7eee8c', '5d7e1c:card=7eeeb0 actual=7eee80'] | raw_bytes=['5d7d45:c7442410bcee7e00', '5d7d6c:c7442410b0ee7e00', '5d7d98:c7442414a4ee7e00', '5d7dc4:c744241898ee7e00', '5d7df0:c744241c8cee7e00', '5d7e1c:c744242080ee7e00']
B7 PASS 5d7e13 tsv=e8d8c81d00 pe=e8d8c81d00 rel_target=0x7b46f0 OK | 5d7e3f tsv=e8acc81d00 pe=e8acc81d00 rel_target=0x7b46f0 OK | 5d7e29 tsv=e802c81d00 pe=e802c81d00 rel_target=0x7b4630 OK | 5d7e36 tsv=e855f7ffff pe=e855f7ffff rel_target=0x5d7590 OK
B8 PASS 7b4630 entry=53 insns=41 indirect_call=0(report 0) direct_call=['7b4656:0x7c8e17'] literal_[ecx]/[edx]_write=0(report 0) alias_write_via_ebx=2 ['7b463b:dword ptr [ebx], 0', '7b465e:dword ptr [ebx], eax'] rets=['7b468b:c20400'] || 7b46f0 entry=56 insns=11 indirect_call=0(report 0) direct_call=['7b46fa:0x7c8b3d'] literal_[ecx]/[edx]_write=0(report 0) alias_write_via_esi=1 ['7b4702:dword ptr [esi], 0'] rets=['7b4709:c3']
B9 REFUTED vptr_store=6 all_resolved_in_symbols=6 | ASCII literal string pushes in 0x5d7ce0..0x5d7e49=6 ["5d7d3c:'Battle'", "5d7d74:'ManBattle'", "5d7da0:'Siege'", "5d7dcc:'Unholy'", "5d7df8:'FreeForAll'", "5d7e24:'Cooperative'"] | branches_with_post_store_label=5 ['5d7d45->7eeebc:None', "5d7d6c->7eeeb0:'ManBattle'", "5d7d98->7eeea4:'Siege'", "5d7dc4->7eee98:'Unholy'", "5d7df0->7eee8c:'FreeForAll'", "5d7e1c->7eee80:'Cooperative'"] | 0x7eeebc post_store_label=None pre_store_label=Battle
B10 PASS entry_bytes=83ec1c end_byte=c3 | row(5d7cd6)=('c3', 'ret', '') | inbound_call/jmp_to_5d7cd6=0 | rows_between=9 all_nop=True | func_rows=89 byte_sum=362 span=362 contiguous=True

--- C. 口径差异与附注 ---
C1 A2 口径说明: 卡的 "直接 call/jmp 入边" 在实测下成立 (0/0/1)。但若把条件跳转也计入, 0x52c9c4 有 1 条入边: ['52c963/jne']。R295A_REPORT.md 的 H1_EXCLUDED_EVIDENCE 写的是 "host has zero static inbound edges (0)", 该措辞在 all-branch 口径下不成立, 在 call/jmp 口径下成立。
C2 宿主 0x52c9c4 之前的最后一条指令: (5425603, 'c3', 'ret', '') (结束于 52c9c4) -> 0x52c9c4 是真实函数入口 (前面是 ret), 不是 mid-function slice。
C3 0x2f30 栈帧调整的全部出现点: ['52ba60/mov/eax, 0x2f30', '52baaf/add/esp, 0x2f30', '52baf3/add/esp, 0x2f30', '52bb8e/add/esp, 0x2f30', '52c403/add/esp, 0x2f30', '52c5b8/add/esp, 0x2f30', '52c6b5/add/esp, 0x2f30', '52c72e/add/esp, 0x2f30', '52c9bd/add/esp, 0x2f30', '52cb46/add/esp, 0x2f30'] ; 在 0x52c9c4..0x52cb4c 内没有任何 sub esp, (即 R295A 报的 prologue_esp_sub_in_body=[] 复算成立), 但函数实际栈帧归属需看 0x52b906 起的上一层, 本审计不做归因。
C4 符号表交叉核对 (out/reverse/symbols.json, classes=988, 有 vtable_va 的类=954): 六处 imm 全部命中 vtable_va, 且与紧邻字符串标签语义一一对应 -> ["5d7d45 imm=7eeebc label='Battle' ?$Initializer@VMultiplayerBattle@@@MultiplayerGameMode", "5d7d6c imm=7eeeb0 label='ManBattle' ?$Initializer@VMultiplayerManBattle@@@MultiplayerGameMode", "5d7d98 imm=7eeea4 label='Siege' ?$Initializer@VMultiplayerSiege@@@MultiplayerGameMode", "5d7dc4 imm=7eee98 label='Unholy' ?$Initializer@VUnholyAlliance@@@MultiplayerGameMode", "5d7df0 imm=7eee8c label='FreeForAll' ?$Initializer@VFreeForAll@@@MultiplayerGameMode", "5d7e1c imm=7eee80 label='Cooperative' ?$Initializer@VMPCooperative@@@MultiplayerGameMode"]
C5 B8 口径说明: "间接调用数" 与 "[ecx]/[edx] 写入数" 只有在 "字面量 [ecx]/[edx]" 口径下才为 0/0 (与 R295B 一致)。若把 mov reg,ecx 后的别名写也算上, 0x7b4630 有 2 处 ([ebx],0 与 [ebx],eax), 0x7b46f0 有 1 处 ([esi],0)。这两处别名写恰恰是 "零初始化+赋值" / "释放+清零" 形态, 与 R295B 的 ctor/dtor 判定方向一致, 但报告里 0 这个数字不能单独用来否证。
C6 B9 口径说明: 函数内 ASCII 字面量字符串 push 实为 6 个 (Battle/ManBattle/Siege/Unholy/FreeForAll/Cooperative), 卡写 "恰为 5"。差别来自 0x5d7d3c 的 push 0x830c00 "Battle" 位于其 vptr store (0x5d7d45) 之前, 其余五个位于各自 store 之后; 因此 "store 之后有标签" 的分支数为 5。另: push 0x5d5b20 是 .text 内的代码地址(回调/注册), 按 ASCII 过滤后不计入字面量字符串。
C7 被审产物哈希 (审计时快照): ['R295A_REPORT.md=7113d6b5deda5068a2123d3ab4ed868808cee7f90869e5f8018d03c371245306', 'R295A_result.json=36b8005fe89f9f20a446233bb5454c92f7b8d38a0b5a1ff21efa6e82d5d47fa9', 'R295B_REPORT.md=7da71c4d42b930ab53830eeacac87f2c1cb5274b2d40dff97a1e10211836df10', 'R295B_result.json=7387e57d971939953ba02fa200639b11a9ce8f8bd22e63c8607d3dff19f0edec']
C8 注意: R295B_REPORT.md / R295B_result.json 在本次审计期间被重写过一次 (首读为 VERDICT=H2 / ctor_flags 全 False, 复核时为 VERDICT=H1 / 全 True); 本报告的比对基准是上面列出的哈希快照。
C9 B6/B9 的责任归属: 错的不是被审产物而是调度卡本身。R295B_result.json 的 vptr_stores 记的是 5d7d45->7eeebc / 5d7d6c->7eeeb0 / 5d7d98->7eeea4 / 5d7dc4->7eee98 / 5d7df0->7eee8c / 5d7e1c->7eee80 (与实测一致), 且每个 store 的标签是 ManBattle/Siege/Unholy/FreeForAll/Cooperative, 第 1 个为 pre-store 的 Battle; 这与符号表 vtable_va 的类名完全对应。因此卡里 B6 的 imm 枚举顺序 (第 2..6 项) 与 B9 的 "字符串恰为 5" 都是卡面笔误, 不应据此 否定 R295B。
C10 B6 的实际语义顺序: 六个 imm 升序为 7eee80(MPCooperative) < 7eee8c(FreeForAll) < 7eee98(UnholyAlliance) < 7eeea4(Siege) < 7eeeb0(ManBattle) < 7eeebc(Battle), 而 store 顺序恰为降序 (Battle 先, Cooperative 末), 即按 枚举顺序反向注册。这一 "反向" 是本轮唯一的结构性观察, 需要 lead 判断是否 有意义, 本审计不做语义归因。
C11 写盘边界: 本脚本只写 R295AUD.md; 未触碰 R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE, 未写入 _r295/r295lead/ 之外任何文件。

--- D. 计分 ---
PASS=8 REFUTED=2 TOTAL=10
REFUTED_ITEMS=['B6', 'B9']

--- E. 最小可复算命令 ---
# E1 全部关键 TSV 行 (PE 无关, 纯文本):
python3 -c "import sys;S={'52caf6','52c9c4','5d7ce0','5d7cd6','5d7e49','5d7d45','5d7d6c','5d7d98','5d7dc4','5d7df0','5d7e1c','5d7e13','5d7e29','5d7e36','5d7e3f'};[print(l.rstrip()) for l in open('_r281_lead/insn.tsv',encoding='utf-8') if l.split('\t')[0] in S]"
# E2 入边 (call/jmp) 与条件跳转入边:
python3 -c "T={'0x52c9c4','0x52caf6','0x5d7ce0','0x5d7cd6'};rows=[l.rstrip().split('\t') for l in open('_r281_lead/insn.tsv',encoding='utf-8')];print([(p[0],p[2],p[3]) for p in rows if len(p)>3 and p[3] in T and (p[2] in ('call','jmp') or p[2].startswith('j'))])"
# E3 裸字节 (PE 侧):
python3 -c "import pefile;pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True);raw=open('ra2bench/gamemd.exe','rb').read();rd=lambda va,n:[raw[s.PointerToRawData+va-0x400000-s.VirtualAddress:s.PointerToRawData+va-0x400000-s.VirtualAddress+n] for s in pe.sections if 0x400000+s.VirtualAddress<=va<0x400000+s.VirtualAddress+s.Misc_VirtualSize][0];print([(hex(v),rd(v,7).hex()) for v in (0x52caf6,0x5d7d45,0x5d7d6c,0x5d7d98,0x5d7dc4,0x5d7df0,0x5d7e1c)]);print(rd(0x5d7ce0,3).hex(),rd(0x5d7e49,1).hex(),rd(0x5d7cd6,1).hex(),rd(0x825cf0,22),rd(0x825d08,15))"
# E4 循环常量与 call 0x4068e0 (宿主内):
python3 -c "[print(p[0],p[1],p[2],p[3]) for p in (l.rstrip().split('\t') for l in open('_r281_lead/insn.tsv',encoding='utf-8')) if len(p)>3 and 0x52c9c4<=int(p[0],16)<=0x52cb4c and (p[3] in ('ecx, 0xa8d228','ecx, 0x70','ecx, 0xa8d5a8','0x4068e0') or p[2]=='jl' or p[3].startswith('0x825'))]"
# E5 B6/B9 结论一行复算 (store 顺序 + 字面量字符串):
python3 _r295/r295lead/R295AUD_audit.py   # 本脚本自身即最小复算入口, 12s 内完成

AUDIT_DONE
elapsed_sec=17.99
