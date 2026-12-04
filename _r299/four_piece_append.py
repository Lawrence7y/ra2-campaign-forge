from pathlib import Path
import hashlib,datetime,sys
ROOT=Path('/home/t628/projects/ra2-campaign-forge'); BASE=ROOT/'lead/next_re_20261117_r14'; BAK=BASE/'R17_LEAD_BASELINE'
STAMP=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

R14_ADD = (
'\n## 2.508 R298 and R299 static body: cross-vtable slot ownership and game heap descriptor table\n'
'R298 Q1: 0x5c5990 is NOT a dispatch slot of vtable 0x7ee3b0. The literal dword 0x005c5990 occurs exactly once in the PE at .rdata VA 0x7ee350, 0x60 before 0x7ee3b0; the 24-dword image at 0x7ee3b0 contains no pointer into 0x5c5990..0x5c59d6 and its slot0 is 0x005c5940. TSV carries one text hit for 0x5c5990 (its own instruction) and zero E8/E9 direct in-edges. Four immediate stores of 0x7ee3b0 at 0x5c16e9/0x5c5946/0x5c5996/0x5c5a98 all write [esi] offset 0, refuting the same-vtable claim and supporting a cross-vtable object model. R298 Q2: 0x5d5f30 and 0x5d6130 each have four global clusters and direct call in-edges (16 and 1); after counting callee 0x5d89f0 field writes the four-write order count-vt-reserve-capacity matches three proven entries. 0x5d86d0 takes two stack args; allocation path requires arg1 nonzero and arg2 zero, so the empty-container call at 0x5d7d08 (arg1=0 arg2=0) skips the allocator. R298 free cards 1412 18 turns 189s and 1413 32 turns 227s no overtime; deepseek audit 1414 35 turns 532s overtime 0.87min with 7 PASS 1 REFUTED, lead rule-D recompute confirmed. R299 Q1: globals 0xb78b94/0xb78b98/0xb78b9c plus 0xb78b84/0xb78b8c/0xb78b90 form a 0x14-stride descriptor table: init 0x7cf77f HeapAlloc 0x140 = 16 descriptors, consume 0x7cf7bd lea count*5*4 and add eax,0x14, consume 0x7cf7e8 reads [ecx+0x10] and [ecx+0xc] with sar 4 and bitmap at +0x44/+0xc4. Audit corrections adopted: [0xb78b8c] receives eax (=0) not literal 1, and 0x7cf7bd body is 14 instructions / 43 bytes not 11. R299 Q2: strict-window census of 2832 0x7c8e17 callers yields histogram 1681/1039/22/2/9/26/53/0, 136 distinct immediates, global 0xabed14 frequency 2; top12 0x10=232, 8=176, 0x1c8=150, 0xc=132, 4=82, 0x18=67, 0x28=66, 0x20=50, 0x14=34, 0x100=29, 0x85=29, 0x24=27; zero equal any of 954 vtable addresses in symbols.json and zero c7 stores are vptr initialization, so ALLOC_SIZE_PROVENANCE UNMAPPED. Four push 0x7c8d20 sites exist but none inside any strict argument window. R299 free cards 1509 26 turns 218s and 1510 48 turns 476s no overtime; deepseek audit 1511 40 turns 686s overtime 11.43min AUDIT_FINAL PARTIAL; lead rule-D recompute 46/46 PASS with 433 PE addresses byte-exact. No runtime object identity or dynamic dispatch claim. Gate rc=1 unchanged C16 sections 348 and 350 plus C16b unpinned 92. Evidence _r298/EVIDENCE_R298.md, _r298/EVIDENCE_R298_STATIC.md, _r299/EVIDENCE_R299_STATIC.md.\n'
)

LED_ADD = (
'\n## §1558 R298/R299 static body: cross-vtable slot ownership and heap descriptor table\n'
'The 0x5c5990 slot belongs to vtable 0x7ee350, not 0x7ee3b0; its destructor writes a different vtable to [esi], so code-template identity does not imply one object model. The 0x5d5f30 and 0x5d6130 container entries share a four-write order after counting callee field writes, and 0x5d86d0 consumes exactly two stack args with allocation only when arg1 is nonzero and arg2 is zero, so the 0x5d7d08 call is an empty-container init. The game heap backend uses a 0x14-stride descriptor table rooted at 0xb78b98 with 16 descriptors, consumed by 0x7cf7bd and 0x7cf7e8 through field offsets +0xc and +0x10; the audit-corrected facts are eax-zero store at 0xb78b8c and a 14-instruction 43-byte 0x7cf7bd body. Allocator size immediates at 2832 0x7c8e17 callers cannot be statically mapped to any container class or vtable. No runtime claim. Gate rc=1 unchanged.\n'
)

LOCK_ADD = (
'\n**ZZZZ · R298/R299 收口.** 0x5c5990 属虚表 0x7ee350 的 slot0，不是 0x7ee3b0 的分派槽；析构器内写另一张虚表，跨虚表对象模型成立。0x5d5f30 与 0x5d6130 计入 callee 字段写后四写顺序一致，0x5d86d0 恰消耗两个栈参且仅 arg1 非零、arg2 为零时分配，0x5d7d08 为空容器初始化。游戏堆后端为 0x14 步长描述符表，0xb78b98 表基址 16 项，0x7cf7bd 与 0x7cf7e8 通过 +0xc/+0x10 字段消费；审计订正 0xb78b8c 存 eax 为零、0x7cf7bd 为 14 条指令 43 字节。2832 个 0x7c8e17 调用者的大小立即数无法静态映射任何容器类或虚表，ALLOC_SIZE_PROVENANCE UNMAPPED。R298 free #1412 18 轮、#1413 32 轮、audit #1414 35 轮 OVERTIME 0.87 分；R299 free #1509 26 轮、#1510 48 轮均无 OVERTIME，audit #1511 40 轮 OVERTIME 11.43 分 PARTIAL，主会话规则 D 46/46 PASS 且 433 地址逐字节零失配。门禁仍 C16/C16b 2 FAIL，无动态、无整段 detail、无孤儿。证据 _r298/ 与 _r299/。\n'
)

BOARD_ADD = (
'## 第 297 轮 R298/R299 静态本体收口\n'
'0x5c5990 归 0x7ee350 虚表族而非 0x7ee3b0，跨虚表对象模型；0x5d86d0 双栈参、arg1 非零且 arg2 为零才分配，0x5d7d08 为空容器初始化。堆后端为 0x14 步长 16 项描述符表，审计订正 0xb78b8c 存零、0x7cf7bd 14 指令 43 字节；2832 个分配大小立即数无法静态映射容器类或虚表。free #1412/#1413/#1509/#1510 均无 OVERTIME，audit #1414 0.87 分、#1511 11.43 分 OVERTIME；主会话规则 D 46/46 PASS。门禁 rc=1 仍 C16/C16b 2 FAIL。证据 _r298/ 与 _r299/。\n'
)

T=[
('R14',BASE/'R14_COMMON.md',1081,R14_ADD),
('LED',ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',337,LED_ADD),
('LOCK',ROOT/'lead/LEAD_LOCK',137,LOCK_ADD),
('BOARD',BASE/'STATUS_BOARD.md',0,BOARD_ADD),
]
def st(b): return (hashlib.sha256(b).hexdigest(),b.count(b'\r'),b.count(b'\n'))
ok=True
for tag,path,oldcr,add in T:
    old=path.read_bytes(); o=st(old)
    if o[1]!=oldcr: print('FAIL_CR',tag,o); ok=False; continue
    if tag=='BOARD' and o[2]+add.count('\n')>300: print('FAIL_LINES',tag,o[2]); ok=False; continue
    b=BAK/f'{STAMP}_R297CLOSE_{tag}.wx.bak'
    with b.open('xb') as f: f.write(old)
    if st(b.read_bytes())!=o: print('FAIL_BAK',tag); ok=False; continue
    new=old+add.encode(); path.write_bytes(new); r=path.read_bytes(); n=st(r)
    good=(r==new and n[1]==oldcr and n[2]==o[2]+add.count('\n') and r.endswith(add.encode()))
    print('APPEND',tag,'old',o,'new',n,'bak',b.name,'ok',good)
    ok=ok and good
print('APPENDS_OK',ok); sys.exit(0 if ok else 1)
