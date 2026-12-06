from pathlib import Path
import hashlib, datetime, sys
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BASE=ROOT/'lead/next_re_20261117_r14'; BAK=BASE/'R17_LEAD_BASELINE'
STAMP=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

R14_ADD=(
'\n## 2.533 R300 static body: helper target family and shared global ownership\n'
'R300 Q1: all five outgoing targets of generic helper 0x7c970c are generic runtime helpers, none is an allocator or vtable writer. Strict bodies are 0x7cbec1 4 rows 9 bytes, 0x7cbeca 4 rows 9 bytes, 0x7d107d 27 rows 69 bytes, 0x7d0f45 125 rows 27 bytes; each has zero allocator-signature calls, zero vtable literal writes and zero offset 0x5518 touches. Full-corpus decoded E8 in-edges for the four distinct targets are zero; fake targets 0x7cbec2, 0x7d107e and 0x7d0f46 are zero. PE 32-byte anchors at all five targets are nonempty and the known edge 0x7c970c to 0x7d107d recomputes to count 2. R300 Q2: the corpus has exactly 10 operand hits for 0xb78bc0 and 6 for 0xb78bbc, all in the 0x7c970c and 0x7cbec1 helper family; strict bodies of 0x7d107d 19 rows 44 bytes, 0x7d0f45 17 rows 32 bytes, 0x7cf6b1 17 rows 56 bytes and 0x7cf77f 8 rows 29 bytes contain zero references to either global. Fake globals 0xb78bc1 and 0xb78bbd have zero hits. Free executor cards 1755 and 1756 delivered H2; lead rule-D recompute 52 PASS 0 FAIL. No runtime claim, no gate or FACT_INDEX edit. Evidence _r300/EVIDENCE_R300.md.\n'
)
LED_ADD=(
'\n## §1583 R300 static body: helper target family and shared global ownership\n'
'The five outgoing targets of 0x7c970c are generic helper thunks with no allocator signature and no vtable write, so the chain is not a construction path by static evidence. All 10 references to 0xb78bc0 and 6 to 0xb78bbc are in the 0x7c970c and 0x7cbec1 helper family; the two callees 0x7d107d and 0x7d0f45 and the heap backend bodies 0x7cf6b1 and 0x7cf77f contain no reference to either global. The pending R298 and R299 closes are recorded in the preceding sections and board record; their evidence remains in _r298 and _r299. No runtime claim and no gate or FACT_INDEX edit. Evidence _r300/EVIDENCE_R300.md. Lead recompute 52 PASS.\n'
)
LOCK_ADD=(
'\nAK-297 · R300 静态本体收口. 0x7c970c 的五个出边目标 0x7cbec1, 0x7cbeca, 0x7d107d, 0x7d0f45 均为通用运行时辅助，严格体零 allocator 签名调用、零虚表字面量写、零 0x5518 偏移触碰，四个不同目标的精确 E8 入边全零，假目标亦零，已知边 0x7c970c 到 0x7d107d 计 2，H2 成立。0xb78bc0 十处与 0xb78bbc 六处引用全部位于 0x7c970c 与 0x7cbec1 辅助族，0x7d107d, 0x7d0f45, 0x7cf6b1, 0x7cf77f 严格体均零引用，假全局零命中，H2 成立。免费执行 #1755 与 #1756 均交付 H2，主会话规则 D 52/52 PASS。R298/R299 待补四件套随本轮一并落盘。无 gamemd 启动、无整段 detail、无孤儿，门禁与 FACT_INDEX 未改。证据 _r300/EVIDENCE_R300.md。\n'
)
BOARD_ADD=(
'R300 | static | five 0x7c970c outgoing targets are generic helpers with zero allocator or vtable writes; all 16 references to 0xb78bc0 and 0xb78bbc are in the 0x7c970c and 0x7cbec1 family, none in 0x7d107d or 0x7d0f45; free cards 1755 and 1756 H2, lead rule D 52/52 PASS; R298/R299 pending four-piece close also landed; evidence _r300/EVIDENCE_R300.md\n'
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
 if add.encode() in old:
  print('SKIP_ALREADY',tag); continue
 if o[1]!=oldcr: print('FAIL_CR',tag,o); ok=False; continue
 if tag=='BOARD' and o[2]+add.count('\n')>300: print('FAIL_LINES',tag,o[2]); ok=False; continue
 bak=BAK/f'{STAMP}_R300_{tag}.wx.bak'
 with bak.open('xb') as f: f.write(old)
 if st(bak.read_bytes())!=o: print('FAIL_BAK',tag); ok=False; continue
 new=old+add.encode(); path.write_bytes(new); r=path.read_bytes(); n=st(r)
 good=(r==new and n[1]==oldcr and n[2]==o[2]+add.count('\n') and r.endswith(add.encode()))
 print('APPEND',tag,'old',o[:2],'new',n[:2],'bak',bak.name,'ok',good)
 ok=ok and good
print('APPENDS_OK',ok); sys.exit(0 if ok else 1)
