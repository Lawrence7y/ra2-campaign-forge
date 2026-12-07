#!/usr/bin/env python3
"""R496 disciplined four-piece append (wx backups, sha/CR asserts, one-shot write, readback)."""
import hashlib, os
from pathlib import Path
BASE=Path('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14')
BAK=Path('/home/t628/projects/ra2-campaign-forge/lead/R17_LEAD_BASELINE')
LED=Path('/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md')
LOCK=Path('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK')
STAMP='20261207_R496_FINAL'
def sha(b): return hashlib.sha256(b).hexdigest()
def load(p): return p.read_bytes()
def backup(tag,blob):
    p=BAK/f'{STAMP}_{tag}.bak'
    with p.open('xb') as f: f.write(blob)
    assert load(p)==blob
    print('BACKUP',p.name,len(blob),sha(blob)[:16])
def write_checked(path,old,new,tag,cr,lf_only=False):
    cur=load(path); assert sha(cur)==sha(old),'concurrent modification '+str(path)
    assert old.count(b'\r')==cr and new.count(b'\r')==cr,(tag,old.count(b'\r'),new.count(b'\r'))
    if lf_only: assert b'\r' not in new
    backup(tag,old)
    tmp=path.with_suffix(path.suffix+'.r496tmp')
    with tmp.open('wb') as f: f.write(new)
    os.replace(tmp,path)
    got=load(path); assert got==new
    print('WROTE',path.name,len(old),'->',len(new),'CR',got.count(b'\r'),'LF',got.count(b'\n'),'sha',sha(got)[:16])

EXPECTED_SHA='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
SUMMARY=('两张 HY4-free 执行卡 2632（请80/实23轮3.2分 succeeded，23/23）与 2633（请80/实36轮6.38分 succeeded，17/17）'
         '交付 _r496/cardA/cardB；主会话 _r496/main_recompute.py 24/24、ruleD_recompute.py 23/23 PASS。'
         'A 卡：0x8b3d10 .data BSS 仅两处直接写 0x4d076d mov [0x8b3d10],0x7e44f4 与 0x4d079e mov [0x8b3d10],0x7e4514，'
         '两个写入函数入口 0x4d0761/0x4d078d（body 44/91B，首 ret 0x4d078c/0x4d07e7）E8 入站均 0，不调用 0x4d2db0、'
         '不引用 0x7e8b38/0x7e8b1c/0x7e8bc0；0x4d0949 mov eax,[0x8b3d10]→0x4d0956 call [eax+8]，判 H2_DISTINCT_FAMILY_WITH_H3_RESIDUAL。'
         'B 卡：0x4d1c04 ff a0 f1 2c 82 00 = jmp [eax+0x822cf1]，eax 最后写入为 0x4d1c00 E8 call 0x4aed70 返回值；'
         '0x822cf1 落 .data（raw 0x422cf1，dword0=0x0a000101），32 dword 0/32 指 .text、中段 ASCII，判 H2 对象字段偏移且目标运行期填充；'
         '与 0x4d2334 五目标/0x7e8bc0 七目标/0x4d2db0 交集全空。主会话纠偏：B 卡 summary 文字 01 01 00 a0 为笔误，evidence 0xa000101 与原始字节 01 01 00 0a 一致。'
         '看板先归档 R441/R442 两段至 252 行；五项 CR OK；未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。')
NEXT=('下轮优先：1) gamemd.exe 静态：沿 0x4d076d/0x4d079e 写入函数 0x4d0761/0x4d078d 的调用者链向上追，'
      '查 0x7e44f4/0x7e4514 两个 .rdata 常量的内容归属与 0x8b3d10 对象族身份（E8 入站 0 时改查 FF /2 间接边或字面引用）；'
      '2) gamemd.exe 静态：0x4d1c00 E8 call 0x4aed70 的返回语义与 [eax+0x822cf1] 偏移字段写入点，区分对象字段与静态大结构体成员；'
      '3) gamemd.exe 静态：0x4d2334 跳转表五目标逐函数 decode 到首 ret 并比对 0x7e8bc0 七目标函数族，确认局部消息分发族边界；'
      '4) 门禁次优先：C7 三死分支自然真实行、C20 realpath/inode 自然参照路径、C11 现态复核，不改判据；'
      '5) 台账次优先：F24/F29 正文精度跨家族审计、F23/F35 grade 裁定，coverage.tsv/function_atlas.tsv 不可读时禁止预估回填。'
      '继续避开元审计跑偏与已判死线。')

# 1) board (252 -> 257)
bp=BASE/'STATUS_BOARD.md'; board=load(bp)
assert board.count(b'\r')==0 and board.count(b'\n')==252
assert '## 第 496 轮'.encode() not in board
rec=(
"## 第 496 轮（2026-12-07）· 0x8b3d10 全局槽写入者与 0x4d1c04 间接 jmp 静态取证\n"
"- 卡 2632 HY4-free 请80/实23轮3.2分 succeeded（_r496/cardA 四件套，卡内 23/23）；卡 2633 请80/实36轮6.38分 succeeded（_r496/cardB 四件套，卡内 17/17），均无 OVERTIME。\n"
"- 主会话 _r496/main_recompute.py 24/24、ruleD_recompute.py 23/23 PASS：0x8b3d10 仅两处直接写 0x4d076d mov [0x8b3d10],0x7e44f4 与 0x4d079e mov [0x8b3d10],0x7e4514；写入函数 0x4d0761/0x4d078d E8 入站均 0，无 0x4d2db0/0x7e8b38/0x7e8b1c/0x7e8bc0 静态边；0x4d0949 mov eax,[0x8b3d10] 喂 0x4d0956 call [eax+8]，判 H2_DISTINCT_FAMILY_WITH_H3_RESIDUAL。\n"
"- 卡 B：0x4d1c04 ff a0 f1 2c 82 00 = jmp [eax+0x822cf1]，eax 最后写入 0x4d1c00 E8 call 0x4aed70 返回值；0x822cf1 在 .data（raw 0x422cf1，dword0=0x0a000101），32 dword 0/32 指 .text、中段 ASCII，判 H2 对象字段偏移、目标运行期填充；与 0x4d2334 五目标/0x7e8bc0 七目标/0x4d2db0 交集全空。\n"
"- 主会话纠偏：B 卡 summary 中 01 01 00 a0 为笔误，evidence 0xa000101 与原始字节 01 01 00 0a 一致。看板先归档 R441/R442 两段至 252 行再追加至 257 行；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
newboard=board+rec
assert newboard.count(b'\n')==257 and newboard.count(b'\r')==0
write_checked(bp,board,newboard,'BOARD',0,lf_only=True)

# 2) R14_COMMON section 2.784
rp=BASE/'R14_COMMON.md'; r14=load(rp)
assert r14.count(b'\r')==1081 and b'## 2.784' not in r14
rec=(
"\n## 2.784 · R496 全局槽 0x8b3d10 写入者与 ff a0 间接 jmp 静态取证（2026-12-07）\n"
"游戏代码问题：R495 证 0x4d0956 为 call [eax+8]、eax 来自 .data BSS 0x8b3d10；谁写该槽、是否属 0x7e8bc0 第二 vtable 族？0x4d1c04 ff a0 jmp [eax+0x822cf1] 的 eax 来源与 0x822cf1 是否数据指针表？区分观察：全 .text 精确字节模式扫描写入指令、写入值与 vtable 关系、写入函数 E8 入站；jmp 前 eax 写入序列、0x822cf1 节归属与后续 dword 指向。\n"
"实测：EXE sha256 "+EXPECTED_SHA+"。0x8b3d10 落 .data BSS（无文件初值），全 .text 仅两处直接写：0x4d076d c705103d8b00f4447e00 mov [0x8b3d10],0x7e44f4 与 0x4d079e c705103d8b0014457e00 mov [0x8b3d10],0x7e4514；两个立即数均 .rdata 数据，非 0x7e8bc0 表地址。写入函数启发式入口 0x4d0761/0x4d078d，body 44/91B，首 ret 0x4d078c/0x4d07e7，E8 入站均 0，不调用 0x4d2db0、不引用 0x7e8b38/0x7e8b1c/0x7e8bc0。读点 0x4d0949 a1103d8b00 mov eax,[0x8b3d10] 直接供 0x4d0956 ff5008 call [eax+8]。判 H2_DISTINCT_FAMILY_WITH_H3_RESIDUAL。\n"
"0x4d1c04 ffa0f12c8200 解码 jmp [eax+0x822cf1]，jmp 前最后 eax 写入为 0x4d1c00 E8 call 0x4aed70 返回值（另有 0x4d1b9f→0x6d20e0、0x4d1bc9→0x483e30 两次 E8 写 eax）；0x822cf1 落 .data（raw 0x422cf1，dword0=0x0a000101，原始字节 01 01 00 0a 00 00 00 ff），32 dword 0/32 指 .text 且中段为 ASCII，非函数指针表。与 0x4d2334 五目标（索引表 0x4d2348 值 [0,4,4,4,4]，目标 0x4d1c4a/0x4d2311×4）、0x7e8bc0 七目标、0x4d2db0 交集全空。判 H2 对象字段偏移、目标运行期填充不可静态枚举。\n"
"主会话复算 24/24 + 23/23 PASS；纠偏 B 卡 summary 中 01 01 00 a0 为笔误，evidence 0xa000101 与原始字节一致。运行期对象身份与 0x4aed70 返回语义留 win-main。\n"
).encode()
write_checked(rp,r14,r14+rec,'R14_COMMON',1081)

# 3) ledger §1830
lp=LED; led=load(lp)
assert led.count(b'\r')==337 and b'## \xc2\xa71830' not in led
rec=(
"\n## §1830 · R496 0x8b3d10 写入者与 0x4d1c04 ff a0 间接 jmp\n"
"- 卡 2632（HY4-free 请80/实23轮3.2分）交付 _r496/cardA 四件套，卡内 23/23；卡 2633（请80/实36轮6.38分）交付 _r496/cardB 四件套，卡内 17/17。\n"
"- 主会话 _r496/main_recompute.py 24/24、ruleD_recompute.py 23/23 PASS：0x8b3d10 两处直接写 0x4d076d/0x4d079e 写入 0x7e44f4/0x7e4514，写入函数 E8 入站 0，与 0x7e8bc0/0x4d2db0 无静态边；0x4d0949 mov eax,[0x8b3d10]→0x4d0956 call [eax+8]。\n"
"- 0x4d1c04 jmp [eax+0x822cf1]，eax 最后来自 0x4d1c00 E8 call 0x4aed70；0x822cf1 为 .data 数据、32 dword 0/32 指 .text，判 H2 对象字段偏移；与 0x4d2334 五目标/0x7e8bc0 七目标/0x4d2db0 交集全空。\n"
"- 主会话纠偏 B 卡 summary 字节笔误（01 01 00 a0 → 实测 01 01 00 0a）。看板先归档 R441/R442 后追加至 257 行；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无孤儿。\n"
).encode()
write_checked(lp,led,led+rec,'LEDGER',337)

# 4) LEAD_LOCK AEG
lokp=LOCK; lok=load(lokp)
assert lok.count(b'\r')==137 and b'## AEG \xc2\xb7 R17 \xe7\xac\xac 496 \xe8\xbd\xae' not in lok
rec=(
"\n## AEG · R17 第 496 轮（2026-12-07）· 0x8b3d10 全局槽写入者与 0x4d1c04 间接 jmp 静态核验\n"
"- 卡 2632 HY4-free 请80/实23轮3.2分，卡内 23/23；卡 2633 请80/实36轮6.38分，卡内 17/17。主会话复算 24/24 + 23/23 PASS。\n"
"- 0x8b3d10 仅两处直接写 0x4d076d mov [0x8b3d10],0x7e44f4 与 0x4d079e mov [0x8b3d10],0x7e4514，写入函数 E8 入站 0、与 0x7e8bc0/0x4d2db0 无静态边；0x4d0949 读槽喂 0x4d0956 call [eax+8]，判 H2_DISTINCT_FAMILY_WITH_H3_RESIDUAL。\n"
"- 0x4d1c04 jmp [eax+0x822cf1]，eax 最后来自 0x4d1c00 E8 call 0x4aed70；0x822cf1 为 .data 数据、0/32 指针，判 H2 对象字段偏移，与 0x4d2334 五目标/0x7e8bc0 七目标/0x4d2db0 交集全空。\n"
"- 主会话纠偏 B 卡 summary 字节笔误（01 01 00 a0 → 实测 01 01 00 0a）。看板先归档 R441/R442 后追加 257 行；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
write_checked(lokp,lok,lok+rec,'LEAD_LOCK',137)

print('FOUR_PIECE_OK',SUMMARY[:80],'...',NEXT[:80],'...')
