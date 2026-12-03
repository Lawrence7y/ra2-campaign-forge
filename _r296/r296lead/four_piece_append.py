#!/usr/bin/env python3
"""R296 guarded four-piece append. wx backups + sha/CR assertions, no board archive (255 lines)."""
import os,hashlib,time

ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/lead/next_re_20261117_r14'
COMMON=BASE+'/R14_COMMON.md'
LEDGER=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=ROOT+'/lead/LEAD_LOCK'
BOARD=BASE+'/STATUS_BOARD.md'
ARCH=BASE+'/BOARD_ARCHIVE.md'
BK=ROOT+'/R17_LEAD_BASELINE'
STAMP=time.strftime('%Y%m%dT%H%M%S')

def rd(p): return open(p,'rb').read()
def sha(b): return hashlib.sha256(b).hexdigest()
def bak(p,label):
    b=rd(p); dest=f'{BK}/{STAMP}_R296LEAD_{label}_{sha(b)[:10]}.bak'
    with open(dest,'xb') as f: f.write(b)
    assert sha(rd(dest))==sha(b),dest
    print('BAK',dest); return b
def wr(p,new,old,exp_cr,exp_lines=None):
    cur=rd(p); assert sha(cur)==sha(old),'changed before write: '+p
    assert old.count(b'\r')==exp_cr,'old CR: '+p
    assert new.count(b'\r')==exp_cr,'new CR: '+p
    if exp_lines is not None:
        assert len(new.decode('utf-8').splitlines())==exp_lines,'lines: '+p
    tmp=p+'.tmp_r296lead'
    with open(tmp,'wb') as f: f.write(new)
    os.replace(tmp,p)
    got=rd(p); assert sha(got)==sha(new),'readback: '+p
    print('WR',p,'CR',got.count(b'\r'),'lines',len(got.decode('utf-8').splitlines()),'sha',sha(got)[:12])

common=("## 2.438 （R296）· Initializer slot1 工厂差异与 MPModesMD.ini 注册器\n\n"
"开局问题：0x5d7ce0 六分支安装的 Initializer 子类 slot1 是否为各自字段写入实现；共享的 0x5d7590 是否按传入对象 vptr 分派。判据：六个 slot1 函数体 mov 写入集合与 tail-jmp 关系、间接 call 前 vptr 加载来源、全局地址读写与静态入边。\n\n"
"结论 A（#1380 hy4flash-free/exec，5/80 轮）：六个 vtable 0x7eeebc/b0/a4/98/8c/80 唯一映射 MultiplayerBattle/ManBattle/Siege/UnholyAlliance/FreeForAll/MPCooperative，slot1 为 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0；六体各 22 指令、零字段写入、零 jmp、零重叠。差异在分配尺寸（五个 0x40、MPCooperative 0x344）与专属构造函数 0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0/0x5c5ce0/0x5c1470。卡面 H2 标签仅因六写入集合全空机械触发，tail-jmp 机制被证伪；实质结论为六个独立工厂薄壳。正控 0x4913f0/0x4924c0 与负控 0x4010b4/0x7eeebc PASS。\n\n"
"结论 B（#1381 hy4flash-free/exec，17/80 轮）：0x5d7590 472 指令、入口 81ec14010000、唯一 ret 0x5d7cc8、直接 call 27 目标、三条间接 call 0x5d79d0/0x5d7b16/0x5d7bcc；全语料入边恰好 6，来自 0x5d7ce0 六点。0x5d761d 写 0x7ea5f4（INIClass vt）到栈槽，0x5d79b5/0x5d79be/0x5d79d0 形成 INIClass vcall；0x830a18 串为 MPModesMD.ini；0x7eed20 为 DynamicVectorClass of MultiplayerGameMode，注册表全局 0xabfda0/0xabfda4/0xabfda8/0xabfdb0/0xabfdb4/0xabfd70 等 50 条操作数引用按指令分为 28 存储 + 1 RMW + 18 读 + 3 比较。卡面 H1 字面成立但把 ecx 别名当传参对象 vptr 属过度归因，主会话订正为 INIClass 解析 + 全局列表注册器。\n\n"
"主会话复算 lead_recalc、lead_followup 20/20、factory_ctor_followup 6/6、global_classify 50=28+1+18+3、audit_recalc_lead 41/41 PASS；审计 #1382（deepseek/audit）无交付结果并超时，按规则由主会话逐项复算代替，不引用审计员结论。五个薄壳构造函数 0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0/0x5c5ce0 各写一处与子类匹配的 vptr [esi]=0x7ee184/0x7ee50c/0x7ee6fc/0x7ee814/0x7ee424，MPCooperative 0x5c1470 为 159 指令/15 call/26 写的大构造。gamemd.exe sha 73201cc021497c95，insn.tsv sha 3677ef4c1fca8792，symbols sha 4446f4f6917a33df。证据 _r296/r296lead/EVIDENCE_R296.md；门禁 exit 1、2 FAIL（C16 348/350、C16b 22），C19/C20 绿、V657 未回退。未取得：运行期对象身份与容器值，留 win-main。\n\n")

ledger=("### §1491 （R296）· Initializer slot1 六个独立工厂与 MPModesMD.ini 注册器\n\n"
"#1380（5/80 轮，card R296A）六 slot1 各 22 指令、零本体字段写入、零 jmp；差异为五个 0x40/MPCooperative 0x344 与六个互异构造函数 0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0/0x5c5ce0/0x5c1470；卡面 H2 仅因写入空集机械触发，tail-jmp 机制被证伪。#1381（17/80 轮，card R296B）0x5d7590 472 指令、3 间接 call、6 静态入边、全局操作数引用 50（28 存储/1 RMW/18 读/3 比较）；0x7ea5f4=INIClass vt、0x830a18=MPModesMD.ini、0x7eed20=DynamicVectorClass of MultiplayerGameMode，实质为 INI 解析与全局列表注册。主会话 lead_recalc/lead_followup 20/20、factory_ctor_followup 6/6、audit_recalc_lead 41/41 PASS；审计 #1382 无交付超时，全部审计项由主会话复算。证据 _r296/r296lead/EVIDENCE_R296.md。\n\n")

lock=("**UU · R296 收口.** Initializer slot1：#1380（5 轮）六体各 22 指令、零字段写入/零 jmp，差异在分配尺寸 0x40×5 与 0x344×1、六个构造函数 0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0/0x5c5ce0/0x5c1470；卡面 H2 系空集机械标签，tail-jmp 机制证伪。注册器：#1381（17 轮）0x5d7590 472 指令、3 间接 call、6 入边、全局操作数引用 50=28 存储+1 RMW+18 读+3 比较；0x7ea5f4 INIClass vt 与 MPModesMD.ini 串证明其内部 INIClass vcall，非传参对象 vptr；0x7eed20 为 DynamicVectorClass of MultiplayerGameMode。主会话 20/20 + 41/41 PASS，审计 #1382 无交付超时、结论由主会话复算代替。未取得：运行期对象身份/容器值，留 win-main。\n\n")

board=("## 第 296 轮 · R296LEAD Initializer slot1 工厂差异 + MPModesMD.ini 注册器\n"
"- 开局问题：六 Initializer 子类 slot1 是否各自字段写入；共享 0x5d7590 是否按传入对象 vptr 分派。判据：函数体写入/tail-jmp、间接 call 前 vptr 来源、全局引用与静态入边。\n"
"- A 卡 #1380 hy4flash-free/exec 5/80 轮：六 slot1 各 22 指令、零 mov 写、零 jmp、零重叠；差异为分配 0x40×5/0x344×1 与六个互异构造函数；卡面 H2 系空集机械标签，tail-jmp 机制证伪。\n"
"- B 卡 #1381 hy4flash-free/exec 17/80 轮：0x5d7590 472 指令、27 直接 call 目标、3 间接 call、6 入边；全局操作数引用 50=28 存储+1 RMW+18 读+3 比较；0x7ea5f4 INIClass vt、0x830a18 MPModesMD.ini、0x7eed20 DynamicVectorClass of MultiplayerGameMode ⇒ INI 解析 + 全局列表注册，非按传参对象 vptr 分派。\n"
"- 审计 #1382 deepseek/audit 无交付结果并在 10 分钟等待上限超时；主会话 audit_recalc_lead 41/41 PASS 逐项覆盖 A1-A5/B1-B5，卡面 H2/H1 措辞均按原始 TSV 订正。lead_followup 20/20、factory_ctor_followup 6/6。gamemd 73201cc0、insn 3677ef4c、symbols 4446f4f6。\n"
"- 门禁 exit 1、2 FAIL（C16 348/350、C16b 22 结构性递增），C19/C20 绿、FACT_INDEX V657 三路一致未回退；看板 255 行无需归档。证据 _r296/r296lead/EVIDENCE_R296.md。\n"
"- 下轮待办：静态本体继续——① 沿六个 mode 对象主 vtable 0x7ee184/0x7ee50c/0x7ee6fc/0x7ee814/0x7ee424 与 MPCooperative 大构造继续追字段语义；② 追 0x7c8e17 分配器与 0x7c8b3d 释放器界面对照；③ 次优先门禁 C16 两节自然真实行、C11 十二永不 FAIL id 现态复测；④ 台账 F24/F29 正文精度跨家族审计、F23/F35 grade 裁定。运行期对象身份/容器值留 win-main；禁止元审计待办。\n\n")

def main():
    assert not any(ord(c)>127 and c=='`' for c in common+ledger+lock+board)
    bc=bak(COMMON,'R14_COMMON'); bl=bak(LEDGER,'LEDGER'); bk=bak(LOCK,'LEAD_LOCK'); bb=bak(BOARD,'BOARD'); ba=bak(ARCH,'ARCHIVE')
    # board 255 lines => no archive; verify archive untouched
    assert ba==rd(ARCH)
    wr(COMMON,bc+common.encode('utf-8'),bc,1081)
    wr(LEDGER,bl+ledger.encode('utf-8'),bl,337)
    wr(LOCK,bk+lock.encode('utf-8'),bk,137)
    wr(BOARD,bb+board.encode('utf-8'),bb,0,len(bb.decode().splitlines())+len(board.splitlines()))
    assert len(rd(BOARD).decode().splitlines())<=300
    print('FOUR_ARTIFACTS_OK')

if __name__=='__main__': main()
