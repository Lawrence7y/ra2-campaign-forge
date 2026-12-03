#!/usr/bin/env python3
# R293AW/AX 四件套写入：看板归档 + wx 备份 + sha/CR 断言 + 一次性写入 + 回读校验
import os, hashlib, datetime
ROOT='/home/t628/projects/ra2-campaign-forge'
LEAD=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE')
TAG='R293AWAX'
files={
 'R14':os.path.join(LEAD,'R14_COMMON.md'),
 'LED':os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md'),
 'LOCK':os.path.join(ROOT,'lead','LEAD_LOCK'),
 'BOARD':os.path.join(LEAD,'STATUS_BOARD.md'),
 'ARCHIVE':os.path.join(LEAD,'BOARD_ARCHIVE.md'),
}
def sha(p):
    with open(p,'rb') as f: return hashlib.sha256(f.read()).hexdigest()
def cr(p):
    with open(p,'rb') as f: return f.read().count(b'\r')
old={k:(sha(p),cr(p)) for k,p in files.items()}
print('OLD', {k:(v[0][:12],v[1]) for k,v in old.items()})
assert old['R14'][1]==1081 and old['LED'][1]==337 and old['LOCK'][1]==137 and old['BOARD'][1]==0 and old['ARCHIVE'][1]==2952, 'CR base mismatch'
with open(files['BOARD'],'rb') as f: blines=f.readlines()
assert len(blines)==264, f'board lines {len(blines)}'
hdr=[i for i,l in enumerate(blines) if l.startswith(b'## ')]
cut=hdr[2]
arch_block=b''.join(blines[:cut]); new_board=b''.join(blines[cut:])
print('ARCHIVE_BLOCK_LINES',cut,'NEW_BOARD_LINES',new_board.count(b'\n'))
ts=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
for k,p in files.items():
    bp=os.path.join(BASE, f'{ts}_{TAG}_{k}_{old[k][0][:12]}.bak')
    with open(bp,'xb') as bf: bf.write(open(p,'rb').read())
    assert sha(bp)==old[k][0]
    print('BAK',os.path.basename(bp),'OK')
r14_add='''\n\n## 2.421 · R293AW/AX 0x5bda80 宿主溯源与 0x5be0ad 写后槽读取链\n- 0x5bda80 的 12 条 E8 rel32 直接 call 宿主窗口（最近 ret/int3 保守边界）内对九表族 0x7e1950..0x7e19b0 与负控 0x7e2000..0x7e2060 的指令引用均 0/12（审计三套窗口与 ±0x5000 半径加固一致）；全段正控 11/负控 4，差值 7 证明扫描器有效。同值巧合维持，不证明运行期槽读取。\n- 0x5be0ad 写 [ebp]=0x7e1964（this+0 双 vptr，伴 [ebp+0x5518]=0x7e195c），函数边界 0x5bdf70..0x5be6bf（VirtualSize 内 sub esp,0x30 → ret 4，长度 0x74f，无中途 ret/int3）；写后未覆盖 [ebp]，同函数内 0x5be128 mov eax,[ebp] → call [eax+0x58]、0x5be130 mov edx,[ebp] → 0x5be135 call [edx+0x60]、0x5be138 mov eax,[ebp] → 0x5be150 call [eax+0x70] 三条槽读取候选链；机器码 8b55008bcdff5260 逐字实测，重点链 0x5be133 仅 mov ecx,ebp 无 call。静态不能证明运行期 edx==0x7e1964，维持 UNDETERMINED。\n- 跨家族审计 R293AY（task 1319，audit 产物落盘但 wait 660s 超时 exit 143）：主会话规则 D 复算采信 D1（mov 97 非 76）、D2（0x7e1964 起 55 项连续 .text 指针表，slot 0x48=0x5bda80、0x60=0x565bc0，删除「16 项表」错误说法）、D5（.text VS 0x3df38d / RS 0x3e0000 尾部全零、ret 4 需 3 字节）、D6（检测器跨 call 陈旧装载假阳性但不影响重点链）、D10（ret+retf 主会话 31057+25=31082）。证据文档已订正。\n- 子代理：free 1317 实跑18轮、1318 实跑20轮（申请80轮，无 OVERTIME）；规则 D 主会话独立复算 12 call/0-12 引用/4 写点/边界字节/链字节/函数尾/审计缺陷全 CONFIRMED，无孤儿。证据 _r293/r293aw/EVIDENCE_R293AW.md、_r293/r293ax/EVIDENCE_R293AX.md、_r293/r293aw/lead_recalc.txt、_r293/r293av2/AUDIT_R293AY.md。\n'''.encode('utf-8')
led_add='''\n\n## §1474 · R293AW/AX 宿主溯源与写后槽读取链独立证据\n- 12 条 E8 rel32 call 0x5bda80 宿主窗口（ret/int3 边界）对九表族与负控引用 0/12，三套窗口 + ±0x5000 半径加固一致；全段正控 11/负控 4。全段正控 11 条集中于 0x40d010/0x40d030/0x40d050 fld [0x7e1950]、0x40d1b2/0x40d1bc/0x40d295/0x40d29b/0x5bda4a/0x5bda68/0x5be0ad/0x5be0b4 写 0x7e1964/0x7e195c，与 12 宿主不相交；同值巧合维持。\n- 0x5be0ad 写 [ebp]=0x7e1964 属 this+0 双 vptr 初始化（非全局 0x87f7e8 写），函数 0x5bdf70..0x5be6bf 内写后 0x83 字节存在 mov edx,[ebp] → call [edx+0x60] 槽读取候选链，机器码 8b55008bcdff5260。0x7e1964 起实测 55 项连续 .text 指针表（slot 0x48=0x5bda80、slot 0x60=0x565bc0），非「16 项表」；静态链成立但运行期 vptr 值不可证，UNDETERMINED。free 1317/1318、audit 1319（产物落盘、wait 超时）、规则 D 主会话复算全 CONFIRMED。证据 _r293/r293aw/EVIDENCE_R293AW.md、_r293/r293ax/EVIDENCE_R293AX.md。\n'''.encode('utf-8')
lock_add='''\nTR · R293AW/AX 收口. 0x5bda80 的 12 条 E8 call 宿主窗口对九表族及负控引用 0/12（三套窗口+半径加固），全段正控 11/负控 4，同值巧合维持，不证运行期槽读取。0x5be0ad 写 [ebp]=0x7e1964 属 this+0 双 vptr（非全局），函数 0x5bdf70..0x5be6bf（ret 4）内写后 0x5be130 mov edx,[ebp] → 0x5be135 call [edx+0x60]（8b55008bcdff5260）等三条槽读取候选链；0x7e1964 起 55 项 .text 指针表（非16项），slot 0x60=0x565bc0；静态链成立但运行期值不可证，UNDETERMINED。free 1317实跑18轮、1318实跑20轮（申请80轮，无OVERTIME），audit 1319产物落盘但wait 660s超时exit143，规则D主会话复算含审计D1/D2/D5/D6/D10全 CONFIRMED，无孤儿。运行期触发/对象类型须 win-main，F23/F35/F24/F29 禁止预估。证据 _r293/r293aw/EVIDENCE_R293AW.md、_r293/r293ax/EVIDENCE_R293AX.md、_r293/r293av2/AUDIT_R293AY.md。\n'''.encode('utf-8')
board_add='''## R293AW · 0x5bda80 宿主溯源与 0x5be0ad 写后槽读取链\n- 取证：12 条 E8 rel32 call 0x5bda80 宿主窗口（ret/int3 边界）对九表族与负控引用均 0/12（三套窗口+半径加固）；全段正控 11/负控 4；同值巧合维持。\n- 取证：0x5be0ad 写 [ebp]=0x7e1964（this+0 双 vptr，非全局），函数 0x5bdf70..0x5be6bf（ret 4，0x74f 字节）写后 0x83 字节处 mov edx,[ebp] → call [edx+0x60]（8b55008bcdff5260）等三条槽读取候选链；0x7e1964 起 55 项 .text 指针表（非16项），静态链成立但运行期值不可证，UNDETERMINED。\n- 子代理：free 1317实跑18轮、1318实跑20轮（申请80轮，无OVERTIME）；audit 1319产物落盘但wait 660s超时exit143，主会话规则D复算含审计D1/D2/D5/D6/D10订正全 CONFIRMED，无孤儿。开局看板264行先归档最早2段至BOARD_ARCHIVE。\n- 写入：四件套 2.421/§1474/TR/R293AW，wx 备份+sha/CR 断言+回读全过。证据 _r293/r293aw/EVIDENCE_R293AW.md、_r293/r293ax/EVIDENCE_R293AX.md、_r293/r293av2/AUDIT_R293AY.md。\n'''.encode('utf-8')
for k,p in files.items():
    with open(p,'rb') as f: cur=f.read()
    if k=='BOARD': nxt=new_board+board_add
    elif k=='ARCHIVE': nxt=cur+arch_block
    elif k=='R14': nxt=cur+r14_add
    elif k=='LED': nxt=cur+led_add
    else: nxt=cur+lock_add
    with open(p,'wb') as f: f.write(nxt)
chk={
 'R14':(sha(files['R14'])!=old['R14'][0], cr(files['R14'])==1081, b'## 2.421' in open(files['R14'],'rb').read()),
 'LED':(sha(files['LED'])!=old['LED'][0], cr(files['LED'])==337, b'1474' in open(files['LED'],'rb').read()),
 'LOCK':(sha(files['LOCK'])!=old['LOCK'][0], cr(files['LOCK'])==137, b'R293AW/AX' in open(files['LOCK'],'rb').read()),
 'BOARD':(sha(files['BOARD'])!=old['BOARD'][0], cr(files['BOARD'])==0, open(files['BOARD'],'rb').read().count(b'\n')<=300),
 'ARCHIVE':(sha(files['ARCHIVE'])!=old['ARCHIVE'][0], cr(files['ARCHIVE'])==2952, True),
}
print('CHECK',chk)
assert all(all(v) for v in chk.values()), 'readback fail'
print('BOARD_LINES_FINAL',open(files['BOARD'],'rb').read().count(b'\n'))
print('ALL_OK')
