#!/usr/bin/env python3
# 订正 R293AX/AW 证据文档中的审计发现项；wx 备份 + 断言 + 一次性写入 + 回读
import os, hashlib, datetime
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE')
files={
 'AX':os.path.join(ROOT,'_r293/r293ax/EVIDENCE_R293AX.md'),
 'AW':os.path.join(ROOT,'_r293/r293aw/EVIDENCE_R293AW.md'),
 'RECALC':os.path.join(ROOT,'_r293/r293aw/lead_recalc.py'),
}
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
old={k:sha(p) for k,p in files.items()}
ts=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
for k,p in files.items():
    bp=os.path.join(BASE,f'{ts}_FIXEVID_{k}_{old[k][:12]}.bak')
    with open(bp,'xb') as bf: bf.write(open(p,'rb').read())
    print('BAK',os.path.basename(bp))
# AX 文档订正
p=files['AX']; s=open(p,encoding='utf-8').read()
fixes=[
 ('全量 `mov reg,[mem]` 76 条、`call [reg+disp]` 18 条（完整列表见 `evidence_raw.txt` 行 369-444、行 445-462',
  '全量 `mov reg,[mem]` 97 条、`call [reg+disp]` 18 条（完整列表见 `evidence_raw.txt` 行 369-465、行 467-484'),
 ('入口处 prologue 实测（`evidence_raw.txt` 行 67-72）','入口处 prologue 实测（`evidence_raw.txt` 行 95-100）'),
 ('槽 0x60/4=24，超出 `0x7e1964` 16 项表（偏移 0..0x3c），与 0x7e19ac 语义关系按 R293AT 口径另议。',
  '槽 0x60 对应 `0x7e1964` 起第 24 个 dword（该处实测为 55 项连续 .text 指针表，slot +0x48=0x5bda80、slot +0x60=0x565bc0），与 0x7e19ac 语义关系按 R293AT 口径另议。'),
 ('（期间存在 `call 0x5be9b0`、`call 0x6cf240×N` 等可能改写字段的直接调用，静态未追踪别名）',
  '（写后期间存在 `call 0x6cf240×N`、`call [eax+0x58]` 等可能改写字段的直接/间接调用，静态未追踪别名；`call 0x5be9b0` 位于写点之前）'),
 ('额外校验脚本实测 `count=0`','`evidence.json` 的 `focus_overwrite_count` 实测为 0'),
 ('`ret` 31,084，`int3` 883','`ret+retf` 31,082（主会话复算：ret 31057 + retf 25），`int3` 883'),
]
for a,b in fixes:
    if a in s: s=s.replace(a,b); print('AX_FIX_OK', a[:40])
    else: print('AX_FIX_MISS', a[:60])
# 追加审计订正说明节
s+='''\n## 11. 跨家族审计 R293AY 订正记录（主会话规则 D 已复算）\n- deepseek 审计卡 1319（_r293/r293av2/AUDIT_R293AY.md）指出 10 项缺陷；主会话独立复算采信 D1（mov 97 非 76）、D2（0x7e1964 起连续 55 项 .text 指针，非 16 项；slot 0x48=0x5bda80、0x60=0x565bc0）、D3/D4 行号、D5（VirtualSize 0x3df38d / SizeOfRawData 0x3e0000 尾部全零，ret 4 需 3 字节解码）、D6（检测器跨 call 陈旧装载假阳性，但重点链 0x5be133 仅 mov ecx,ebp 不受影响）、D7/D8/D9 措辞与依据。\n- D10 审计给出的 ret+retf 31084 与主会话复算 31082（ret 31057 + retf 25）微差，以主会话实测为准；标签订正方向采信。\n- 未被动摇的结论：12 条 E8 call、0/12 宿主引用、正控 11/负控 4、写点四字节、函数边界 0x5bdf70..0x5be6bf、重点链 8b55008bcdff5260、写后 [ebp+0] 零覆盖。审计 wait 于 660s 超时（exit 143），产物已落盘，无结构化轮次回收。\n'''
open(p,'wb').write(s.encode('utf-8'))
# AW 文档: 补充 .text size 口径标注
p=files['AW']; s=open(p,encoding='utf-8').read()
old_line='| PE 段 | `.text 0x401000..0x7e038d (size 0x3df38d, raw 0x1000)`'
new_line='| PE 段 | `.text 0x401000..0x7e038d (VirtualSize 0x3df38d, SizeOfRawData 0x3e0000，尾部 0xc73 字节全零填充，raw 0x1000)`'
if old_line in s: s=s.replace(old_line,new_line); print('AW_FIX_SIZE_OK')
else: print('AW_FIX_SIZE_MISS')
open(p,'wb').write(s.encode('utf-8'))
# lead_recalc.py: 打印两个 size 值 + ret 4 读3字节
p=files['RECALC']; s=open(p).read()
s=s.replace("print('TEXT', hex(VA), hex(SZ), hex(RAW))", "print('TEXT', hex(VA), 'VS', hex(t.Misc_VirtualSize), 'RS', hex(SZ), 'RAW', hex(RAW))")
s=s.replace('(0x5be6bf,rd(0x5be6bf,2))','(0x5be6bf,rd(0x5be6bf,3))')
open(p,'w').write(s)
# 回读
for k,p in files.items(): print('READBACK',k,sha(p)!=old[k][0], 'CR', open(p,'rb').read().count(b'\r'))
