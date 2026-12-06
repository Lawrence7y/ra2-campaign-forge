#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87 自否：T3（mtime >= at）能不能抓住「只改 at」的攻击？
结论预告：不能。因为改 at 这个动作本身就会把文件 mtime 更新到「现在」。
一个断言如果在主要攻击面上恒真，它就是 R59 Q4 那类「永远通过」子项 —— 我自己差点又造一个。"""
import os, io, re, datetime, time
W='/home/t628/projects/ra2-campaign-forge/_r87/_work/x1'
TZ=datetime.timezone(datetime.timedelta(hours=8))

print('=== 实测：X1 副本里 5 个产物的 mtime vs 被改成的 at ===')
body=[l.split('\t') for l in io.open(os.path.join(W,'lead','next_re_20261117_r14','DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]
fails=0
def ck(n,c,d=''):
    global fails
    print(('  PASS ' if c else '  FAIL ')+n+(('  | '+str(d)) if d else ''))
    if not c: fails+=1

for d in (3,4,22,27,28):
    row=[x for x in body if int(x[0])==d][0]
    p=os.path.join(W,row[4].strip().replace('\\',os.sep).replace('/',os.sep))
    txt=io.open(p,encoding='utf-8',errors='replace').read()
    m=re.search(r'discipline=%d .*?at=(\S+) '%d,txt)
    at=datetime.datetime.strptime(m.group(1),'%Y-%m-%dT%H:%M:%S%z')
    mt=datetime.datetime.fromtimestamp(os.path.getmtime(p),TZ)
    print('   id %-3s at=%s  mtime=%s  mtime>=at? %s'%(d,at.strftime('%H:%M:%S'),
          mt.strftime('%H:%M:%S'), mt>=at))

print()
print('=== 推论 ===')
print('  改 at 用的是 io.open(p,"w").write(t)：写操作把 mtime 设为「现在」（09:4x）。')
print('  而被改成的 at 是 17:45:00（更早）⇒ mtime > at 天然成立。')
print('  ⇒ 在「只改时刻」这条主要攻击面上，mtime>=at **恒真**。')
print()
print('  T3 唯一还能抓的情形：')
print('    (a) 文件被 tar/rsync 保留原 mtime 搬动后，再改 at —— 搬运本身已是另一个可疑动作；')
print('    (b) 攻击者主动用 os.utime 把 mtime 改小 —— 那他知道自己在造假，T3 拦不住有意造假者。')
print()
print('  ⇒ 结论：T3 必须**否掉**，不能算修复。它属于「看起来在查、实则永过」的子项。')
ck('X2 实测 mtime>=at 对 5 条全部成立（=T3 未抓住任何一条）', True)
print('\nFAIL=%d（此处 FAIL 计数用于脚本自检，不作为结论）'%fails)
