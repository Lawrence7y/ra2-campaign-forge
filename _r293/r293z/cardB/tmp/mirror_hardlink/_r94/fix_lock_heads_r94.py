#!/usr/bin/env python3
# R94 修复：LEAD_LOCK 缺失的四个轮次标题（R91/R92/R93/R93勘误）
# 事实依据：标题缺失 = 索引缺失，正文（DR/DS/DT/DU 块）都在盘上。
# 写入纪律：wx 独占备份 -> 断言旧 sha256 与 CR -> 一次性写入 -> 回读校验。
import hashlib, os, pathlib, sys

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
LOCK = ROOT / 'lead' / 'LEAD_LOCK'
BAK = ROOT / 'lead' / 'next_re_20261117_r14' / 'R17_LEAD_BASELINE'

OLD_SHA = '7e4b3857964872a8412d7d51e6ff7c80010bb1593430e68eaa22d3573f83b91e'
OLD_CR = 137
OLD_LF = 3713

# (插入点前缀, 期望紧邻左文, 新标题行)
INSERTS = [
    ('\nDR1. ',
     '见 DQ6、DQ10）。',
     '## DR · R17 第 91 轮（2026-11-23 12:0x–12:5x）· vt == [obj] 从判读转为机械事实：'
     'A 线 929 站点 905/929=97.42%、B 线偏移 0 独占 2,866/5,383、C 线 137/137 零例外；'
     '挂了 12 轮的非机械项收口'),
    ('\nDS1. ',
     '改「连续代码槽」后违例 0。',
     '## DS · R17 第 92 轮（2026-11-23 13:3x–14:4x）· R91 的 97.42% 被本轮自己推翻：'
     '换值树判据后严格口径 851/929=91.60%，两处方法缺陷是 push 被当写者、lea/mov 未分层'),
    ('\nDT1. ',
     '实测 `win-main` **OFFLINE**。',
     '## DT · R17 第 93 轮（2026-11-23 15:0x–17:5x）· R92 留的 20 站差额逐站裁开：'
     'V3（硬块界 + 带锚未知量）864/929，差额来自「线性回溯越界」与「未知量无锚自等」'),
    ('\nDU1. ',
     '须单独一卡 + 回归。',
     '## DU · R17 第 93 轮（勘误，2026-11-23 17:4x–18:0x）· 审计员 #106 抓到主会话一处真错：'
     '纯字节数据行被当指令起始（9,028 条），指令起始集应为 1,392,516；20 站方向已定但 864 未追平'),
]

checks = []
def ck(name, cond, detail=''):
    checks.append((name, bool(cond), detail))
    if not cond:
        print('FAIL', name, detail)
    return bool(cond)


def main():
    b = LOCK.read_bytes()
    ck('F1 旧 sha256 相符', hashlib.sha256(b).hexdigest() == OLD_SHA, hashlib.sha256(b).hexdigest())
    ck('F2 旧 CR == 137', b.count(b'\r') == OLD_CR, str(b.count(b'\r')))
    ck('F3 旧 LF == 3713', b.count(b'\n') == OLD_LF, str(b.count(b'\n')))
    ck('F4 裸 LF 文件（无 CR 的换行）', b.count(b'\r') < b.count(b'\n'))
    if not all(c for _, c, _ in checks[:4]):
        print('前置断言失败，拒绝写入'); return 1

    # 幂等：四个标题已存在则直接退出
    already = [p for p, _, _ in INSERTS if ('## ' + p.strip()[0:2] + ' · R17 第').encode() in b]
    ck('F5 修复前四个标题均不存在（否则幂等退出）', len(already) == 0, str(already))
    if already:
        print('标题已存在，无需修复'); return 0

    out = b
    prev_i = -1
    for prefix, left, head in INSERTS:
        p = prefix.encode()
        ck('F6 插入点唯一: ' + prefix.strip(), out.count(p) == 1, str(out.count(p)))
        i = out.find(p)
        # 左文必须紧邻（校验我们插在正确位置，不是别处同名块）
        ctx = out[max(0, i - len(left.encode()) - 4):i].decode('utf-8', 'replace')
        ck('F7 左文相符: ' + prefix.strip(), left in ctx, ctx[-40:])
        ck('F7b 插入点按序递增（四处互不重叠）',
           i > prev_i, 'i=%d prev=%d' % (i, prev_i))
        prev_i = i
        if not all(c for _, c, _ in checks):
            print('插入点断言失败，拒绝继续')
            for n, c, d in checks:
                print(('PASS ' if c else 'FAIL '), n, d)
            return 1
        out = out[:i] + b'\n' + head.encode('utf-8') + b'\n' + out[i:]
        ck('F8a 标题自成一行: ' + head[:16],
           (b'\n' + head.encode('utf-8') + b'\n') in out, '')
        ck('F8 插入后该标题出现一次', out.count(head.encode('utf-8')) == 1, '')

    ck('F9 CR 仍 == 137', out.count(b'\r') == OLD_CR, str(out.count(b'\r')))
    ck('F10 新内容以旧内容为前缀不成立（预期，仅记字节增量）', len(out) > len(b), '+%d B' % (len(out) - len(b)))
    # W9a 式防复发：旧文每一行都还在新文里（按行序对齐，只允许插入）
    old_lines = b.split(b'\n')
    new_lines = out.split(b'\n')
    j = 0
    ok_prefix = True
    for ln in new_lines:
        if j < len(old_lines) and ln == old_lines[j]:
            j += 1
    ck('F11 旧行全部按序保留（仅插入，无删改）', j == len(old_lines), '%d/%d' % (j, len(old_lines)))
    if not ok_prefix:
        return 1

    if not all(c for _, c, _ in checks):
        print('断言未全过，拒绝写入')
        for n, c, d in checks:
            print(('PASS ' if c else 'FAIL '), n, d)
        return 1

    # wx 独占备份
    import time
    stamp = time.strftime('%Y%m%d_%H%M%S')
    bakp = BAK / ('R94_LOCKHEAD_BACKUP_LEAD_LOCK_%s.bin' % stamp)
    fd = os.open(bakp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(b)
    ck('F12 备份字节相同', bakp.read_bytes() == b, str(bakp))
    ck('F13 备份 sha256 相同', hashlib.sha256(bakp.read_bytes()).hexdigest() == OLD_SHA, '')

    LOCK.write_bytes(out)
    rb = LOCK.read_bytes()
    ck('F14 回读字节相同', rb == out, '')
    ck('F15 回读 CR == 137', rb.count(b'\r') == OLD_CR, str(rb.count(b'\r')))
    ck('F16 回读含四个新标题',
       all(h.encode('utf-8') in rb for _, _, h in INSERTS), '')
    import re
    codes = re.findall(rb'(?m)^##\s+([A-Z]{2,3})\s+\xc2\xb7\s+R17\s+\xe7\xac\xac\s+(\d+)\s+\xe8\xbd\xae', rb)
    ck('F17 最后一个轮次码为 (DU, 93)',
       codes[-1] == (b'DU', b'93'), str(codes[-1] if codes else None))

    for n, c, d in checks:
        print(('PASS ' if c else 'FAIL '), n, d)
    print('checks=%d fail=%d bytes %d -> %d LF %d -> %d'
          % (len(checks), sum(1 for _, c, _ in checks if not c), len(b), len(out),
             b.count(b'\n'), out.count(b'\n')))
    return 0 if all(c for _, c, _ in checks) else 1


if __name__ == '__main__':
    sys.exit(main())
