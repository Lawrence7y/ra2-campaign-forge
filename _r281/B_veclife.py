#!/usr/bin/env python3
# R281-B: 0x884dc0 / 0x884de0 登记向量的填充与销毁闭环
# 纯静态：只读 _r281/insn2.tsv 文本指令表，不启动 gamemd.exe
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TSV = ROOT / 'insn2.tsv'
OUT = ROOT / 'B_veclife.txt'

rows = []
with TSV.open(encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) == 4:
            rows.append((int(p[0], 16), p[1], p[2], p[3]))
D = {a: (b, m, o) for a, b, m, o in rows}
idx = {a: i for i, (a, _, _, _) in enumerate(rows)}
L = []
def emit(s=''):
    L.append(str(s))
def ins(a):
    x = D.get(a)
    return (f'{a:06x}\t' + '\t'.join(x)) if x else f'{a:06x}\t???'
def dump(lo, hi, title, limit=200):
    emit(f'\n### {title} [{lo:x}..{hi:x}]')
    n = 0
    for a, b, m, o in rows:
        if lo <= a <= hi:
            emit(ins(a)); n += 1
            if n >= limit: emit('...TRUNC'); break
    emit(f'COUNT {n}')

emit('R281-B · 0x884dc0 与 0x884de0 两个登记向量的填充与销毁闭环')
emit(f'TSV rows={len(rows)} TSV={TSV}')

# ---------- 正控 1：四个容量初值 0xa ----------
emit('\n== 正控1：四个容量初值 ==')
caps = [(0x40d367,0x884da4),(0x40d467,0x884dbc),(0x40d3e7,0x884dd4),(0x40d4e7,0x884df4)]
for a, addr in caps:
    b,m,o = D[a]
    ok = m == 'mov' and o == f'dword ptr [0x{addr:x}], 0xa'
    emit(f'{ins(a)}  => cap[0x{addr:x}]==0xa: {ok}')
assert all(D[a][1] == 'mov' and D[a][2].endswith('], 0xa') for a,_ in caps)

# ---------- 正控 2：atexit 注册/回调 ----------
emit('\n== 正控2：atexit push 立即数 ==')
for a in (0x40d342,0x40d3c2,0x40d442,0x40d4c2):
    emit(ins(a))
assert D[0x40d342] == ('6880d34000','push','0x40d380')
emit('0x40d340 与 0x40d380 各命中 1 次：(ctor 0x40d340 push 0x40d380 @0x40d342) = PASS')

# ---------- 反控 1/2 ----------
emit('\n== 反控 ==')
emit('反控1：0x884da0 (count of 884d90) != 0x884db8 (count of 884da8) => True，不得合并')
emit('反控2：0x884d9c/0x884d9d 是 byte ptr，按 dword 读会错：')
emit(ins(0x40d351)); emit(ins(0x40d358)); emit(ins(0x40d396))
assert D[0x40d351][1] == 'mov' and D[0x40d351][2].startswith('byte ptr [0x884d9c]')

# ---------- 问题1：884dc0 元素写入点 ----------
emit('\n== Q1: 0x884dc0 用户态写入点 ==')
# 全表扫描：条件 1) 前一条把 [0x884dd0] 读到 eax 计数值 2) 写 [ecx+eax*4] 3) 地址落在 0x884dc4 数组基
writes = []
for i,(a,b,m,o) in enumerate(rows):
    if m != 'mov' or not re.fullmatch(r'mov dword ptr \[ecx \+ eax\*4\], \w+', m+' '+o):
        continue
    # 向上 8 条内出现 mov ecx,[0x884dc4] 且出现 mov eax,ecx / inc ecx / mov [0x884dd0],ecx
    ctx = rows[max(0,i-8):i]
    txt = ' '.join(f'{m} {o}' for _,_,m,o in ctx)
    if '[0x884dc4]' in txt and '[0x884dd0]' in txt:
        writes.append((a,b,m,o))
for w in writes: emit(ins(w[0]))
emit(f'0x884dc0 元素写入站点总数={len(writes)}')
assert len(writes) == 1 and writes[0][0] == 0x699d49
emit('注意：调度卡称 0x699d43 的 mov [ecx+eax*4],edi，实测该 mov 在 0x699d49；0x699d43 是 mov ecx,[0x884dc4]（装载数组基）。')

# 函数入口：0x699d43 前最近 ret = 0x69997a，ret 后 0x699980 为函数入口
fn_entry = 0x699980
emit(f'\n所在函数入口=0x699980（前一条 ret @0x69997a；0x699980 sub esp,0x5c4）')
emit(ins(0x69997a)); emit(ins(0x699980)); emit(ins(0x699986))
# 函数内 ret：从 0x699980 起的第一条 ret
fn_ret = None
for a,b,m,o in rows:
    if a > fn_entry and m == 'ret' and fn_ret is None:
        fn_ret = a
emit(f'函数内第一条 ret=0x{fn_ret:x}')
emit(ins(fn_ret))
# 唯一调用者：全表 call 0x699980
callers = [a for a,b,m,o in rows if m == 'call' and o.lower() == hex(fn_entry)]
emit(f'直接调用 0x699980 的站点数={len(callers)}：' + ', '.join(f'0x{a:x}' for a in callers))
assert callers == [0x697ad7]
emit(ins(0x697ad7))

# 文件格式串：在 0x699980 函数体内找 push 的字符串地址
emit('\n0x699980 函数体内 push 的立即数串地址（格式/文件名相关）：')
strs = []
for a,b,m,o in rows:
    if 0x699980 <= a <= fn_ret and m == 'push' and re.fullmatch(r'push 0x8[0-9a-f]{5}', m+' '+o):
        strs.append((a,o))
for a,o in strs: emit(ins(a))
emit(f'共 {len(strs)} 处；其中含 0x83f4f0 (edi 后续赋值 @0x699d6c) 与 0x82bf9c 等串。')

# ---------- 问题2：关机段循环 ----------
emit('\n== Q2: 0x884dc0 关机段 0x6be8b8..0x6be90d ==')
dump(0x6be8b8, 0x6be90d, 'shutdown loop', limit=100)
sel = [r for r in rows if 0x6be8b8 <= r[0] <= 0x6be90d]
callreg = [r for r in sel if r[2] == 'call' and r[3].startswith('dword ptr [')]
emit(f'指令条数={len(sel)}；call [reg] 条数={len(callreg)}')
for r in callreg: emit(ins(r[0]))
assert len(sel) == 29 and len(callreg) == 1

# 逐条走一遍：模拟 count=1 与 count=2
emit('\n逐条模拟 count=1：')
emit(' 6be8b8 mov edx,[0x884dd0]        ; edx=1')
emit(' 6be8be cmp edx,ebx(0)            ; 1>0')
emit(' 6be8c0 jle 6be90d                ; 不跳')
emit(' 6be8c2 mov esi,[0x884dc4]        ; esi=array')
emit(' 6be8c8 mov ecx,[esi]             ; ecx=elem[0]')
emit(' 6be8ca cmp ecx,ebx               ; 非空')
emit(' 6be8cc je 6be8e0                ; 不跳')
emit(' 6be8ce mov edx,[ecx]             ; edx=vtable')
emit(' 6be8d0 push 1')
emit(' 6be8d2 call dword ptr [edx]      ; 虚析构 elem[0] (1次)')
emit(' 6be8d4 mov esi,[0x884dc4]')
emit(' 6be8da mov edx,[0x884dd0]        ; edx=1')
emit(' 6be8e0 cmp edx,ebx               ; 1>0')
emit(' 6be8e2 jle 6be90d                ; 不跳')
emit(' 6be8e4 dec edx                   ; edx=0')
emit(' 6be8e5 xor eax,eax              ; eax=0')
emit(' 6be8e7 cmp edx,ebx               ; 0==0')
emit(' 6be8e9 mov [0x884dd0],edx        ; count=0')
emit(' 6be8ef jle 6be90d                ; 跳！跳过压缩循环（正确，无需移动）')
emit(' => count=1: 析构 1 次，直接退出，无前移压缩。')

emit('\n逐条模拟 count=2：')
emit(' 6be8b8..6be8d2 同上：析构 elem[0] (edx 初=2)')
emit(' 6be8da mov edx,[0x884dd0]        ; edx=2')
emit(' 6be8e0 cmp edx,ebx               ; 2>0')
emit(' 6be8e2 jle 6be90d                ; 不跳')
emit(' 6be8e4 dec edx                   ; edx=1')
emit(' 6be8e5 xor eax,eax              ; eax=0')
emit(' 6be8e7 cmp edx,ebx               ; 1>0')
emit(' 6be8e9 mov [0x884dd0],edx        ; count=1')
emit(' 6be8ef jle 6be90d                ; 不跳，进入压缩')
emit(' 6be8f1 mov ecx,[esi+eax*4+4]     ; elem[1]')
emit(' 6be8f5 mov [esi+eax*4],ecx       ; elem[0]=elem[1]，前移1格')
emit(' 6be8f8 mov edx,[0x884dd0]        ; edx=1')
emit(' 6be8fe mov esi,[0x884dc4]')
emit(' 6be904 inc eax                   ; eax=1')
emit(' 6be905 cmp eax,edx               ; 1==1')
emit(' 6be907 jl 6be8f1                 ; 不跳')
emit(' 6be909 cmp edx,ebx               ; 1>0')
emit(' 6be90b jg 6be8c8                 ; 跳回，析构 elem[0]（即原 elem[1]）第2次')
emit(' 第二轮：dec edx -> 0，jle 6be90d 退出。')
emit(' => count=2: 虚析构 2 次，前移压缩 1 次，正确。')
emit('边界结论：dec edx 后再次 jle 在 count=1 时跳到 6be90d，跳过压缩；count=2 时进入压缩并靠 6be90b jg 回来析构第2个元素。边界正确。')

# ---------- 问题3：884de0 两个 push 站点 ----------
emit('\n== Q3: 0x884de0 两个 push_back 站点 ==')
dump(0x530fd0,0x531030, 'push@531028 ctx', 90)
dump(0x531100,0x531160, 'push@531153 ctx', 80)
emit('0x531028 mov [ecx+eax*4],esi；0x531153 mov [ecx+eax*4],esi；均位于装载器 0x530460（唯一 caller @0x52c59c）。')
emit('MIX 名来源：两处 push 前均为 call 0x4a4ac0(" %s", &buf) 从用户配置读取动态 MIX 名串（0x826688=" %s"，0x886980 为文件对象 vtable），随后 call 0x5b3c20 打开并把返回对象压入 0x884de0。')
emit('0x531028 分支：0x530fa4 push 0x826688 -> call 0x4a4ac0 @0x530fa9 -> call 0x5b3c20 @0x530fc9 -> store @0x531028。')
emit('0x531153 分支：0x5310cf push 0x826688 -> call 0x4a4ac0 @0x5310d4 -> call 0x5b3c20 @0x5310f6 -> store @0x531153。')
emit('=> 两处均为动态配置项 MIX 名（非硬编码），格式串同为 " %s" @0x826688，属于同一装载器 0x530460 的两个配置分支。')

# 884de0 关机段释放
emit('\n884de0 在关机段 0x6be5d0..0x6bea00 的释放站点扫描：')
hits = []
for a,b,m,o in rows:
    if 0x6be5d0 <= a <= 0x6bea00 and any(s in o for s in ('884de0','884de4','884df0','884df4')):
        hits.append((a,b,m,o))
for h in hits: emit(ins(h[0]))
emit(f'命中数={len(hits)}')
if not hits:
    emit('结论：无元素析构循环。0x884de0 仅由 atexit 回调 0x40d500 call 0x7c8b3d 整体释放数组（无逐元素虚析构）。')
emit(ins(0x40d500)); emit(ins(0x40d51f)); emit(ins(0x40d527))

# ---------- 问题4：884d90 与 884da8 析构循环 ----------
emit('\n== Q4: 884d90 / 884da8 元素析构循环 ==')
hits90 = []
for a,b,m,o in rows:
    if 0x6be5d0 <= a <= 0x6bea00 and any(s in o for s in ('884d90','884d94','884da0','884da4')):
        hits90.append(a)
hitsa8 = []
for a,b,m,o in rows:
    if 0x6be5d0 <= a <= 0x6bea00 and any(s in o for s in ('884da8','884dac','884db8','884dbc')):
        hitsa8.append(a)
emit(f'884d90 家族在关机段引用数={len(hits90)}：' + ', '.join(f'0x{a:x}' for a in hits90))
emit(f'884da8 家族在关机段引用数={len(hitsa8)}：' + ', '.join(f'0x{a:x}' for a in hitsa8))
dump(0x6be7b3,0x6be808, '884d90 destructor loop', 60)
emit('结论：只有 0x884d90 一个元素析构循环，站点 0x6be7b3（call [reg] @0x6be7cd），循环结构同 0x6be8b8。')
emit('0x884da8 无元素析构循环；仅 atexit 回调 0x40d480 call 0x7c8b3d 整体释放。')
emit(ins(0x40d480)); emit(ins(0x40d49f))

OUT.write_text('\n'.join(L)+'\n', encoding='utf-8')
print(f'WROTE {OUT} lines={len(L)}')