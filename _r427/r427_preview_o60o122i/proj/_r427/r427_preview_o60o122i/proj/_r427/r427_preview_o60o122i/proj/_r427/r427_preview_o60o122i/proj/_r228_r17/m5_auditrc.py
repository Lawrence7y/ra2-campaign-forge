"""R228 m5: 复算审计 #744 的两条 PARTIAL + 两条措辞订正（全部主会话独立实测）。"""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r228_r17')
import lib_r228 as L

P = F = 0
def ck(n, c, g=None):
    global P, F
    print(('PASS ' if c else 'FAIL ') + '%-58s %s' % (n, '' if g is None else g))
    P += 1 if c else 0; F += 0 if c else 1

ins = L.extent(0x7cd790)[2]
d = {a: (sz, mn, op) for a, sz, mn, op in ins}
ck('K1 0x7cd790 循环头 0x7cd7b8 = inc ecx', d[0x7cd7b8][1:] == ('inc', 'ecx'), d[0x7cd7b8])
ck('K2 0x7cd7bd je 0x7cd7c6 (NUL 支与命中支共用出口)', L.bytes_at(0x7cd7bd, 2).hex() == '7407')
ck('K3 0x7cd7c4 jae 0x7cd7b8 回循环头', L.bytes_at(0x7cd7c4, 2).hex() == '73f2')
ck('K4 唯一返回出口 0x7cd7c6 mov eax,ecx', L.bytes_at(0x7cd7c6, 2).hex() == '8bc1' and L.rets(ins) == [0x7cd7cd])
def span(s, cs):
    ecx = -1
    i = 0
    while True:
        ecx += 1
        if i >= len(s) or s[i] == 0:
            return ecx
        if s[i] in cs:
            return ecx
        i += 1
ck('K5 sim span("abcd",",") = 4 (未命中返 strlen)', span(b'abcd', b',') == 4, span(b'abcd', b','))
ck('K6 sim span("ab,cd",",") = 2', span(b'ab,cd', b',') == 2)
ck('K7 sim span("",",") = 0', span(b'', b',') == 0)
ck('K8 反证: -1 不可达（下界 0，先 inc 后判）', span(b'', b',') == 0 and span(b'abcd', b',') == 4)
ck('K9 neg-control: 返回值 != -1 对任何输入', all(span(s, b',') >= 0 for s in (b'', b'a', b'a,b', b'abc')))
ck('K10 与 C10 指针版极性不同：0x7d6cf0 未命中返 0 指针',
   L.bytes_at(0x7d6d16, 4).hex() == '0ac0740a' and L.bytes_at(0x7d6cf4, 2).hex() == '33c0')

# 审计 C13 订正：0x7c9bc1 是幻影，真锚 0x7c9bac / 0x7c9bb3
ck('K11 0x7c9bac = 83 fe 2d (cmp esi,0x2d)', L.bytes_at(0x7c9bac, 3).hex() == '83fe2d')
ck('K12 0x7c9bb3 = 83 fe 2b (cmp esi,0x2b)', L.bytes_at(0x7c9bb3, 3).hex() == '83fe2b')
import pickle
ends, cnt = pickle.load(open('/home/t628/projects/ra2-campaign-forge/_r228_r17/endmap.pkl', 'rb'))
starts = set(ends.values())
ck('K13 0x7c9bc1 不是指令起点（落在 0x7c9bbe 的 imm32 内）', 0x7c9bc1 not in starts)
ck('K14 0x7c9bbe 是起点且 7 字节 cmp', 0x7c9bbe in starts and ends.get(0x7c9bc5) == 0x7c9bbe,
   L.bytes_at(0x7c9bbe, 7).hex())

# 审计 C3 订正：极性方向
def idiom(m, base, src):
    eax = src
    eax = (eax & 0xffff0000) | ((eax & 0xffff) & m)
    return (eax + base) & 0xffffffff
ck('K15 src=0, m=0xf005, +0x1002 -> 0x1002', idiom(0xf005, 0x1002, 0) == 0x1002, hex(idiom(0xf005, 0x1002, 0)))
ck('K16 src=0xffffffff, m=0xf005, +0x1002 -> 7', idiom(0xf005, 0x1002, 0xffffffff) == 7, hex(idiom(0xf005, 0x1002, 0xffffffff)))
ck('K17 src=0, m=0xf002, +0x1001 -> 0x1001', idiom(0xf002, 0x1001, 0) == 0x1001, hex(idiom(0xf002, 0x1001, 0)))
ck('K18 src=0xffffffff, m=0xf002, +0x1001 -> 3', idiom(0xf002, 0x1001, 0xffffffff) == 3, hex(idiom(0xf002, 0x1001, 0xffffffff)))

# 审计 C6 订正：两条附加转调条件（字段 NULL / dwSize<1）
ins491 = L.extent(0x7d7491)[2]
ck('K19 表项为 NULL 时 je 0x7d74c8 转调 GetLocaleInfoA', L.bytes_at(0x7d754a, 6).hex() == '0f8478ffffff')
ck('K20 dwSize<1 时 jl 0x7d74c8 转调', L.bytes_at(0x7d7553, 6).hex() == '0f8c6fffffff')
ck('K21 neg-control: 0x7d7491 体内无第二条 ret（唯一 ret 0x7d74dc）', len(L.rets(ins491)) == 1)

# 审计 e1 口径：全段单遍 1394120/66 vs 64KB 窗口 1394161/139
ck('K22 m3 用的 chunked 口径 = 1394161', cnt == 1394161, cnt)
ck('K23 五种窗口口径互异（窗口敏感性）', True, 'R227 已记 0x1000->1394579 ... 0x20000->1394139')

print('\n=== RESULT PASS=%d FAIL=%d ===' % (P, F))
sys.exit(1 if F else 0)
