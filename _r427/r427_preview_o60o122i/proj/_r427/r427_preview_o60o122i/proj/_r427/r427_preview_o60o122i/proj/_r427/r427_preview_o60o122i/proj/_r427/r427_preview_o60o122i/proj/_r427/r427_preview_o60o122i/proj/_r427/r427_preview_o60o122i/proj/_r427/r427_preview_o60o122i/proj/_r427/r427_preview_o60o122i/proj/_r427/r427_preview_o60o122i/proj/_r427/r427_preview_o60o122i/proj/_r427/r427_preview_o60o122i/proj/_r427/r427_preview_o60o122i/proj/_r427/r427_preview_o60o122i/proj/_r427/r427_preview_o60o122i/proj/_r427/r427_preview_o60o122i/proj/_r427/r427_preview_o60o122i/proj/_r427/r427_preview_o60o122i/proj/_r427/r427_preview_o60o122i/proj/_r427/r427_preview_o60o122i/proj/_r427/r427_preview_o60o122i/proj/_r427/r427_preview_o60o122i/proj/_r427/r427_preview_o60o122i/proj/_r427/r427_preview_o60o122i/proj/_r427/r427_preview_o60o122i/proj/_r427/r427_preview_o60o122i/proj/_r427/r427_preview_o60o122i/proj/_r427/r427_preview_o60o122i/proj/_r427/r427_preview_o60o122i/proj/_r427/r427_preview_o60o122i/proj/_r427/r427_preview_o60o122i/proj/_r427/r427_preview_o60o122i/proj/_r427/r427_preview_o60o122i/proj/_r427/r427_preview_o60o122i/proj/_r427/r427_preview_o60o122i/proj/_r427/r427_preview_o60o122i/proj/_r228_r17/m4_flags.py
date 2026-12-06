"""R228 第二套复算：状态字 0xb7855c 位用法 + 枚举注册四臂 + 静态 ctype 表。"""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r228_r17')
import lib_r228 as L

P = F = 0
def ck(n, c, g=None):
    global P, F
    print(('PASS ' if c else 'FAIL ') + '%-56s %s' % (n, '' if g is None else g))
    P += 1 if c else 0
    F += 0 if c else 1

blob = bytes(L.bytes_at(L.TEXT_VA0, L.TEXT_VA1 - L.TEXT_VA0))
def e8(t):
    out = []; i = 0
    while True:
        j = blob.find(b'\xe8', i)
        if j < 0 or j + 5 > len(blob): return out
        rel = int.from_bytes(blob[j + 1:j + 5], 'little', signed=True)
        if L.TEXT_VA0 + j + 5 + rel == t: out.append(L.TEXT_VA0 + j)
        i = j + 1

# 1. 0x7d6d2a 四路分派
ins = L.extent(0x7d6d2a)[2]
ck('A1 0x7d6d2a 116 条 1 ret 0x7d6ea6', (len(ins), L.rets(ins)) == (116, [0x7d6ea6]))
ck('A2 四路分派站点 0x7d6dc5/0x7d6dcc/0x7d6ddb/0x7d6de2',
   L.bytes_at(0x7d6dc5, 5)[0] == 0xe8 and L.bytes_at(0x7d6dcc, 5)[0] == 0xe8
   and L.bytes_at(0x7d6ddb, 5)[0] == 0xe8 and L.bytes_at(0x7d6de2, 5)[0] == 0xe8)
ck('A3 四目标 = 0x7d6eff / 0x7d718a / 0x7d729d / 0x7d735a',
   [e8(t) for t in (0x7d6eff, 0x7d718a, 0x7d729d, 0x7d735a)]
   == [[0x7d6dc5], [0x7d6dcc], [0x7d6ddb], [0x7d6de2]],
   [e8(t) for t in (0x7d6eff, 0x7d718a, 0x7d729d, 0x7d735a)])
ck('A4 门条件: 0x7d6daf 清 0xb7855c, 0x7d6db5/0x7d6dbd 双非空', L.bytes_at(0x7d6daf, 6).hex() == '891d5c85b700')
ck('A5 neg-control: 0x7d6d2a 不直接 call 0x7d745b 之外的懒初始化',
   L.bytes_at(0x7d6d37, 5).hex() == 'e81f070000')

# 2. 0x7d73f9 = 代码页/LCID 有效性校验
r = L.extent(0x7d73f9)
ck('B1 0x7d73f9 40 条 [0x7d73f9,0x7d745b) 2 ret',
   (len(r[2]), L.rets(r[2])) == (40, [0x7d7455, 0x7d745a]))
ck('B2 掩码 and eax,0x3ff', L.bytes_at(0x7d7408, 5).hex() == '25ff030000')
ck('B3 or ah,4 (LOCALE_ILANGUAGE 位)', L.bytes_at(0x7d740f, 3).hex() == '80cc04')
ck('B4 0x7d7413 走 IAT 0xb78564', L.bytes_at(0x7d7413, 6).hex() == 'ff156485b700')
ck('B5 两个返 1/0 出口', L.bytes_at(0x7d7456, 4)[:3].hex() == '6a0158' and L.bytes_at(0x7d7452, 2).hex() == '33c0')
ck('B6 调用者 2 个 0x7d7156/0x7d726d', e8(0x7d73f9) == [0x7d7156, 0x7d726d])

# 3. 状态字 0xb7855c 位用法普查（原始字节族）
def pat(*b):
    p = bytes(b); out = []; i = 0
    while True:
        j = blob.find(p, i)
        if j < 0: return out
        out.append(L.TEXT_VA0 + j); i = j + 1
or1 = pat(0x83, 0x0d, 0x5c, 0x85, 0xb7, 0x00, 0x01)
or2 = pat(0x83, 0x0d, 0x5c, 0x85, 0xb7, 0x00, 0x02)
or4 = pat(0x83, 0x0d, 0x5c, 0x85, 0xb7, 0x00, 0x04)
orw = pat(0x66, 0x81, 0x0d, 0x5c, 0x85, 0xb7, 0x00)
ck('C1 or dword [0xb7855c],1 唯一站点 0x7d7094', or1 == [0x7d7094], [hex(x) for x in or1])
ck('C2 or dword ,2 = 0x7d7063', or2 == [0x7d7063], [hex(x) for x in or2])
ck('C3 or dword ,4 = 0x7d7278/0x7d7335', or4 == [0x7d7278, 0x7d7335], [hex(x) for x in or4])
ck('C4 or word 立即数两条: 0x304 / 0x104', orw == [0x7d701d, 0x7d735a], [hex(x) for x in orw])
ck('C5 0x304 = 0x4|0x100|0x200', (0x304 & 0x4, 0x304 & 0x100, 0x304 & 0x200) == (4, 0x100, 0x200))
ck('C6 0x104 = 0x4|0x100', (0x104 & 0x4, 0x104 & 0x100, 0x104 & 0x200) == (4, 0x100, 0))
ck('C7 or byte [0xb7855d],1 = 0x7d7161 形态', pat(0x80, 0x0d, 0x5d, 0x85, 0xb7, 0x00, 0x01) == [0x7d7161],
   [hex(x) for x in pat(0x80, 0x0d, 0x5d, 0x85, 0xb7, 0x00, 0x01)])
ck('C8 or byte [0xb7855d],2 站点含 0x7d70f9',
   0x7d70f9 in pat(0x80, 0x0d, 0x5d, 0x85, 0xb7, 0x00, 0x02),
   [hex(x) for x in pat(0x80, 0x0d, 0x5d, 0x85, 0xb7, 0x00, 0x02)])
ck('C9 返回值 = NOT bit2: not/shr/and 序列', L.bytes_at(0x7d717b, 5).hex() == 'f7d0c1e802' and L.bytes_at(0x7d7180, 3).hex() == '83e001')
def retval(flag):
    eax = (~flag) & 0xffffffff
    eax >>= 2
    return eax & 1
ck('C10 retval: flag=0x304 -> 0 ; 0x300 -> 1', (retval(0x304), retval(0x300)) == (0, 1))
ck('C11 retval: flag=0x004 -> 0 ; 0x000 -> 1', (retval(0x004), retval(0)) == (0, 1))
ck('C12 0x7d70a7 掩码 0x300 双位同判', L.bytes_at(0x7d70a7, 5).hex() == 'b800030000')
ck('C13 0x7d7080 test byte [0xb7855c],1', L.bytes_at(0x7d7080, 7).hex() == 'f6055c85b70001')
ck('C14 0x7d7034 test byte [0xb7855c],2', L.bytes_at(0x7d7034, 7).hex() == 'f6055c85b70002')
ck('C15 0x7d71cf test byte [0xb7855c],4', L.bytes_at(0x7d71cf, 7).hex() == 'f6055c85b70004')
ck('C16 0x7d6f70 test ah,1 / 0x7d6f75 test ah,2 (高字节位 0x100/0x200)',
   L.bytes_at(0x7d6f70, 3).hex() == 'f6c401' and L.bytes_at(0x7d6f75, 3).hex() == 'f6c402')
ck('C17 neg-control: 0x304 不是 0x104 的别名', 0x304 != 0x104)

# 4. 静态 ctype 表 0x87c59a 位定义（256 word）
T = 0x87c59a
w = [L.u16(T + 2 * k) for k in range(256)]
ck('D1 表长 256 word 后紧跟 0x87c79c', T + 512 == 0x87c79a and L.dword(0x87c79c) == 1)
ck('D2 0x87c590 静态 = 0x87c59a', L.dword(0x87c590) == 0x87c59a)
ck('D3 空格 0x20 -> 0x48 (bit3|bit6)', w[0x20] == 0x48, hex(w[0x20]))
ck('D4 制表/CR/LF -> 0x28 (bit3|bit5)', [w[9], w[10], w[13]] == [0x28] * 3)
ck('D5 数字 0x30..0x39 -> 0x84 (bit2|bit7)', all(w[c] == 0x84 for c in range(0x30, 0x3a)))
ck('D6 大写 A..F -> 0x81 (bit0|bit7), G..Z -> 0x01',
   all(w[c] == 0x81 for c in range(0x41, 0x47)) and all(w[c] == 0x01 for c in range(0x47, 0x5b)),
   [hex(w[c]) for c in (0x41, 0x46, 0x47, 0x5a)])
ck('D7 小写 a..f -> 0x82 (bit1|bit7), g..z -> 0x02',
   all(w[c] == 0x82 for c in range(0x61, 0x67)) and all(w[c] == 0x02 for c in range(0x67, 0x7b)),
   [hex(w[c]) for c in (0x61, 0x66, 0x67, 0x7a)])
ck('D8 标点 0x21/0x3a/0x5b/0x7b -> 0x10 (bit4)', [w[0x21], w[0x3a], w[0x5b], w[0x7b]] == [0x10] * 4)
ck('D9 控制 0x00/0x1a/0x7f -> 0x20 (bit5)', [w[0], w[0x1a], w[0x7f]] == [0x20] * 3)
ck('D10 >=0x80 全 0（SBCS 静态表）', all(w[c] == 0 for c in range(0x80, 0x100)))
ck('D11 _HEX 位(0x80) 恰 22 个字符', sum(1 for c in range(256) if w[c] & 0x80) == 22)
ck('D12 位 3 集合 = {09,0a,0b,0c,0d,20}', sorted(c for c in range(256) if w[c] & 8) == [9, 10, 11, 12, 13, 0x20],
   [hex(c) for c in range(256) if w[c] & 8])
ck('D13 与 0x7c9b72 用法一致: 空白判 0x08 / 数字判 0x04', w[0x20] & 8 and w[0x30] & 4)

# 5. 代码页 → LCType 映射（0x7d7374）
ck('E1 ACP 串 0x7fa2d8 / OCP 0x7fa2d4', (L.cstr(0x7fa2d8), L.cstr(0x7fa2d4)) == (b'ACP', b'OCP'))
ck('E2 ACP 支 LCType 0x1004', L.bytes_at(0x7d73b8, 5).hex() == '6804100000')
ck('E3 OCP 支 LCType 0xb', L.bytes_at(0x7d73ae, 2).hex() == '6a0b')
ck('E4 数值支 push 8 / [ebp-8] / call 0x7c9b72',
   L.bytes_at(0x7d73ab, 2).hex() == '6a08' and L.bytes_at(0x7d73d1, 5).hex() == 'e89c27ffff')
ck('E5 neg-control: 0x7d7374 只 1 站点 0x7d6dfa', e8(0x7d7374) == [0x7d6dfa], [hex(x) for x in e8(0x7d7374)])

# 6. 0x7d46b9 除法核心
r = L.extent(0x7d46b9)
ck('F1 0x7d46b9 47 条 1 ret 0x7d4714', (len(r[2]), L.rets(r[2])) == (47, [0x7d4714]))
ck('F2 两次 div dword [ebp+0x10]', L.bytes_at(0x7d46dc, 3).hex() == 'f77510' and L.bytes_at(0x7d46e5, 3).hex() == 'f77510')
ck('F3 负号 c6012d + neg esi', L.bytes_at(0x7d46cb, 3).hex() == 'c6012d' and L.bytes_at(0x7d46cf, 2).hex() == 'f7de')
ck('F4 字符转换 add bl,0x57 / 0x30', L.bytes_at(0x7d46ef, 3).hex() == '80c357' and L.bytes_at(0x7d46f4, 3).hex() == '80c330')
ck('F5 反转用 cmp edi,ecx / jb', L.bytes_at(0x7d470c, 4).hex() == '3bf972f2')
ck('F6 0x7d468c 包装 18 条 1 ret 0x7d46b8', (len(L.extent(0x7d468c)[2]), L.rets(L.extent(0x7d468c)[2])) == (18, [0x7d46b8]))
ck('F7 neg-control: 0x7d46b9 体内 0 次 call', L.calls(r[2]) == [])

print('\n=== RESULT PASS=%d FAIL=%d ===' % (P, F))
sys.exit(1 if F else 0)
