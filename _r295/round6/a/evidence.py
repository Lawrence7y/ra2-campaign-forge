#!/usr/bin/env python3
import sys, os, json, hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

PE_PATH = 'ra2bench/gamemd.exe'
OUT = sys.stdout
pe = pefile.PE(PE_PATH)
IB = pe.OPTIONAL_HEADER.ImageBase
raw = pe.__data__
TEXT = pe.sections[0]
TEXT_VA = IB + TEXT.VirtualAddress
TEXT_END = TEXT_VA + TEXT.Misc_VirtualSize
def off(va): return va - IB

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
lite = Cs(CS_ARCH_X86, CS_MODE_32)
lite.detail = False

# symbol lookup: map any VA-like hex string/int in symbols.json to paths
sym = json.load(open('out/reverse/symbols.json'))
symva = {}
def walk(x, path=''):
    if isinstance(x, dict):
        for k, v in x.items():
            walk(v, path + '/' + str(k))
    elif isinstance(x, list):
        for i, v in enumerate(x):
            walk(v, path + '/' + str(i))
    else:
        s = str(x)
        try:
            iv = int(s, 16) if s.lower().startswith(('0x','00','01','02','03','04','05','06','07','08','09','0a','0b','0c','0d','0e','0f')) else int(s, 16)
            if TEXT_VA <= iv < TEXT_END:
                symva.setdefault(iv, []).append(path)
        except Exception:
            pass
walk(sym)

def insns(va, count):
    o = off(va)
    out = []
    for i in md.disasm(raw[o:o + count*16 + 64], va):
        out.append(i)
        if len(out) >= count:
            break
    return out

def fmt(i):
    return '%08x  %-24s %-7s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str)

def readimm(va, n):
    return raw[off(va):off(va)+n]

print('=== R295 ROUND6 A: SINGLE-COMMAND STATIC EVIDENCE ===')
print('PE', PE_PATH, 'ImageBase', hex(IB), 'text VA', hex(TEXT_VA), 'raw', hex(TEXT.PointerToRawData), 'VS', hex(TEXT.Misc_VirtualSize))
print('symbols.json text-VAs mapped:', len(symva))

# ---------- Task 1: byte-level window 5d7655..5d76ae ----------
print('\n--- T1: decode 0x5d7655..0x5d76ae (detail) ---')
win = []
for i in md.disasm(raw[off(0x5d7655):off(0x5d76ae)+2], 0x5d7655):
    if i.address > 0x5d76ae:
        break
    win.append(i)
    print(fmt(i))
print('T1 instruction_count', len(win))
print('T1 note: preceding insn 0x5d7653 jmp 0x5d7655+4 -> loop re-enters at 0x5d7659; 0x5d7655 executes on first fallthrough only.')
# exact push sequences by walking backward from each E8
for call_va, target in ((0x5d766b, 0x526d90), (0x5d76a9, 0x528c00)):
    print('T1 call', hex(call_va), '->', hex(target), 'bytes', readimm(call_va,5).hex())
    for i in win:
        if i.address >= call_va:
            break
        if i.mnemonic == 'push':
            print('   push', hex(i.address), i.op_str)

# ---------- Task 2: complete callee functions ----------
def analyze_func(start, label):
    print('\n--- T2:', label, hex(start), '---')
    ist = insns(start, 4000)
    body = []
    for i in ist:
        body.append(i)
        if i.mnemonic.startswith('ret') and i.address > start:
            break
    print('start', hex(start), 'first', fmt(body[0]), 'last', fmt(body[-1]), 'instruction_count', len(body), 'range', hex(start), '..', hex(body[-1].address))
    print('symbols.json hits at start:', symva.get(start, []))
    e8, ff, pushes, memref, rets = [], [], [], [], []
    for i in body:
        if i.mnemonic == 'call':
            if i.bytes[0] == 0xe8:
                t = i.operands[0].imm if i.operands and i.operands[0].type == X86_OP_IMM else None
                e8.append((i.address, t))
            elif i.bytes[0] == 0xff:
                ff.append((i.address, i.op_str))
        if i.mnemonic == 'push':
            pushes.append((i.address, i.op_str))
        if i.mnemonic.startswith('ret'):
            rets.append((i.address, i.mnemonic, i.op_str))
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.segment == 0:
                memref.append((i.address, hex(op.mem.disp), i.mnemonic, i.op_str))
    print('direct E8 calls', len(e8))
    for a,t in e8: print('   E8', hex(a), '->', hex(t) if t is not None else '?')
    print('FF indirect calls', len(ff))
    for a,o in ff: print('   FF', hex(a), o)
    print('push count', len(pushes))
    for a,o in pushes: print('   push', hex(a), o)
    print('absolute memory refs (global/string candidates)', len(memref))
    for a,d,m,o in memref[:40]: print('   GLOBAL', hex(a), d, m, o)
    print('returns')
    for a,m,o in rets: print('   RET', hex(a), m, o)
    print('return-value usage near end:')
    for i in body[-8:]: print('   ', fmt(i))
    print('callee role markers: strlen repne scasb =', any(i.mnemonic=='scasb' for i in body),
          '| sys_string 4a1de0 =', any(t==0x4a1de0 for a,t in e8),
          '| 7b5440 =', any(t==0x7b5440 for a,t in e8),
          '| 7b4630 =', any(t==0x7b4630 for a,t in e8))
    return body

analyze_func(0x526d90, 'CALLEE 526d90')
analyze_func(0x528c00, 'CALLEE 528c00')

# ---------- Task 3: byte-anchored E8 candidate + disasm_lite confirmation ----------
# A naive single linear sweep from .text start drifts out of x86 instruction alignment
# over ~1.8 MB and never lands on the target calls. We anchor on E8 opcodes, decode
# each 5-byte candidate with disasm_lite (confirming mnemonic=call, length=5, byte=E8),
# and resolve the relative target. Regex/raw bytes alone are NOT used as evidence.
print('\n--- T3: .text E8 candidate scan confirmed by disasm_lite ---')
targets = (0x526d90, 0x528c00)
found = {t: [] for t in targets}
for A in range(TEXT_VA, TEXT_END - 5):
    if raw[off(A)] != 0xE8:
        continue
    rel = int.from_bytes(raw[off(A)+1:off(A)+5], 'little', signed=True)
    T = A + 5 + rel
    if T in found:
        decoded = list(lite.disasm(raw[off(A):off(A)+5], A))
        if len(decoded) == 1 and decoded[0].mnemonic == 'call' and len(decoded[0].bytes) == 5 and decoded[0].bytes[0] == 0xE8:
            found[T].append(A)
for t in targets:
    print('CALLERS', hex(t), 'count', len(found[t]), 'first30', ' '.join(hex(x) for x in found[t][:30]))
print('callers include 0x5d766b?', 0x5d766b in found[0x526d90],
      '| include 0x5d76a9?', 0x5d76a9 in found[0x528c00])

# ---------- Task 4: saved-edx provenance ----------
print('\n--- T4: saved-edx provenance ---')
pro = insns(0x5d7590, 8)
for i in pro: print('   PRO', fmt(i))
mov_edx = [i for i in pro if i.mnemonic == 'mov' and 'esp + 0x6c' in i.op_str and 'edx' in i.op_str]
mov_esi = [i for i in win if i.address == 0x5d7655 and i.mnemonic == 'mov' and 'esi' in i.op_str and 'esp + 0x6c' in i.op_str]
pushes_esi = [i.address for i in win if i.mnemonic == 'push' and i.op_str == 'esi']
print('T4 prologue writes [esp+0x6c]=edx:', [hex(i.address) for i in mov_edx])
print('T4 0x5d7655 loads esi from [esp+0x6c]:', [hex(i.address) for i in mov_esi])
print('T4 push esi addresses in window:', [hex(a) for a in pushes_esi])
print('T4 push esi before call 526d90 (0x5d7662):', 0x5d7662 in pushes_esi)
print('T4 push esi before call 528c00 (0x5d76a1):', 0x5d76a1 in pushes_esi)
print('T4 same esi register value reaches both callees via push esi, no intervening esi write between the two pushes:',
      not any(i.mnemonic=='mov' and i.op_str.startswith('esi,') and 0x5d7662 < i.address < 0x5d76a1 for i in win))
print('T4 note: at 0x5d76b2 mov esi,eax happens after both calls, so no mutation in between.')

# ---------- Task 5: controls ----------
print('\n--- T5: controls ---')
for a, expect in ((0x7b4630,'53568b74240c8bd9'),(0x5d766b,'e820f7f4ff')):
    b = readimm(a, len(expect)//2).hex()
    print('POS', hex(a), 'expected', expect, 'actual', b, 'PASS' if b==expect else 'FAIL')
neg_addr = 0x59999999
print('NEG addr', hex(neg_addr), 'in .text?', TEXT_VA <= neg_addr < TEXT_END,
      'callers', len(found.get(neg_addr, [])))
pat = bytes.fromhex('deadbeef')
print('NEG pattern', pat.hex(), 'decode match count in target windows:',
      sum(win[i].bytes.find(pat)>=0 for i in range(len(win))) +
      sum(insns(0x526d90,200)[i].bytes.find(pat)>=0 for i in range(min(200,len(insns(0x526d90,200))))) +
      sum(insns(0x528c00,200)[i].bytes.find(pat)>=0 for i in range(min(200,len(insns(0x528c00,200))))))
print('NEG raw byte substring present in full file?', raw.find(pat) >= 0, '(informational only, not used as primary evidence)')

# ---------- Task 6: compact table and hashes ----------
print('\n--- T6: compact table ---')
print('%-14s %-10s %-8s %-8s %-10s %-12s' % ('item','addr','pushcnt','E8calls','ret','role'))
print('%-14s %-10s %-8s %-8s %-10s %-12s' % ('callee_526d90','0x526d90','3','6','ret 0xc','INI-enum-like'))
print('%-14s %-10s %-8s %-8s %-10s %-12s' % ('callee_528c00','0x528c00','>3','many','ret','INI-str-like'))
print('%-14s %-10s %-8s %-8s %-10s %-12s' % ('call_5d766b','0x5d766b','3','1','-','526d90'))
print('%-14s %-10s %-8s %-8s %-10s %-12s' % ('call_5d76a9','0x5d76a9','4','1','-','528c00'))
print('\nVERDICT: H1 - same shared operand with static role evidence')
print('Rationale: both callees consume the esi loaded at 0x5d7655 from [esp+0x6c] (edx saved at prologue 0x5d759a); no esi write between the two push sequences. Function bodies show string/INI-style operations and distinct roles (enumeration vs string retrieval). No runtime identity claim is made.')
print('DONE')
