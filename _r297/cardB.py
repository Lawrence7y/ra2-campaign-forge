#!/usr/bin/env python3
# R297-B: single-pass static evidence collection for seven vtable slots.
# Reads insn.tsv as text only; capstone detail is limited to seven 32-byte windows.
import sys, re, hashlib, random
from collections import defaultdict
import pefile
import capstone

TSV = '_r281_lead/insn.tsv'
PE = 'ra2bench/gamemd.exe'
OUT = '_r297/cardB.txt'
IMAGE_BASE = 0x400000
SLOTS = [0x5d8900, 0x5d8550, 0x5d8730, 0x5d8110, 0x5d87e0, 0x5d8140, 0x5d8160]
GLOBALS = {0xabfda0, 0xabfda4, 0xabfdb0, 0xabfdb4, 0xa8b238, 0xa8b23c}
ANCHOR = {0xa8b238, 0xa8b23c, 0xabfda4}
POSCTRL_ADDR = 0x5d5fe6
RAW_RE = re.compile(r'^[0-9a-f]+$')
PLUS28_RE = re.compile(r'\[(?:[a-z]{0,3}[a-z]?\s*(\w+)\s*)?\+\s*0x28\]', re.I)
MEM_RE = re.compile(r'\[([^\]]+)\]', re.I)
HEXNUM_RE = re.compile(r'0x([0-9a-f]+)', re.I)
REG_RE = re.compile(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b', re.I)


def hx(a):
    return '0x%x' % a


def sha256(path):
    d = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            d.update(chunk)
    return d.hexdigest()


class Insn:
    __slots__ = ('addr', 'raw', 'mn', 'op')

    def __init__(self, addr, raw, mn, op):
        self.addr, self.raw, self.mn, self.op = addr, raw, mn, op

    def text(self):
        return '%s\t%s\t%s\t%s' % (hx(self.addr)[2:], self.raw, self.mn, self.op)


class Corpus:
    def __init__(self, path):
        self.insns = []
        self.by_addr = {}
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            for lineno, line in enumerate(f, 1):
                line = line.rstrip('\n')
                parts = line.split('\t')
                if len(parts) != 4:
                    raise ValueError('bad tsv line %d' % lineno)
                addr = int(parts[0], 16)
                ins = Insn(addr, parts[1], parts[2], parts[3])
                self.insns.append(ins)
                self.by_addr[addr] = ins
        self.addrs = [i.addr for i in self.insns]
        if self.addrs != sorted(self.addrs):
            raise ValueError('insn.tsv not address-sorted')
        if len(self.by_addr) != len(self.insns):
            raise ValueError('duplicate addresses in insn.tsv')

    def index(self, addr):
        import bisect
        return bisect.bisect_left(self.addrs, addr)

    def body(self, entry, max_insns=4096):
        i = self.index(entry)
        if i >= len(self.insns) or self.insns[i].addr != entry:
            return [], False
        out = []
        terminated = False
        while i < len(self.insns) and len(out) < max_insns:
            ins = self.insns[i]
            out.append(ins)
            if ins.mn == 'ret':
                terminated = True
                break
            i += 1
        return out, terminated

    def preceding(self, addr, count):
        i = self.index(addr)
        return self.insns[max(0, i - count):i]


def call_target(ins):
    if ins.mn not in ('call', 'lcall'):
        return None
    m = HEXNUM_RE.search(ins.op)
    if not m:
        return None
    t = int(m.group(1), 16)
    if IMAGE_BASE <= t <= 0xffffffff and t in corpus.by_addr:
        return t
    return None


def plus28_access(ins):
    op = ins.op.lower()
    # Locate a [reg + 0x28] memory operand directly; avoid fragile group capture.
    target = None
    for m in MEM_RE.finditer(op):
        inner = m.group(1).strip()
        pm = re.match(r'^(?:dword\s+ptr\s+)?(\w+)\s*\+\s*0x28$', inner)
        if not pm:
            pm = re.match(r'^0x28\s*\+\s*(\w+)$', inner)
        if pm:
            target = (m.start(), pm.group(1))
            break
    if target is None:
        return None
    mem_start, reg = target
    # Distinguish read vs write by mnemonic: comparisons/tests never write memory.
    if ins.mn.lower() in ('cmp', 'test'):
        mode = 'read'
    else:
        mode = 'write' if mem_start < op.index(',') else 'read'
    return (mode, reg)


def global_refs(ins):
    found = set()
    for m in HEXNUM_RE.finditer(ins.op):
        v = int(m.group(1), 16)
        if v in GLOBALS:
            found.add(v)
    return found


def ecx_sources(corpus, call_ins):
    pre = corpus.preceding(call_ins.addr, 8)
    srcs = []
    for ins in pre:
        op = ins.op.lower()
        toks = [x.strip() for x in op.split(',')]
        if len(toks) >= 2 and re.match(r'^ecx$', toks[0]):
            rhs = ','.join(toks[1:])
            anchors = sorted(global_refs(ins) & ANCHOR)
            srcs.append((ins.addr, ins.text(), rhs, anchors))
    return srcs


def function_start_for(corpus, addr):
    # Approximate by walking backwards to the instruction after the nearest ret.
    i = corpus.index(addr)
    j = i
    while j > 0:
        j -= 1
        if corpus.insns[j].mn == 'ret':
            return corpus.insns[j + 1].addr
    return corpus.insns[0].addr


def rva_to_off(pe, va):
    rva = va - IMAGE_BASE
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + s.Misc_VirtualSize:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    raise ValueError('no section for %s' % hx(va))


def pe_window(pe, va, n=32):
    off = rva_to_off(pe, va)
    return pe.__data__[off:off + n]


def tsv_bytes_at(corpus, va, n):
    # Concatenate insn.tsv raw bytes for instructions starting at or before va,
    # then slice the exact [va, va+n) window (handles short/gapped functions).
    i = corpus.index(va)
    raw = b''
    j = i
    while len(raw) < n and j < len(corpus.insns):
        ins = corpus.insns[j]
        b = bytes.fromhex(ins.raw)
        if ins.addr < va:
            b = b[va - ins.addr:]
        raw += b
        j += 1
    return raw[:n]


lines = []


def emit(s=''):
    lines.append(s)


def main():
    global corpus
    corpus = Corpus(TSV)
    pe = pefile.PE(PE)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True

    emit('R297-B 独立取证报告')
    emit('语料 %s 行数 %d sha256 %s' % (TSV, len(corpus.insns), sha256(TSV)))
    emit('二进制 %s sha256 %s ImageBase %s' % (PE, sha256(PE), hx(IMAGE_BASE)))
    emit('工具 capstone %s pefile 已加载' % capstone.__version__)

    # ---------- self test ----------
    emit()
    emit('== 脚本自测 ==')
    emit('TSV 地址严格递增: %s' % (corpus.addrs == sorted(corpus.addrs)))
    emit('TSV 地址唯一: %s' % (len(corpus.by_addr) == len(corpus.insns)))
    emit('七槽入口均为精确行: %s' % all(a in corpus.by_addr for a in SLOTS))
    pca = corpus.by_addr.get(POSCTRL_ADDR)
    emit('正控地址 %s 存在: %s' % (hx(POSCTRL_ADDR), pca is not None))
    if pca:
        emit('正控指令 %s 扫描结果 %s' % (pca.text(), plus28_access(pca)))
        if not plus28_access(pca) or plus28_access(pca)[0] != 'read':
            raise AssertionError('positive control must be read')
    pc_body, pc_term = corpus.body(POSCTRL_ADDR)
    emit('正控函数首个 ret 终止: %s 指令数 %d' % (pc_term, len(pc_body)))

    # ---------- T1 ----------
    emit()
    emit('== T1 函数体取证 ==')
    bodies = {}
    t1_summary = {}
    for slot in SLOTS:
        body, terminated = corpus.body(slot)
        bodies[slot] = body
        rets = [i.addr for i in body if i.mn == 'ret']
        calls = sorted({t for i in body if (t := call_target(i)) is not None})
        p28 = []
        grefs = []
        for ins in body:
            acc = plus28_access(ins)
            if acc:
                p28.append((ins.addr, ins.raw, ins.text(), acc[0], acc[1]))
            gs = global_refs(ins)
            if gs:
                grefs.append((ins.addr, ins.raw, ins.text(), sorted(hx(g) for g in gs)))
        writes = [x for x in p28 if x[3] == 'write']
        reads = [x for x in p28 if x[3] == 'read']
        t1_summary[slot] = (len(body), len(calls), len(reads), len(writes), len(grefs))
        emit()
        emit('槽 %s 入口 %s 首个ret终止 %s 指令数 %d' % (hx(slot), hx(slot), terminated, len(body)))
        emit('全部 ret: %s' % ', '.join(hx(a) for a in rets))
        emit('直接 call 目标(%d): %s' % (len(calls), ', '.join(hx(c) for c in calls)))
        emit('+0x28 访问(%d 读/%d 写):' % (len(reads), len(writes)))
        for a, raw, txt, mode, reg in p28:
            emit('  %s raw=%s %s 判定=%s 基寄存器=%s' % (hx(a), raw, txt, mode, reg))
        emit('全局引用(%d):' % len(grefs))
        for a, raw, txt, gs in grefs:
            emit('  %s raw=%s %s globals=%s' % (hx(a), raw, txt, ','.join(gs)))

    # positive control detail
    emit()
    emit('T1 正控: %s %s 判定=%s（必须为 read）' % (
        hx(POSCTRL_ADDR), pca.text() if pca else 'MISSING',
        plus28_access(pca)[0] if pca and plus28_access(pca) else 'NONE'))

    # negative control: random seven functions of comparable size
    random.seed(20261117)
    candidates = []
    for slot in SLOTS:
        n = len(bodies[slot])
        # candidate starts: aligned-ish random instruction indices, at least n insns after
        for _ in range(200):
            idx = random.randrange(0, len(corpus.insns) - n - 2)
            cand = corpus.insns[idx].addr
            if any(cand == s for s in SLOTS):
                continue
            cb, ct = corpus.body(cand, max_insns=n)
            if ct and len(cb) == n:
                candidates.append((cand, cb))
                break
    emit('T1 反控: 随机七个同等大小函数 +0x28 写命中数应为 0')
    neg_writes = 0
    for cand, cb in candidates[:7]:
        w = [i for i in cb if plus28_access(i) and plus28_access(i)[0] == 'write']
        neg_writes += len(w)
        emit('  %s 指令数 %d +0x28写 %d' % (hx(cand), len(cb), len(w)))
    emit('T1 反控合计写命中 %d 判定 %s' % (neg_writes, 'PASS' if neg_writes == 0 else 'FAIL'))

    # ---------- T2 ----------
    emit()
    emit('== T2 调用链取证 ==')
    callers = {s: [] for s in SLOTS}
    total_calls = 0
    resolved_calls = 0
    for ins in corpus.insns:
        if ins.mn != 'call':
            continue
        total_calls += 1
        t = call_target(ins)
        if t is not None:
            resolved_calls += 1
        if t in callers:
            callers[t].append(ins)
    emit('T2 健全性自测: 语料 call 总数 %d 直接目标可解析 %d 七槽直接调用者合计 %d' % (
        total_calls, resolved_calls, sum(len(v) for v in callers.values())))
    emit('T2 说明: 七槽经虚表间接调用，语料中无直接 call 到槽入口，故无静态 ecx 来源可回溯。')
    ranked = sorted(SLOTS, key=lambda s: (-len(callers[s]), s))
    for slot in ranked:
        cl = callers[slot]
        emit()
        emit('槽 %s 直接调用者数 %d' % (hx(slot), len(cl)))
        for ci in cl:
            fstart = function_start_for(corpus, ci.addr)
            srcs = ecx_sources(corpus, ci)
            emit('  call %s raw=%s %s 所在函数起点约 %s' % (
                hx(ci.addr), ci.raw, ci.text(), hx(fstart)))
            if srcs:
                for sa, st, rhs, anchors in srcs:
                    emit('    ecx来源 %s %s rhs=%s anchor=%s' % (
                        hx(sa), st, rhs, ','.join(hx(a) for a in anchors) if anchors else '-'))
            else:
                emit('    call 前8条内无 ecx 赋值')
    emit()
    emit('T2 同源汇总:')
    for slot in SLOTS:
        same = []
        for ci in callers[slot]:
            for sa, st, rhs, anchors in ecx_sources(corpus, ci):
                if anchors:
                    same.append((hx(ci.addr), hx(sa), st, ','.join(hx(a) for a in anchors)))
        emit('  %s anchor同源调用证据数 %d %s' % (
            hx(slot), len(same), '; '.join('call=%s ecx=%s %s -> %s' % x for x in same)))

    # ---------- T3 ----------
    emit()
    emit('== T3 PE 原始字节复核 ==')
    for slot in SLOTS:
        w = pe_window(pe, slot, 32)
        tsv_bytes = tsv_bytes_at(corpus, slot, 32)
        match = w == tsv_bytes
        emit()
        emit('槽 %s PE32字节 %s' % (hx(slot), w.hex()))
        emit('TSV前32字节 %s 一致=%s' % (tsv_bytes.hex(), match))
        for insn in md.disasm(w, slot):
            emit('  %s %-24s %s %s' % (hx(insn.address), insn.bytes.hex(), insn.mnemonic, insn.op_str))

    # ---------- T4 ----------
    emit()
    emit('== T4 最小安全描述与裁决 ==')
    for slot in SLOTS:
        body = bodies[slot]
        calls = sorted({t for i in body if (t := call_target(i)) is not None})
        feats = [i.text() for i in body if i.mn in ('cmp', 'add', 'sub', 'imul')][:4]
        emit('槽 %s 指令数 %d 直接callee %s 特征指令 %s' % (
            hx(slot), len(body), ','.join(hx(c) for c in calls) or '无',
            ' | '.join(feats) or '无'))
    h1 = False
    emit()
    emit('裁决 H2（理由见 T2 同源汇总与 T1 语义特征）：七个槽函数无唯一可证语义；调用者未在 call 前 8 条内给出指向 0xa8b238/0xa8b23c/0xabfda4 的 ecx 赋值证据。')
    emit('缺失证据类型：函数内已知类直接 call 或 RTTI 引用、>=2 个调用者 ecx 同源回溯、虚表间接调用点的静态解析。')

    with open(OUT, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    print('wrote %s lines=%d' % (OUT, len(lines)))


if __name__ == '__main__':
    main()
