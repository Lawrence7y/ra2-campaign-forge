"""R295 shared helper: read-only over _r281_lead/insn.tsv (no re-disassembly, no detail)."""
import os,re,json

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSN = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
EXE  = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')

class Corpus:
    def __init__(self, path=INSN):
        self.ins = []
        for ln in open(path, encoding='utf-8', errors='replace'):
            p = ln.rstrip('\n').split('\t')
            if len(p) < 4:
                continue
            try:
                a = int(p[0], 16)
            except ValueError:
                continue
            self.ins.append((a, p[1], p[2], p[3].strip()))
        self.N = len(self.ins)
        self.a2i = {r[0]: i for i, r in enumerate(self.ins)}
        self.tgt = {}
        for a, bs, mn, op in self.ins:
            if mn in ('call', 'jmp') and re.match(r'^0x[0-9a-f]+$', op):
                self.tgt.setdefault(int(op, 16), []).append(a)

    def at(self, a):
        i = self.a2i.get(a)
        return self.ins[i] if i is not None else None

    def idx(self, a):
        return self.a2i.get(a)

    def callers(self, a):
        return self.tgt.get(a, [])

    def fstart(self, a):
        i = self.a2i.get(a)
        if i is None:
            return None
        s = i
        while s > 0:
            pm = self.ins[s - 1]
            if pm[2] == 'nop':
                s -= 1
                continue
            if pm[2].startswith('ret') or pm[2] in ('int3', 'jmp'):
                break
            s -= 1
        while s < i and self.ins[s][2] == 'nop':
            s += 1
        return self.ins[s][0]

    def fend(self, s, limit=None):
        i = self.a2i[s]
        e = i
        last = self.N - 1
        while e < last:
            mn = self.ins[e][2]
            if mn.startswith('ret') or mn == 'int3':
                return self.ins[e][0]
            if mn == 'jmp' and re.match(r'^0x[0-9a-f]+$', self.ins[e][3]):
                nxt = self.ins[e + 1]
                if nxt[2] == 'nop' or nxt[0] in self.tgt or nxt[2].startswith('ret') or nxt[2] == 'int3':
                    return self.ins[e][0]
            e += 1
        return self.ins[-1][0]

    def body(self, s, e):
        i = self.a2i[s]; j = self.a2i[e]
        return self.ins[i:j + 1]

    def pat(self, rx, field=3):
        """regex scan over chosen field; returns list of (addr, mn, op)."""
        out = []
        for a, bs, mn, op in self.ins:
            t = op if field == 3 else mn
            if rx.search(t):
                out.append((a, mn, op))
        return out

def hx(v):
    return '0x%x' % v

class Chk:
    """PASS/FAIL accumulator with explicit negative controls."""
    def __init__(self, name=''):
        self.name = name; self.p = 0; self.f = []; self.lines = []
    def ok(self, cond, label, detail=''):
        if cond:
            self.p += 1; self.lines.append('PASS %s %s' % (label, detail))
        else:
            self.f.append(label); self.lines.append('FAIL %s %s' % (label, detail))
        return cond
    def eq(self, got, exp, label):
        return self.ok(got == exp, label, 'got=%r exp=%r' % (got, exp))
    def report(self):
        print('[%s] %d PASS / %d FAIL' % (self.name, self.p, len(self.f)))
        for l in self.lines:
            print(' ', l)
        if self.f:
            print('  FAILED:', self.f)
        return len(self.f)
