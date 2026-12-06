import json, struct, collections, pefile

EXE = 'ra2bench/gamemd.exe'
pe = pefile.PE(EXE, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
secs = [(s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
for nm, va, vs, pr, rs in secs:
    print('%-8s %08x vs=%08x raw=%08x' % (nm, va, vs, rs))

d = json.load(open('_r264/m35.json'))
recs = [{'f': int(r['f'], 16), 'A': int(r['A'], 16), 'B': int(r['B'], 16),
         'C': int(r['C'], 16), 'W': int(r['W'], 16)} for r in d['recs']]
tan_slots = {'A': [r['A'] for r in recs], 'B': [r['B'] for r in recs],
             'C': [r['C'] for r in recs], 'W': [r['W'] for r in recs]}

def allocc(val):
    b = struct.pack('<I', val); out = []
    for nm, va, vs, pr, rs in secs:
        blob = data[pr:pr + rs]; base = va
        i = blob.find(b)
        while i >= 0:
            out.append((nm, base + i)); i = blob.find(b, i + 1)
    return out

# --- byte-level store classification, independent of objdump text ---
# absolute memory store opcodes (ModRM = 05 => disp32 absolute):
#   88 /r MOV r/m8,r8 ; 89 /r MOV r/m32,r32 ; C7 /0 MOV r/m32,imm32
#   A2/A3 mov moffs8/32 ; DD /2 fst ; DD /3 fstp (qword) ; D9 /3 fstp dword
STORE_PRE = {(0x88, 0x05): 'mov8', (0x89, 0x05): 'mov32', (0xc7, 0x05): 'movimm32',
             (0xdd, 0x05): 'fst_q', (0xdd, 0x1d if False else 0x1d): 'unused',
             (0xa2,): 'moffs8', (0xa3,): 'moffs32'}
res = {}
for lab, slots in tan_slots.items():
    cls = collections.Counter(); per = {}
    for s in slots:
        c = collections.Counter()
        for nm, va in allocc(s):
            if nm != '.text':
                c['NON_TEXT_' + nm] += 1; continue
            off = None
            for nm2, va2, vs2, pr2, rs2 in secs:
                if nm2 == '.text':
                    off = va - va2 + pr2
            prev2 = data[off - 2:off]; prev1 = data[off - 1:off]
            if prev2[1] == 0x05 and prev2[0] in (0x88, 0x89, 0xc7, 0xdd):
                c['STORE_%02x05' % prev2[0]] += 1
            elif prev1[0] in (0xa2, 0xa3):
                c['STORE_moffs_%02x' % prev1[0]] += 1
            else:
                c['READ_or_other_%02x' % prev2[1]] += 1
        per[s] = dict(c)
        cls.update(c)
    res[lab] = dict(cls)
    print('%s: %s' % (lab, dict(cls)))
    print('   example slot %08x -> %s' % (slots[0], per[slots[0]]))

# --- section-wise occurrence for one A slot / one W slot ---
for lab in ('A', 'W'):
    s = tan_slots[lab][0]
    print('%s slot %08x occurrences: %s' % (lab, s, [(n, '%08x' % a) for n, a in allocc(s)]))

# --- does the dump contain .detour? ---
hdrs = [ln.strip() for ln in open('/tmp/text_r264_a.txt', errors='replace') if 'Disassembly of section' in ln]
print('dump sections:', hdrs)
json.dump(res, open('_r264/m36.json', 'w'), indent=1)
