"""R228 e1 authoritative whole-blob sweep (R227-compatible single pass)."""
import sys, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r228_r17')
import lib_r228 as L
import capstone

LO, HI = L.TEXT_VA0, L.TEXT_VA1
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False
blob = L.bytes_at(LO, HI - LO)
cnt = resync = 0
resync_sites = []
b78564 = []
pos = 0
t0 = time.time()
while pos < len(blob):
    base = LO + pos
    moved = False
    for a, sz, mn, op in md.disasm_lite(blob[pos:], base):
        cnt += 1
        if '0xb78564' in op:
            b78564.append((a, mn, op))
        last = a + sz
        pos = last - LO
        moved = True
    if not moved:
        resync_sites.append(base)
        resync += 1
        pos += 1
    elif pos >= len(blob):
        break
elapsed = time.time() - t0

print('=== AUTHORITATIVE WHOLE-BLOB SWEEP ===')
print('range=[%08x,%08x) blob_len=%d (one disasm_lite pass, no chunking)' % (LO, HI, len(blob)))
print('total_insns=%d resyncs=%d elapsed=%.1fs' % (cnt, resync, elapsed))
print('R227_authoritative=1394120/66 match=%s' % (cnt == 1394120 and resync == 66))
print('resync_va_first10=%s' % ' '.join('%08x' % x for x in resync_sites[:10]))
print('b78564_sites=%d' % len(b78564))
for a, mn, op in b78564:
    print('  %08x %s %s' % (a, mn, op))
