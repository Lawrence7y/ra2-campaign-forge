"""R228 e1 one-shot sweep comparator: lib build_endmap vs manual R227-style sweep.

Writes sweep_out.txt with both totals, resync counts, and the b78564 site table.
"""
import sys, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r228_r17')
import lib_r228 as L
import capstone

LO, HI, CHUNK = L.TEXT_VA0, L.TEXT_VA1, 0x10000

def manual_sweep():
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = False
    cnt = resync = 0
    b78564 = []
    cur = LO
    while cur < HI:
        nxt = min(cur + CHUNK, HI)
        b = L.bytes_at(cur, nxt - cur)
        if not b:
            break
        pos = 0
        while pos < len(b):
            base = cur + pos
            moved = False
            for a, sz, mn, op in md.disasm_lite(b[pos:], base):
                cnt += 1
                if '0xb78564' in op:
                    b78564.append((a, mn, op))
                last = a + sz
                pos = last - cur
                moved = True
            if not moved or pos >= len(b):
                if not moved:
                    resync += 1
                    pos += 1
                if moved and pos >= len(b):
                    break
        cur = nxt
    return cnt, resync, b78564

t0 = time.time()
ends, lib_cnt = L.build_endmap(LO, HI, CHUNK)
t1 = time.time()
man_cnt, man_resync, sites = manual_sweep()
t2 = time.time()

print('=== R227 COMPARATOR sweep=[%08x,%08x) chunk=%x ===' % (LO, HI, CHUNK))
print('build_endmap_total=%d lib_elapsed=%.1fs' % (lib_cnt, t1-t0))
print('manual_total=%d manual_resyncs=%d manual_elapsed=%.1fs' % (man_cnt, man_resync, t2-t1))
print('R227_authoritative_total=1394120 resyncs=66')
print('lib_matches_R227=%s manual_matches_R227=%s' % (lib_cnt == 1394120, man_cnt == 1394120 and man_resync == 66))
print('delta_lib_vs_R227=%+d delta_manual_vs_R227=%+d' % (lib_cnt-1394120, man_cnt-1394120))
print('b78564_sites=%d' % len(sites))
for a, mn, op in sites:
    print('  %08x %s %s' % (a, mn, op))
