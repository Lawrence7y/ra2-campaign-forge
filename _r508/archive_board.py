#!/usr/bin/env python3
"""R508 board archive: move R408/R409 sections (lines 1..10) into BOARD_ARCHIVE.md.
Write discipline: wx backup -> assert old sha256+CR -> one-shot writes -> read-back verify.
"""
import hashlib, os, sys, datetime

ROOT = "/home/t628/projects/ra2-campaign-forge"
BD = os.path.join(ROOT, "lead/next_re_20261117_r14")
BOARD = os.path.join(BD, "STATUS_BOARD.md")
ARCH = os.path.join(BD, "BOARD_ARCHIVE.md")
BASE = os.path.join(BD, "R17_LEAD_BASELINE")

def sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()

def cr(p):
    with open(p, "rb") as f:
        return f.read().count(b"\r")

def wx_backup(src, tag):
    os.makedirs(BASE, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
    name = f"{stamp}_R508_BOARDARCH_{tag}.bak"
    dst = os.path.join(BASE, name)
    with open(dst, "xb") as f:  # exclusive create
        with open(src, "rb") as g:
            f.write(g.read())
    return dst

def main():
    board_b = open(BOARD, "rb").read()
    arch_b = open(ARCH, "rb").read()
    assert board_b.count(b"\r") == 0, "board CR must be 0"
    assert arch_b.count(b"\r") == 2952, f"archive CR expected 2952 got {arch_b.count(chr(13).encode())}"
    nlines = board_b.count(b"\n")
    assert nlines == 264, f"board line count expected 264 got {nlines}"
    lines = board_b.split(b"\n")  # 265 entries, last empty
    assert lines[0].startswith(b"## R408") and lines[5].startswith(b"## R409") and lines[10].startswith(b"## R410")
    head = b"\n".join(lines[0:10]) + b"\n"  # R408 + R409 sections, 10 lines
    rest = b"\n".join(lines[10:])  # from R410 on, 255 entries incl trailing empty -> 254 newlines
    assert rest.startswith(b"## R410")
    assert rest.count(b"\n") == 254, rest.count(b"\n")

    b_sha0, a_sha0 = sha(BOARD), sha(ARCH)
    b_bak = wx_backup(BOARD, "BOARD")
    a_bak = wx_backup(ARCH, "ARCHIVE")
    assert sha(b_bak) == b_sha0 and sha(a_bak) == a_sha0, "backup sha mismatch"

    # one-shot writes, preserve exact bytes (LF only)
    with open(BOARD, "wb") as f:
        f.write(rest)
    with open(ARCH, "wb") as f:
        f.write(arch_b + head)

    rb, ra = open(BOARD, "rb").read(), open(ARCH, "rb").read()
    assert rb == rest and ra == arch_b + head, "read-back mismatch"
    assert rb.count(b"\r") == 0 and ra.count(b"\r") == 2952
    assert rb.count(b"\n") == 254
    assert sha(BOARD) != b_sha0 and sha(ARCH) != a_sha0
    print("R508_BOARD_ARCHIVE_OK", "board_lines", rb.count(b"\n"),
          "board_cr", rb.count(b"\r"), "archive_cr", ra.count(b"\r"),
          "board_sha", sha(BOARD)[:16], "archive_sha", sha(ARCH)[:16],
          "backups", os.path.basename(b_bak), os.path.basename(a_bak))

if __name__ == "__main__":
    main()
