#!/usr/bin/env python3
"""R77-FALSIFY-1: independent .py compile-failure census.

Text criterion (verbatim): extension is exactly .py, name is a regular file
after symlink resolution, and bytes decode under UTF-8 with Python's usual
universal-newline source handling. We read bytes, let compile() determine the
encoding from a PEP 263 cookie / UTF-8 default, and treat unreadable or
non-source bytes as an ERROR bucket rather than hiding them.

Ownership: scanner writes only stdout; no input file is modified.
"""
import argparse
import collections
import json
import os
import sys
import tempfile


def load_source(path):
    with open(path, "rb") as fh:
        data = fh.read()
    return data


def compile_or_error(data, path):
    try:
        compile(data, path, "exec")
        return None
    except BaseException as exc:
        return exc


def err_detail(exc):
    if exc is None:
        return None
    detail = {
        "type": type(exc).__name__,
        "lineno": getattr(exc, "lineno", None),
        "offset": getattr(exc, "offset", None),
        "msg": str(exc),
    }
    text = str(exc).encode("utf-8", "replace")[:60]
    detail["msg_first60"] = text.decode("utf-8", "replace")
    return detail


def scan(root, exclude_dirs=()):
    exclude_abs = tuple(os.path.abspath(p) for p in exclude_dirs)
    all_py = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        absdir = os.path.abspath(dirpath)
        if any(absdir == e or absdir.startswith(e + os.sep) for e in exclude_abs):
            dirnames[:] = []
            continue
        # Skip symlinked directories for a deterministic one-file-one-path census.
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        for name in filenames:
            if not name.endswith(".py"):
                continue
            full = os.path.join(dirpath, name)
            if not os.path.isfile(full):
                continue
            all_py.append(os.path.abspath(full))
    all_py.sort()

    failures = []
    counts = collections.Counter()
    total = len(all_py)
    for path in all_py:
        try:
            data = load_source(path)
        except BaseException as exc:
            counts["read:" + type(exc).__name__] += 1
            failures.append({"path": os.path.relpath(path, root), "detail": err_detail(exc)})
            continue
        exc = compile_or_error(data, path)
        if exc is not None:
            counts[type(exc).__name__] += 1
            failures.append({"path": os.path.relpath(path, root), "detail": err_detail(exc)})

    return {
        "root": os.path.abspath(root),
        "total_py_files": total,
        "failure_count": len(failures),
        "exception_counts": dict(counts),
        "failures": failures,
    }


def controls():
    results = {}
    with tempfile.TemporaryDirectory(prefix="r77_falsify_ctrl_") as td:
        bad = os.path.join(td, "must_fail.py")
        good = os.path.join(td, "must_pass.py")
        with open(bad, "wb") as fh:
            fh.write(b"def broken(:\n    pass\n")
        with open(good, "wb") as fh:
            fh.write(b"def okay():\n    return 42\n")
        results["synthetic_bad"] = err_detail(compile_or_error(load_source(bad), bad))
        results["synthetic_good"] = err_detail(compile_or_error(load_source(good), good))
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--exclude-dir", action="append", default=[])
    ap.add_argument("--out", help="write JSON here (parent dirs must exist)")
    args = ap.parse_args()

    report = scan(args.root, args.exclude_dir)
    report["controls"] = controls()
    blob = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(blob + "\n")
    else:
        print(blob)
    return 0


if __name__ == "__main__":
    sys.exit(main())
