"""构建「只在电子快门响」的补丁。

在原有 240 字节载荷前面加一个门控检查：读一个内存缓存字节，只有等于 2（电子快门）
才放行到原载荷；否则原样重放被覆盖的两条指令后返回，什么都不发。

缓存由第二个钩子维护：相机每次应用「静音拍摄 / 快门类型」设置时，
`pvt_SetSilentShutterMode` 的入参 r1 就是快门类型（实测 1=机械，2=电子），
把它写进内存。

布局（全部在 libObj.so 的 fileVA 空间）：

```
0x1948D8  正文 240 字节（原载荷，位置不动 —— 它用 adr 算模块基址）
0x1949C8  门控 stub：读缓存 → ==2 跳正文；否则重放两条指令后返回
0x1949E4  缓存跳板：把 r1 写进缓存 → 重放两条指令 → 跳回
0x194A20  槽上限
```

两个钩子：

```
0xA31226  CP 收包循环     原 7c 69 23 78  →  b.w 门控 stub
0x6C7AF4  pvt_SetSilentShutterMode 入口  原 f0 b5 0d 46  →  b.w 缓存跳板
```

缓存地址 `0x0405EFE0` 在 `libosal_uipc.so` 的 `.bss` 尾部（运行期 `rw-p`，已实测可写）。
初值 0 表示「还不知道」，此时门控不放行 —— 所以开机后要动一次设置开关才会响。
这是当前方案的已知限制，见 docs/教程/10-区分快门类型.md。

用法：

    python tools/build_payload/build_gated_silent.py --so logs/watch/usr_lib_libObj.so
    python tools/build_payload/build_gated_silent.py --so <原厂.so> --sound-body docs/patches/payload.bin

产物（默认 tools/build_payload/out/）：

    libObj.gated.so        打好的完整 .so
    gated.slot.bin         292 字节，写到 fileVA 0x1948D8
    gated.cp_hook.bin      4 字节，写到 fileVA 0xA31226
    gated.set_hook.bin     4 字节，写到 fileVA 0x6C7AF4
    gated.json             哈希与预期整文件 SHA256
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

# fileVA 布局
BODY_VA = 0x1948D8
CP_HOOK_VA = 0xA31226
SET_HOOK_VA = 0x6C7AF4
SLOT_LIMIT = 0x194A20
CACHE_ADDR = 0x0405EFE0

BODY_LEN = 240
ELEC = 2

CP_HOOK_ORIG = bytes.fromhex("7c692378")
SET_HOOK_ORIG = bytes.fromhex("f0b50d46")

# 原厂整文件
SHA_FACTORY = "f1351204d2dd1c4033d427e09e7848fbbff0dd577abb205e00ef97bb4e6b81ed"

# 已知的整文件 SHA（打完后）
SHA_PATCHED = {
    "gated_sound07": "f6cba4466653b409150270c7c3accb444c3eb3493111157e7c9ba3ba4b7cc4aa",
    "ungated_sound07": "d80aa1e00b84f5f719eb5e427bf760a06b81b6401a7550edada355d8f2d4a960",
    "ungated_sound04": "d45ca8d7821b7a771555faab179ec268316d75acb4cb1a0ee8bae70453730e6a",
}


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def asm(src: str, va: int, what: str) -> bytes:
    try:
        import keystone as K
    except ImportError:
        raise SystemExit("需要 keystone-engine：pip install keystone-engine")
    ks = K.Ks(K.KS_ARCH_ARM, K.KS_MODE_THUMB)
    enc, cnt = ks.asm(src, va)
    if enc is None:
        raise SystemExit(f"{what} 汇编失败")
    print(f"  {what:10s} @0x{va:06X}  {len(enc):2d} 字节 / {cnt} 条")
    return bytes(enc)


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--so", type=pathlib.Path,
                    default=ROOT / "logs" / "watch" / "usr_lib_libObj.so",
                    help="原厂 libObj.so")
    ap.add_argument("--sound-body", type=pathlib.Path,
                    default=ROOT / "docs" / "patches" / "payload.bin",
                    help="240 字节声音载荷正文，默认 docs/patches/payload.bin")
    ap.add_argument("--outdir", type=pathlib.Path, default=None,
                    help="输出目录，默认 tools/build_payload/out")
    args = ap.parse_args()

    if not args.so.exists():
        print(f"找不到 {args.so}")
        print("  从相机备份里取：python tools/camera/a7r3a_backup.py")
        return 2
    if not args.sound_body.exists():
        print(f"找不到正文 {args.sound_body}")
        print("  先用 build_burst_only.py 生成")
        return 2

    body = args.sound_body.read_bytes()
    if len(body) != BODY_LEN:
        print(f"正文 {len(body)} 字节，应为 {BODY_LEN}")
        return 2

    data = bytearray(args.so.read_bytes())
    print(f"原厂 .so  {len(data):,} 字节")
    if sha256(bytes(data)) != SHA_FACTORY:
        print(f"  整文件 SHA256 = {sha256(bytes(data))}")
        print(f"  不是原厂值 {SHA_FACTORY[:16]}…")
        print("  换一份原厂备份再试")
        return 1
    print("  整文件 SHA256 = 原厂 ✓")

    for va, orig, name in ((CP_HOOK_VA, CP_HOOK_ORIG, "CP 钩点"),
                           (SET_HOOK_VA, SET_HOOK_ORIG, "Set 钩点")):
        cur = bytes(data[va:va + 4])
        if cur != orig:
            print(f"  {name} 0x{va:06X} 原字节 {cur.hex()} != {orig.hex()}")
            return 1
        print(f"  {name} 0x{va:06X} 原字节 {orig.hex()} ✓")

    print(f"  正文 {len(body)} 字节  sha256 {sha256(body)[:16]}")

    stub_va = BODY_VA + len(body)
    stub = asm(f"""
        movw r3, #{CACHE_ADDR & 0xFFFF}
        movt r3, #{(CACHE_ADDR >> 16) & 0xFFFF}
        ldr  r3, [r3]
        cmp  r3, #{ELEC}
        bne  skip
        b.w  #{BODY_VA}
    skip:
        ldr  r4, [r7, #0x14]
        ldrb r3, [r4]
        b.w  #{CP_HOOK_VA + 4}
    """, stub_va, "门控stub")

    tramp_va = stub_va + len(stub)
    tramp_va += (-tramp_va) % 4
    tramp = asm(f"""
        push {{r0, r1, r2, r3, lr}}
        movw r3, #{CACHE_ADDR & 0xFFFF}
        movt r3, #{(CACHE_ADDR >> 16) & 0xFFFF}
        str  r1, [r3]
        pop  {{r0, r1, r2, r3, lr}}
        push {{r4, r5, r6, r7, lr}}
        mov  r5, r1
        b.w  #{SET_HOOK_VA + 4}
    """, tramp_va, "缓存跳板")

    end = tramp_va + len(tramp)
    print(f"  布局 正文 0x{BODY_VA:06X}-0x{stub_va:06X}"
          f"  stub 0x{stub_va:06X}-0x{tramp_va:06X}"
          f"  跳板 0x{tramp_va:06X}-0x{end:06X}")
    print(f"  槽上限 0x{SLOT_LIMIT:06X}，余量 {SLOT_LIMIT - end} 字节")
    if end > SLOT_LIMIT:
        print("  放不下，需要缩短载荷或另找空间")
        return 1

    cp_hook = asm(f"b.w #{stub_va}", CP_HOOK_VA, "CP钩子")
    set_hook = asm(f"b.w #{tramp_va}", SET_HOOK_VA, "Set钩子")

    data[BODY_VA:BODY_VA + len(body)] = body
    data[stub_va:stub_va + len(stub)] = stub
    data[tramp_va:tramp_va + len(tramp)] = tramp
    data[CP_HOOK_VA:CP_HOOK_VA + 4] = cp_hook
    data[SET_HOOK_VA:SET_HOOK_VA + 4] = set_hook

    slot = (body + stub + bytes(tramp_va - stub_va - len(stub)) + tramp)

    outdir = args.outdir or (ROOT / "tools" / "build_payload" / "out")
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "libObj.gated.so").write_bytes(data)
    (outdir / "gated.slot.bin").write_bytes(slot)
    (outdir / "gated.cp_hook.bin").write_bytes(cp_hook)
    (outdir / "gated.set_hook.bin").write_bytes(set_hook)

    out_sha = sha256(bytes(data))
    meta = {
        "factory_sha256": SHA_FACTORY,
        "out_sha256": out_sha,
        "out_size": len(data),
        "layout": {
            "body_va": f"0x{BODY_VA:X}",
            "body_len": len(body),
            "stub_va": f"0x{stub_va:X}",
            "stub_len": len(stub),
            "tramp_va": f"0x{tramp_va:X}",
            "tramp_len": len(tramp),
            "slot_end": f"0x{end:X}",
            "slot_limit": f"0x{SLOT_LIMIT:X}",
        },
        "hooks": {
            "cp": {"va": f"0x{CP_HOOK_VA:X}", "orig": CP_HOOK_ORIG.hex(), "new": cp_hook.hex()},
            "set": {"va": f"0x{SET_HOOK_VA:X}", "orig": SET_HOOK_ORIG.hex(), "new": set_hook.hex()},
        },
        "cache_addr": f"0x{CACHE_ADDR:X}",
        "elec_value": ELEC,
        "known_sha256": SHA_PATCHED,
    }
    (outdir / "gated.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

    diff = sum(1 for a, b in zip(data, bytes(args.so.read_bytes())) if a != b)
    blocks = sorted({i - i % 1024 for i, (a, b)
                     in enumerate(zip(data, args.so.read_bytes())) if a != b})

    print()
    print(f"  输出 {outdir}")
    print(f"  CP钩子   {cp_hook.hex()}")
    print(f"  Set钩子  {set_hook.hex()}")
    print(f"  差异字节 {diff}，涉及块 {[f'0x{b:06X}' for b in blocks]}")
    print(f"  整文件 SHA256 {out_sha}")
    known = [k for k, v in SHA_PATCHED.items() if v == out_sha]
    print(f"  {'与记录一致：' + known[0] if known else '（未记录的新 SHA，确认后可加进 SHA_PATCHED）'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())