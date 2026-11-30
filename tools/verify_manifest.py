#!/usr/bin/env python3
"""离线验签：manifest.json + manifest.sig + 公钥，通过返回 0，不通过返回 1。

只读公钥、不碰私钥，不需要 CI、也不需要 cryptography（装不上自动走 openssl），
所以把仓库 clone 下来就能自己核对发布物的真伪：

    tools/verify_manifest.py --public-key keys/spec-signing-public.pem
    tools/verify_manifest.py --public-key pub.pem --manifest manifest.json \
        --sig manifest.sig --expect-key-id specs-2026

校验的是 manifest.json 的**原始字节**：改一个字节、重排 JSON、加个换行，都会验签失败。

退出码：0 通过 / 1 不通过（签名不匹配、key_id 不符、签名文件格式错）/ 2 环境问题。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sign_manifest import SigningError, verify_files  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="离线校验 manifest.json 的 ECDSA P-256 分离签名",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--public-key", type=Path, required=True, help="EC P-256 公钥 PEM")
    parser.add_argument("--manifest", type=Path, default=Path("manifest.json"))
    parser.add_argument("--sig", type=Path, default=Path("manifest.sig"))
    parser.add_argument("--expect-key-id", default=None, help="要求签名里的 key_id 等于该值")
    args = parser.parse_args(argv)

    try:
        ok, message = verify_files(args.manifest, args.sig, args.public_key, args.expect_key_id)
    except SigningError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 2

    if ok:
        print(message)
        return 0
    print(f"::error::{message}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
