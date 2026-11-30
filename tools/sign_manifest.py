#!/usr/bin/env python3
"""manifest.json 的 ECDSA P-256 分离签名 / 验签。

签名格式必须与主仓库 tools/build_spec_pack.py 保持一致，客户端直接消费：

    {"alg":"ecdsa-p256-sha256","key_id":"specs-2026","value":"<base64(r||s, 各 32 字节)>"}

用法：
    python tools/sign_manifest.py sign   --key /secure/spec-signing.pem --key-id specs-2026
    python tools/sign_manifest.py verify --public-key keys/spec-signing-public.pem

私钥只在 CI 的 $RUNNER_TEMP 里落地，跑完即删；仓库内绝不出现私钥。
退出码：0 成功 / 1 校验失败 / 2 参数或环境问题。
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import sys
from pathlib import Path

ALG = "ecdsa-p256-sha256"


def _crypto():
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        return hashes, serialization, ec, decode_dss_signature
    except ImportError:
        print(
            "::error::签名需要 cryptography：python -m pip install cryptography",
            file=sys.stderr,
        )
        raise SystemExit(2)


def split_signature(der: bytes) -> bytes:
    _, _, _, decode_dss_signature = _crypto()
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def load_private_key(path: Path):
    _, serialization, ec, _ = _crypto()
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        print("::error::签名私钥必须是 EC P-256", file=sys.stderr)
        raise SystemExit(2)
    if not isinstance(key.curve, ec.SECP256R1):
        print(f"::error::曲线必须是 SECP256R1，实际 {key.curve.name}", file=sys.stderr)
        raise SystemExit(2)
    return key


def load_public_key(path: Path):
    _, serialization, ec, _ = _crypto()
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, ec.EllipticCurvePublicKey):
        print("::error::验签公钥必须是 EC", file=sys.stderr)
        raise SystemExit(2)
    return key


def cmd_sign(args: argparse.Namespace) -> int:
    hashes, _, ec, _ = _crypto()
    manifest = args.manifest.read_bytes()
    if not manifest:
        print(f"::error::{args.manifest} 是空文件", file=sys.stderr)
        return 1
    key = load_private_key(args.key)
    der = key.sign(manifest, ec.ECDSA(hashes.SHA256()))
    raw = split_signature(der)
    document = {
        "alg": ALG,
        "key_id": args.key_id,
        "value": base64.b64encode(raw).decode("ascii"),
    }
    args.out.write_text(json.dumps(document, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"SIGNED  {args.manifest} -> {args.out}  key_id={args.key_id}  sha256={_digest(manifest)}")
    return 0


def _digest(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def cmd_verify(args: argparse.Namespace) -> int:
    hashes, _, ec, _ = _crypto()
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    manifest = args.manifest.read_bytes()
    document = json.loads(args.sig.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        print(f"::error::{args.sig} 顶层必须是对象", file=sys.stderr)
        return 1
    if document.get("alg") != ALG:
        print(f"::error::alg 应为 {ALG}，实际 {document.get('alg')!r}", file=sys.stderr)
        return 1
    if args.expect_key_id and document.get("key_id") != args.expect_key_id:
        print(
            f"::error::key_id 应为 {args.expect_key_id!r}，实际 {document.get('key_id')!r}",
            file=sys.stderr,
        )
        return 1
    try:
        raw = base64.b64decode(document.get("value") or "", validate=True)
    except (binascii.Error, ValueError):
        print("::error::value 不是合法 base64", file=sys.stderr)
        return 1
    if len(raw) != 64:
        print(f"::error::签名长度应为 64 字节（r||s），实际 {len(raw)}", file=sys.stderr)
        return 1

    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:], "big")
    key = load_public_key(args.public_key)
    try:
        key.verify(
            encode_dss_signature(r, s),
            manifest,
            ec.ECDSA(hashes.SHA256()),
        )
    except Exception as exc:  # InvalidSignature 及其子类
        print(f"::error::验签失败：{type(exc).__name__}", file=sys.stderr)
        return 1
    print(
        f"VERIFIED  {args.manifest}  key_id={document.get('key_id')}  "
        f"sha256={_digest(manifest)}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="manifest.json ECDSA P-256 签名 / 验签")
    sub = parser.add_subparsers(dest="command", required=True)

    sign = sub.add_parser("sign", help="生成 manifest.sig")
    sign.add_argument("--key", type=Path, required=True, help="EC P-256 私钥 PEM（CI 里由 Secrets 落盘）")
    sign.add_argument("--key-id", default="specs-2026")
    sign.add_argument("--manifest", type=Path, default=Path("manifest.json"))
    sign.add_argument("--out", type=Path, default=Path("manifest.sig"))
    sign.set_defaults(func=cmd_sign)

    verify = sub.add_parser("verify", help="用公钥验签")
    verify.add_argument("--public-key", type=Path, required=True)
    verify.add_argument("--manifest", type=Path, default=Path("manifest.json"))
    verify.add_argument("--sig", type=Path, default=Path("manifest.sig"))
    verify.add_argument("--expect-key-id", default=None)
    verify.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
