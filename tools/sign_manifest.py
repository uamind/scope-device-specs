#!/usr/bin/env python3
"""manifest.json 的 ECDSA P-256 分离签名 / 验签。

签名格式与主仓库 tools/build_spec_pack.py 一致，客户端直接消费：

    {"alg":"ecdsa-p256-sha256","key_id":"specs-2026","value":"<base64(r||s, 各 32 字节)>"}

value 覆盖 manifest.json 的**原始字节**：不做 JSON 规范化、不重排字段、不去空白，
客户端必须对下载到的字节直接验签（改一个字节就会验签失败）。

用法：
    tools/sign_manifest.py sign   --key /secure/spec-signing.pem --key-id specs-2026
    tools/sign_manifest.py verify --public-key keys/spec-signing-public.pem

实现优先用 cryptography；没装就自动回退到 openssl 命令行（macOS / Linux / GitHub runner 都自带）：

    python3 -m pip install -r tools/requirements.txt   # 可选，装了就走纯 Python 路径

私钥只在 CI 的 $RUNNER_TEMP 里落地，跑完即删；仓库内绝不出现私钥。
退出码：0 成功 / 1 验签不通过 / 2 参数或环境问题。
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ALG = "ecdsa-p256-sha256"
RAW_SIG_LEN = 64

try:  # 可选依赖：装了就优先用，没装走 openssl
    from cryptography.exceptions import InvalidSignature as _InvalidSignature
    from cryptography.hazmat.primitives import hashes as _hashes
    from cryptography.hazmat.primitives import serialization as _serialization
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature as _decode_dss,
    )
    from cryptography.hazmat.primitives.asymmetric.utils import (
        encode_dss_signature as _encode_dss,
    )

    _HAVE_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - 取决于运行环境
    _HAVE_CRYPTOGRAPHY = False


class SigningError(RuntimeError):
    """环境或密钥问题：CLI 以退出码 2 结束（「验签不通过」是 1，两回事）。"""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def backend() -> str:
    if _HAVE_CRYPTOGRAPHY:
        return "cryptography"
    if shutil.which("openssl"):
        return "openssl"
    raise SigningError(
        "需要 cryptography 或 openssl 之一：python3 -m pip install -r tools/requirements.txt"
    )


def read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise SigningError(f"读不到 {path}：{exc.strerror or exc}") from exc


def der_encode(r: int, s: int) -> bytes:
    """(r, s) -> DER ECDSA-Sig-Value，供 openssl 验签使用。"""

    def integer(value: int) -> bytes:
        raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return b"\x02" + bytes([len(raw)]) + raw

    body = integer(r) + integer(s)
    return b"\x30" + bytes([len(body)]) + body


def der_decode(der: bytes) -> tuple[int, int]:
    """DER ECDSA-Sig-Value -> (r, s)，解析 openssl 的签名输出。"""
    if len(der) < 8 or der[0] != 0x30:
        raise SigningError("openssl 输出的不是 DER 签名")
    offset = 2
    if der[1] & 0x80:
        offset += der[1] & 0x7F
    values: list[int] = []
    while len(values) < 2:
        if offset + 2 > len(der) or der[offset] != 0x02:
            raise SigningError("DER 签名结构不合法")
        length = der[offset + 1]
        start = offset + 2
        if start + length > len(der):
            raise SigningError("DER 签名长度越界")
        values.append(int.from_bytes(der[start:start + length], "big"))
        offset = start + length
    return values[0], values[1]


def sign_bytes(manifest: bytes, key_path: Path) -> bytes:
    """对原始字节签名，返回 64 字节 r||s。"""
    if _HAVE_CRYPTOGRAPHY:
        raw_key = read_bytes(key_path)
        try:
            key = _serialization.load_pem_private_key(raw_key, password=None)
        except (ValueError, TypeError) as exc:
            raise SigningError(f"{key_path} 不是可用的 PEM 私钥：{exc}") from exc
        if not isinstance(key, _ec.EllipticCurvePrivateKey):
            raise SigningError("签名私钥必须是 EC 私钥")
        if not isinstance(key.curve, _ec.SECP256R1):
            raise SigningError(f"曲线必须是 P-256（secp256r1），实际 {key.curve.name}")
        der = key.sign(manifest, _ec.ECDSA(_hashes.SHA256()))
        r, s = _decode_dss(der)
    else:
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(key_path)],
            input=manifest,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            detail = proc.stderr.decode("utf-8", "replace").strip()
            raise SigningError(f"openssl 签名失败：{detail}")
        r, s = der_decode(proc.stdout)
    if r.bit_length() > 256 or s.bit_length() > 256:
        raise SigningError("私钥不是 P-256 曲线（r/s 超过 256 位）")
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_bytes(manifest: bytes, raw: bytes, public_key: Path) -> bool:
    """校验 64 字节 r||s 是否覆盖 manifest 原始字节。"""
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:], "big")
    if _HAVE_CRYPTOGRAPHY:
        raw_key = read_bytes(public_key)
        try:
            key = _serialization.load_pem_public_key(raw_key)
        except (ValueError, TypeError) as exc:
            raise SigningError(f"{public_key} 不是可用的 PEM 公钥：{exc}") from exc
        if not isinstance(key, _ec.EllipticCurvePublicKey):
            raise SigningError("验签公钥必须是 EC 公钥")
        try:
            key.verify(_encode_dss(r, s), manifest, _ec.ECDSA(_hashes.SHA256()))
            return True
        except _InvalidSignature:
            return False

    if not public_key.is_file():
        raise SigningError(f"读不到公钥 {public_key}")
    with tempfile.NamedTemporaryFile(suffix=".der") as handle:
        handle.write(der_encode(r, s))
        handle.flush()
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(public_key), "-signature", handle.name],
            input=manifest,
            capture_output=True,
            check=False,
        )
    return proc.returncode == 0


def read_signature_document(path: Path) -> dict:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SigningError(f"读不到 {path}：{exc.strerror or exc}") from exc
    except json.JSONDecodeError as exc:
        raise SigningError(f"{path} 不是合法 JSON：{exc.msg}") from exc
    if not isinstance(document, dict):
        raise SigningError(f"{path} 顶层必须是对象")
    return document


def verify_files(
    manifest_path: Path,
    sig_path: Path,
    public_key_path: Path,
    expect_key_id: str | None = None,
) -> tuple[bool, str]:
    """返回 (是否通过, 说明)。文件缺失 / 格式坏抛 SigningError，签名不匹配返回 False。"""
    manifest = read_bytes(manifest_path)
    if not manifest:
        return False, f"{manifest_path} 是空文件"
    document = read_signature_document(sig_path)

    if document.get("alg") != ALG:
        return False, f"alg 应为 {ALG}，实际 {document.get('alg')!r}"
    if expect_key_id and document.get("key_id") != expect_key_id:
        return False, f"key_id 应为 {expect_key_id!r}，实际 {document.get('key_id')!r}"
    try:
        raw = base64.b64decode(document.get("value") or "", validate=True)
    except (binascii.Error, ValueError):
        return False, "value 不是合法 base64"
    if len(raw) != RAW_SIG_LEN:
        return False, f"签名应为 {RAW_SIG_LEN} 字节（r||s），实际 {len(raw)}"

    if not verify_bytes(manifest, raw, public_key_path):
        return False, "验签失败：签名与 manifest.json 原始字节不匹配（内容被改过或公钥不对）"
    return True, (
        f"VERIFIED  {manifest_path}  key_id={document.get('key_id')}  "
        f"sha256={sha256_hex(manifest)}  backend={backend()}"
    )


def cmd_sign(args: argparse.Namespace) -> int:
    manifest = read_bytes(args.manifest)
    if not manifest:
        raise SigningError(f"{args.manifest} 是空文件")
    raw = sign_bytes(manifest, args.key)
    document = {
        "alg": ALG,
        "key_id": args.key_id,
        "value": base64.b64encode(raw).decode("ascii"),
    }
    args.out.write_text(json.dumps(document, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"SIGNED  {args.manifest} -> {args.out}  key_id={args.key_id}  "
        f"sha256={sha256_hex(manifest)}  backend={backend()}"
    )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    ok, message = verify_files(args.manifest, args.sig, args.public_key, args.expect_key_id)
    if ok:
        print(message)
        return 0
    print(f"::error::{message}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="manifest.json ECDSA P-256 签名 / 验签（对原始字节）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sign = sub.add_parser("sign", help="生成 manifest.sig")
    sign.add_argument("--key", type=Path, required=True, help="EC P-256 私钥 PEM（CI 由 Secrets 落盘）")
    sign.add_argument("--key-id", default="specs-2026", help="签名里的 key_id，轮换时换新值")
    sign.add_argument("--manifest", type=Path, default=Path("manifest.json"))
    sign.add_argument("--out", type=Path, default=Path("manifest.sig"))
    sign.set_defaults(func=cmd_sign)

    verify = sub.add_parser("verify", help="用公钥验签（等价于 tools/verify_manifest.py）")
    verify.add_argument("--public-key", type=Path, required=True)
    verify.add_argument("--manifest", type=Path, default=Path("manifest.json"))
    verify.add_argument("--sig", type=Path, default=Path("manifest.sig"))
    verify.add_argument("--expect-key-id", default=None)
    verify.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except SigningError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
