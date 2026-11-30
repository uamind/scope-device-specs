#!/usr/bin/env python3
"""scope-device-specs：数据校验与 manifest 重新生成。

本仓库是规格数据的唯一真源：客户端只读，写入只走 PR。CI 里跑两件事：

    python tools/rebuild_manifest.py --check   # 校验：磁盘数据 vs manifest.json / SHA256SUMS
    python tools/rebuild_manifest.py --write   # 重新生成 manifest.json 与 SHA256SUMS

--check 做的事：
  1. 遍历 models/ schema/ shells/ versions/，拒绝缺失、多余、无法解析的文件；
  2. 逐条解析 jsonl / json，记录数、字节数、sha256 与 manifest 对齐；
  3. 重新汇总 counts（机型 / 变体 / 壳 / 版本池）；
  4. 不变量：机型 id 全局唯一；android 分片满足 sha256(model.id)[:8] % shards == 分片序号；
  5. SHA256SUMS 与 manifest.files 完全一致。

--write 默认只重算派生字段，保持 generated_at / generator 不变，
因此「数据没改 -> 重新生成 -> 字节不变」。发布时加 --stamp 刷新 generated_at，
加 --data-version 覆盖版本号。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

DATASET = "scope-device-specs"
MANIFEST_NAME = "manifest.json"
SUMS_NAME = "SHA256SUMS"
SCHEMA_FILES = ("model.schema.json", "shell.schema.json", "version.schema.json")
PLATFORMS = ("android", "ios")
CHANNELS = ("stable", "beta")
CST = timezone(timedelta(hours=8))


class SpecError(RuntimeError):
    """数据不合法：CLI 捕获后以退出码 1 结束，不做静默修补。"""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rel(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def parse_json(raw: bytes, label: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SpecError(f"{label} 不是合法 UTF-8 JSON：{exc}") from exc


def read_jsonl(path: Path, label: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise SpecError(f"{label}:{lineno} 不是合法 JSON：{exc.msg}") from exc
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            raise SpecError(f"{label}:{lineno} 缺字符串 id 字段")
        rows.append(row)
    if not rows:
        raise SpecError(f"{label} 没有任何记录")
    return rows


def variants_of(model: dict[str, Any]) -> list[Any]:
    os_block = model.get("os")
    if not isinstance(os_block, dict):
        return []
    variants = os_block.get("variants")
    return variants if isinstance(variants, list) else []


def collect(root: Path) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    """扫描数据目录，返回 (manifest.files 形状的条目, 每个 jsonl 的解析结果)。"""
    entries: list[dict[str, Any]] = []
    rows_by_path: dict[str, list[dict[str, Any]]] = {}
    seen: set[str] = set()

    def add(path: Path, kind: str, *, platform: str | None = None,
            records: int | None = None, app: str | None = None) -> None:
        name = rel(path, root)
        if name in seen:
            raise SpecError(f"文件重复登记：{name}")
        seen.add(name)
        data = path.read_bytes()
        item: dict[str, Any] = {
            "path": name,
            "kind": kind,
            "bytes": len(data),
            "sha256": sha256_hex(data),
        }
        if platform is not None:
            item["platform"] = platform
        if records is not None:
            item["records"] = records
        if app is not None:
            item["app"] = app
        entries.append(item)

    models_root = root / "models"
    if not models_root.is_dir():
        raise SpecError("缺少 models/ 目录")
    for item in sorted(models_root.iterdir()):
        if item.is_file():
            raise SpecError(f"models/ 下不允许散落文件：{rel(item, root)}")
        if item.name not in PLATFORMS:
            raise SpecError(f"未知平台目录：models/{item.name}")
    for platform in PLATFORMS:
        platform_dir = models_root / platform
        if not platform_dir.is_dir():
            raise SpecError(f"缺少 models/{platform}/ 目录")
        for item in sorted(platform_dir.iterdir()):
            if item.is_dir():
                raise SpecError(f"models/{platform}/ 下不允许子目录：{item.name}")
            if item.suffix != ".jsonl":
                raise SpecError(f"models/{platform}/ 下只允许 .jsonl：{item.name}")
            rows = read_jsonl(item, rel(item, root))
            rows_by_path[rel(item, root)] = rows
            add(item, "models", platform=platform, records=len(rows))

    schema_dir = root / "schema"
    if not schema_dir.is_dir():
        raise SpecError("缺少 schema/ 目录")
    names = sorted(p.name for p in schema_dir.iterdir() if p.is_file())
    if names != sorted(SCHEMA_FILES):
        raise SpecError(f"schema/ 应恰好包含 {list(SCHEMA_FILES)}，实际 {names}")
    for name in SCHEMA_FILES:
        path = schema_dir / name
        doc = parse_json(path.read_bytes(), rel(path, root))
        if not isinstance(doc, dict) or not isinstance(doc.get("$schema"), str):
            raise SpecError(f"{rel(path, root)} 不像 JSON Schema（缺 $schema 字符串）")
        keys = {"properties", "oneOf", "anyOf", "allOf", "$defs", "items"}
        if not keys & set(doc):
            raise SpecError(f"{rel(path, root)} 不像 JSON Schema（缺 properties/oneOf/$defs 等关键字）")
        add(path, "schema")

    for kind in ("shells", "versions"):
        directory = root / kind
        if not directory.is_dir():
            raise SpecError(f"缺少 {kind}/ 目录")
        strays = [p.name for p in sorted(directory.iterdir()) if p.is_file() and p.suffix != ".json"]
        if strays:
            raise SpecError(f"{kind}/ 下只允许 .json：{strays}")
        files = sorted(directory.glob("*.json"))
        if not files:
            raise SpecError(f"{kind}/ 下没有任何 .json")
        for path in files:
            label = rel(path, root)
            doc = parse_json(path.read_bytes(), label)
            if not isinstance(doc, dict):
                raise SpecError(f"{label} 顶层必须是对象")
            app = path.stem
            if doc.get("app") != app:
                raise SpecError(f"{label} 的 app={doc.get('app')!r} 与文件名 {app!r} 不一致")
            if kind == "shells":
                items = doc.get("shells")
                if not isinstance(items, list) or not items:
                    raise SpecError(f"{label} 缺非空 shells 数组")
                records = len(items)
            else:
                android = doc.get("android")
                pool = android.get("pool") if isinstance(android, dict) else None
                if not isinstance(pool, list) or not pool:
                    raise SpecError(f"{label} 缺非空 android.pool 数组")
                records = len(pool)
            add(path, kind, records=records, app=app)

    entries.sort(key=lambda entry: entry["path"])
    return entries, rows_by_path


def compute_counts(entries: list[dict[str, Any]],
                   rows_by_path: dict[str, list[dict[str, Any]]]) -> dict[str, int]:
    totals = {"models": 0, "variants": 0}
    per_platform = {platform: {"models": 0, "variants": 0} for platform in PLATFORMS}
    shells = 0
    pools = 0
    for item in entries:
        kind = item["kind"]
        if kind == "models":
            rows = rows_by_path[item["path"]]
            variant_total = sum(len(variants_of(row)) for row in rows)
            totals["models"] += len(rows)
            totals["variants"] += variant_total
            bucket = per_platform[item["platform"]]
            bucket["models"] += len(rows)
            bucket["variants"] += variant_total
        elif kind == "shells":
            shells += int(item.get("records") or 0)
        elif kind == "versions":
            pools += 1
    return {
        "models": totals["models"],
        "variants": totals["variants"],
        "models_android": per_platform["android"]["models"],
        "models_ios": per_platform["ios"]["models"],
        "variants_android": per_platform["android"]["variants"],
        "variants_ios": per_platform["ios"]["variants"],
        "shells": shells,
        "version_pools": pools,
    }


def check_invariants(manifest: dict[str, Any], entries: list[dict[str, Any]],
                     rows_by_path: dict[str, list[dict[str, Any]]]) -> None:
    owner: dict[str, str] = {}
    for item in entries:
        if item["kind"] != "models":
            continue
        for row in rows_by_path[item["path"]]:
            model_id = row["id"]
            if model_id in owner:
                raise SpecError(f"机型 id 重复：{model_id}（{owner[model_id]} 与 {item['path']}）")
            owner[model_id] = item["path"]

    shards = (manifest.get("shards") or {}).get("models_android")
    if manifest.get("kind") != "full" or not isinstance(shards, int) or shards <= 0:
        return
    if shards & (shards - 1):
        raise SpecError(f"shards.models_android={shards} 必须是 2 的幂")
    for item in entries:
        if item["kind"] != "models" or item.get("platform") != "android":
            continue
        stem = Path(item["path"]).stem
        try:
            index = int(stem, 16)
        except ValueError as exc:
            raise SpecError(f"android 分片名必须是十六进制：{item['path']}") from exc
        if not 0 <= index < shards:
            raise SpecError(f"分片序号越界：{item['path']}（shards={shards}）")
        for row in rows_by_path[item["path"]]:
            expected = int(sha256_hex(row["id"].encode("utf-8"))[:8], 16) % shards
            if expected != index:
                raise SpecError(f"{row['id']} 应落在分片 {expected:02x}，实际在 {item['path']}")


def render_sums(entries: list[dict[str, Any]]) -> str:
    return "\n".join(f"{item['sha256']}  {item['path']}" for item in entries) + "\n"


def render_manifest(payload: dict[str, Any]) -> bytes:
    return (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def diff_manifest(manifest: dict[str, Any], entries: list[dict[str, Any]],
                  counts: dict[str, int]) -> list[str]:
    problems: list[str] = []
    if manifest.get("schema_version") != 1:
        problems.append(f"schema_version 应为 1，实际 {manifest.get('schema_version')!r}")
    if manifest.get("dataset") != DATASET:
        problems.append(f"dataset 应为 {DATASET!r}，实际 {manifest.get('dataset')!r}")

    current = {item.get("path"): item for item in manifest.get("files") or [] if isinstance(item, dict)}
    actual = {item["path"]: item for item in entries}
    for path in sorted(set(current) - set(actual)):
        problems.append(f"manifest 登记了不存在的文件：{path}")
    for path in sorted(set(actual) - set(current)):
        problems.append(f"manifest 漏登记文件：{path}")
    for path in sorted(set(actual) & set(current)):
        keys = set(actual[path]) | set(current[path])
        for key in sorted(keys):
            if current[path].get(key) != actual[path].get(key):
                problems.append(
                    f"{path}: {key} manifest={current[path].get(key)!r} 磁盘={actual[path].get(key)!r}"
                )
    if manifest.get("counts") != counts:
        problems.append(f"counts 不一致：manifest={manifest.get('counts')!r} 重算={counts!r}")
    return problems


def rebuild_payload(manifest: dict[str, Any], entries: list[dict[str, Any]],
                    counts: dict[str, int], *, data_version: str | None,
                    channel: str | None, generator: str | None,
                    stamp: bool) -> dict[str, Any]:
    payload = dict(manifest)
    payload["counts"] = counts
    payload["files"] = entries
    if payload.get("kind") == "full":
        android_files = [
            item for item in entries
            if item["kind"] == "models" and item.get("platform") == "android"
        ]
        payload["shards"] = {"models_android": len(android_files)}
    if data_version:
        payload["data_version"] = data_version
    if channel:
        payload["channel"] = channel
    if generator:
        payload["generator"] = generator
    if stamp:
        payload["generated_at"] = datetime.now(CST).replace(microsecond=0).isoformat()
    return payload


def load_manifest(root: Path) -> dict[str, Any]:
    path = root / MANIFEST_NAME
    if not path.is_file():
        raise SpecError(f"缺少 {MANIFEST_NAME}：请先从主仓库 dist/spec-pack 同步")
    doc = parse_json(path.read_bytes(), MANIFEST_NAME)
    if not isinstance(doc, dict):
        raise SpecError(f"{MANIFEST_NAME} 顶层必须是对象")
    return doc


def cmd_check(root: Path) -> int:
    manifest = load_manifest(root)
    entries, rows_by_path = collect(root)
    counts = compute_counts(entries, rows_by_path)
    check_invariants(manifest, entries, rows_by_path)

    problems = diff_manifest(manifest, entries, counts)
    sums_path = root / SUMS_NAME
    expected = render_sums(entries)
    if not sums_path.is_file():
        problems.append(f"缺少 {SUMS_NAME}")
    elif sums_path.read_text(encoding="utf-8") != expected:
        problems.append(f"{SUMS_NAME} 与磁盘数据不一致（内容或顺序）")

    if problems:
        print(f"FAIL  {root}  {len(problems)} 个问题：", file=sys.stderr)
        for item in problems:
            print(f"  ::error::{item}", file=sys.stderr)
        return 1

    print(
        f"OK  {root}  files={len(entries)} models={counts['models']} "
        f"variants={counts['variants']} shells={counts['shells']} "
        f"pools={counts['version_pools']} data_version={manifest.get('data_version')}"
    )
    return 0


def cmd_write(root: Path, args: argparse.Namespace) -> int:
    manifest = load_manifest(root)
    entries, rows_by_path = collect(root)
    counts = compute_counts(entries, rows_by_path)
    check_invariants(manifest, entries, rows_by_path)

    payload = rebuild_payload(
        manifest, entries, counts,
        data_version=args.data_version, channel=args.channel,
        generator=args.generator, stamp=args.stamp,
    )
    data = render_manifest(payload)
    (root / MANIFEST_NAME).write_bytes(data)
    (root / SUMS_NAME).write_text(render_sums(entries), encoding="utf-8")

    print(
        f"WROTE  {root / MANIFEST_NAME}  {len(data)} bytes  "
        f"data_version={payload.get('data_version')} files={len(entries)} "
        f"models={counts['models']} variants={counts['variants']}"
    )
    print(f"WROTE  {root / SUMS_NAME}  {len(entries)} 行")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="校验并生成 scope-device-specs 的 manifest.json / SHA256SUMS",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--root", type=Path, default=Path("."), help="仓库根目录（默认当前目录）")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="只校验（默认行为）")
    mode.add_argument("--write", action="store_true", help="重新生成 manifest.json 与 SHA256SUMS")
    parser.add_argument("--data-version", default=None, help="覆盖 data_version，如 2026.12.01.1")
    parser.add_argument("--channel", default=None, choices=CHANNELS, help="覆盖 channel")
    parser.add_argument("--generator", default=None, help="覆盖 generator 字段")
    parser.add_argument("--stamp", action="store_true", help="用当前时间刷新 generated_at")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    try:
        if args.write:
            return cmd_write(root, args)
        return cmd_check(root)
    except SpecError as exc:
        print(f"::error::spec-error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
