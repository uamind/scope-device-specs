# SCOPE device specs

> [English](README.md) · **简体中文**

<p align="center">
  <a href="LICENSE"><img alt="License: CC BY 4.0" src="https://img.shields.io/badge/license-CC--BY--4.0-lightgrey.svg"></a>
  <a href="https://github.com/uamind/scope-device-specs/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/uamind/scope-device-specs?style=social"></a>
  <a href="https://github.com/uamind/scope-device-specs/commits/main"><img alt="Last commit" src="https://img.shields.io/github/last-commit/uamind/scope-device-specs"></a>
  <img alt="data_version" src="https://img.shields.io/badge/dynamic/json?url=https://raw.githubusercontent.com/uamind/scope-device-specs/main/manifest.json&query=%24.data_version&label=data_version&color=blue">
</p>

SCOPE 巡界的机型规格数据仓库。桌面端与 Android APK 共用同一份 manifest 拉取更新；
客户端只读，写入只发生在本仓库的 PR 流程里。

## 当前数据

| 项 | 值 |
|---|---|
| data_version | 2026.11.30.1 |
| models | 692（Android 671 / iOS 21） |
| variants | 969（Android 851 / iOS 118） |
| shells | 9 条，覆盖 5 个 App |
| files | 30 个 |

## 目录

- `manifest.json`：客户端唯一入口，列出每个文件的 `sha256` / `bytes` / `records`。
- `manifest.sig`：ECDSA P-256 分离签名，覆盖 `manifest.json` 的原始字节（CI 生成）。
- `models/android/NN.jsonl`：16 个分片，按 `sha256(model.id)` 前缀分桶。
- `shells/`、`versions/`：UA 壳文法与各 App 版本池。
- `schema/`：机型 / 壳 / 版本池的 JSON Schema。
- `SHA256SUMS`：所有数据文件的摘要，`sha256sum -c SHA256SUMS` 可直接校验。
- `tools/`：`rebuild_manifest.py`（校验 / 重算 manifest 与摘要）、`sign_manifest.py`（签名 / 验签）、`verify_manifest.py`（离线验签，不碰私钥）、`requirements.txt`（签名用的可选依赖）。
- `.github/workflows/publish.yml`：CI 校验 → 生成 manifest → 签名 → 打 tag → 发布 Release。

## 客户端怎么拉

1. `GET <base>/manifest.json`（带 `If-None-Match`）。
2. 比较 `data_version`，只下载 `files[].sha256` 变化的文件。
3. 校验 sha256 → 验签 → 落盘 → 原子切换。

镜像只需同步仓库内容；客户端支持 jsDelivr / Gitee raw / 自建对象存储。

## 怎么发布新版本

数据改动只走 PR；正式签名由 `.github/workflows/publish.yml` 生成，本机不落私钥。

1. 改 `models/` 或 `shells/`、`versions/`，每条记录必须带 `sources` 与 `evidence`。
2. 本地先跑同款校验，红了别推：

```bash
sha256sum -c SHA256SUMS
python3 tools/rebuild_manifest.py --check
```

数据改了就重算 manifest 与摘要（`--write` 只重算派生字段，数据没动则输出字节不变）：

```bash
python3 tools/rebuild_manifest.py --write --data-version 2026.12.01.1 --stamp
```

3. PR 合入 main 后手动触发 Actions 的 `publish`：校验 → 生成 manifest → 用 Secrets 里的私钥签名 →
   回写 `manifest.json` / `manifest.sig` / `SHA256SUMS` → 打 tag `spec-<data_version>` →
   发布 Release（`spec-pack.tar.zst` + `spec-pack.tar.zst.sha256`）。

### 密钥与 Secrets

| 名称 | 类型 | 用途 |
|---|---|---|
| `SPEC_SIGNING_KEY_PEM` | Secret | EC P-256 私钥 PEM，只写进 `$RUNNER_TEMP`，签完立即删除 |
| `SPEC_SIGNING_KEY_ID` | Variable | 可选，签名里的 `key_id`，默认 `specs-2026` |

- 私钥永不入库：`.gitignore` 挡掉 `*.pem` / `*.key` / `*.p12` 等，CI 另有一步「仓库内无私钥」兜底。
- 公钥入库到 `keys/spec-signing-public.pem`（客户端与 CI 共用）；缺这个文件时发布流程只告警、不阻断。
- 签名格式：`{"alg":"ecdsa-p256-sha256","key_id":"…","value":"<base64(r||s)>"}`，覆盖 `manifest.json` 的原始字节。

## 签名与验签

`manifest.sig` 是对 `manifest.json` **原始字节**的 ECDSA P-256 / SHA-256 分离签名：

```json
{"alg":"ecdsa-p256-sha256","key_id":"specs-2026","value":"<base64(r||s，各 32 字节)>"}
```

| 动作 | 命令 |
|---|---|
| 签名（CI 用，私钥来自 Secrets） | `tools/sign_manifest.py sign --key spec-signing.pem --key-id specs-2026` |
| 离线验签（任意机器，只读公钥） | `tools/verify_manifest.py --public-key keys/spec-signing-public.pem` |

- 两个脚本都可直接执行（`#!/usr/bin/env python3` + 可执行位）；签名/验签优先用 `cryptography`，
  没装自动回退 `openssl` 命令行，所以标准环境零依赖也能跑。
- 验签看的是字节：改一个字符、重排 JSON、末尾多一个换行都会失败（不做任何 JSON 规范化）。
- 退出码：`0` 通过 / `1` 不通过（签名不匹配、`key_id` 不符、签名文件格式错）/ `2` 环境问题（缺公钥、两种后端都不可用）。
- 签名文件缺失时 CI 不阻断（只在 `keys/spec-signing-public.pem` 存在时校验），密钥生成 / 轮换 / 泄漏处置见 `keys/README.md`。

### 自测记录

2026-11-30 本机（macOS arm64 / Python 3.15.2 / openssl 4.1.0），密钥用 `openssl` 临时生成在 `/tmp`，跑完即删：

```text
$ openssl ecparam -name prime256v1 -genkey -noout -out /tmp/spec-selftest/priv.pem
$ openssl ec -in /tmp/spec-selftest/priv.pem -pubout -out /tmp/spec-selftest/pub.pem

$ ./tools/sign_manifest.py sign --key /tmp/spec-selftest/priv.pem --key-id selftest-2026 \
    --manifest manifest.json --out /tmp/spec-selftest/manifest.sig
SIGNED  manifest.json -> /tmp/spec-selftest/manifest.sig  key_id=selftest-2026  sha256=07b17924e64e…  backend=openssl

$ ./tools/verify_manifest.py --public-key /tmp/spec-selftest/pub.pem --sig /tmp/spec-selftest/manifest.sig
VERIFIED  manifest.json  key_id=selftest-2026  sha256=07b17924e64e…  backend=openssl   # exit 0

$ # 把 offset 100 的字节取反一位：0x0a -> 0x0b
$ ./tools/verify_manifest.py --public-key /tmp/spec-selftest/pub.pem \
    --manifest /tmp/spec-selftest/tampered.json --sig /tmp/spec-selftest/manifest.sig
::error::验签失败：签名与 manifest.json 原始字节不匹配（内容被改过或公钥不对）   # exit 1
```

| 用例 | 期望 | 实测 |
|---|---|---|
| 原文 + 正确公钥 | 通过 | `VERIFIED`，exit 0 |
| 改 1 字节（offset 100） | 失败 | `::error::验签失败…`，exit 1 |
| 只追加一个换行（JSON 语义不变） | 失败 | exit 1 |
| `--expect-key-id` 写错 | 失败 | `key_id 应为 'specs-2026'`，exit 1 |
| 换成另一把公钥 | 失败 | exit 1 |
| openssl 签名 → cryptography 验签 | 通过 | `backend=cryptography`，exit 0 |
| cryptography 签名 → openssl 验签 | 通过 | `backend=openssl`，exit 0 |
| 两种签名用 `openssl dgst -sha256 -verify` 独立复核 | 通过 | `Verified OK` ×2 |

## 许可证

本仓库的数据、Schema 与工具链以 **Creative Commons Attribution 4.0 International（CC BY 4.0）** 发布，全文见 [LICENSE](LICENSE)。

- 可自由复制、再分发与改编（含商用），只需署名、附协议链接并注明是否做过修改。
- 建议署名格式：“机型规格数据来自 SCOPE device specs（uamind/scope-device-specs），CC BY 4.0。”
- 按“现状”提供，不附带任何担保。

## Star 趋势

[![Star History Chart](https://api.star-history.com/svg?repos=uamind/scope-device-specs&type=Date)](https://star-history.com/#uamind/scope-device-specs&Date)

如果这份数据集帮你省了点事，点个 Star 能让更多人找到它。

