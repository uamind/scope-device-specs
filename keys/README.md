# keys/

签名密钥的**公钥仓库位**。私钥永不入库。

## 现在有什么

- `spec-signing-public.pem`（待加入）：EC P-256 公钥 PEM，与 GitHub Secrets 里的 `SPEC_SIGNING_KEY_PEM` 配对；
  客户端与 CI 共用，`tools/verify_manifest.py` 也读它。
- `.gitignore` 挡掉一切 `*.pem` / `*.key` / `*.p12`，只放行 `keys/*-public.pem`。

## 生成一对新密钥

在本机离线执行，私钥只出现在 `/tmp`，随后直接进 Secrets：

```bash
openssl ecparam -name prime256v1 -genkey -noout -out /tmp/spec-signing.pem
openssl ec -in /tmp/spec-signing.pem -pubout -out keys/spec-signing-public.pem
gh secret   set SPEC_SIGNING_KEY_PEM < /tmp/spec-signing.pem
gh variable set SPEC_SIGNING_KEY_ID  --body specs-2026
rm -f /tmp/spec-signing.pem
```

- `SPEC_SIGNING_KEY_ID` 写进 `manifest.sig` 的 `key_id`，客户端按它选公钥；默认 `specs-2026`。
- 生成后立刻自检（不依赖 CI）：

```bash
tools/sign_manifest.py sign --key /tmp/spec-signing.pem --key-id specs-2026 --out /tmp/check.sig
tools/verify_manifest.py --public-key keys/spec-signing-public.pem --sig /tmp/check.sig
```

## 轮换（换 key_id，不中断客户端）

1. **先发公钥**：新私钥生成后，把新公钥存成 `keys/spec-signing-public-<new-id>.pem`，
   `key_id` 用新值（如 `specs-2027`），PR 合入。客户端这一版要能「按 key_id 选公钥」，同时接受旧 + 新。
2. **再换签名**：`SPEC_SIGNING_KEY_PEM` 换成新私钥、`SPEC_SIGNING_KEY_ID` 换成新 key_id，跑一次 `publish`。
   此后新 `manifest.sig` 都是新 key_id；旧 Release 的签名仍能用旧公钥验。
3. **收尾**：等在用客户端都认识新 key_id（看更新率 / Release 下载）后，删旧公钥，`min_client` 相应上调。

整个过程中「旧签名仍可验、新签名用新 key」，没有无法验签的窗口。

## 私钥泄漏怎么处置

1. 立刻删除 GitHub Secrets 里的 `SPEC_SIGNING_KEY_PEM`，`SPEC_SIGNING_KEY_ID` 升一位；
2. 生成新密钥对，公钥按上面的流程入库；
3. 重跑 `publish` 生成新 `manifest.sig` 并发布新 Release；旧 tag 的产物在 Release notes 里标注不可信；
4. 客户端 `min_client` 上调到认识新 key_id 的版本，拒绝旧 key_id 的签名。
