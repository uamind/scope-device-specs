# keys/

客户端与 CI 共用的验签公钥放这里：

- `spec-signing-public.pem`：EC P-256 公钥 PEM，与 Secrets 里的 `SPEC_SIGNING_KEY_PEM` 配对。

只放公钥。`.gitignore` 挡掉所有 `*.pem`，`keys/*-public.pem` 是唯一白名单。

生成一对新密钥（在本机离线执行，私钥直接进 Secrets，然后删掉）：

```bash
openssl ecparam -name prime256v1 -genkey -noout -out /tmp/spec-signing.pem
openssl ec -in /tmp/spec-signing.pem -pubout -out keys/spec-signing-public.pem
gh secret set SPEC_SIGNING_KEY_PEM < /tmp/spec-signing.pem
rm -f /tmp/spec-signing.pem
```
