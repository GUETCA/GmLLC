# 快速上手

本页给出最常见任务的完整可运行片段。安装 GmLLC 后使用 `import gmllc`；如果直接从仓库源码目录运行，将 `gmllc` 替换为 `GmLLC` 即可。

## 0. 基本规则

```python
import gmllc
from gmllc import sm2, sm3, sm4, sm9, zuc

print(gmllc.version_str())   # 例如 GmSSL 3.2.0
```

- 二进制输入统一用 `bytes`，密钥/摘要/密文都是 `bytes` 或包含 `bytes` 的元组；
- 一次性接口简单直接；大消息可用 `*_init` / `*_update` / `*_finish` 流式接口；
- 底层失败通常抛 `NativeError`，参数边界错误抛 `ValueError`，类型错误抛 `TypeError`；
- 完整边界和官方库特殊行为见 [使用约定与注意事项](conventions.md)。

## 1. SM3：哈希、HMAC、KDF

```python
from gmllc import sm3

# 一次性哈希
ctx = sm3.sm3_init()
sm3.sm3_update(ctx, b"abc")
digest = sm3.sm3_finish(ctx)
print(digest.hex())

# 流式哈希（便捷类）
h = sm3.Sm3()
h.update(b"Hello, ")
h.update(b"GM/T!")
print(h.digest().hex())

# HMAC（key 支持 str 或 bytes-like）
ctx = sm3.sm3_hmac_init("secret-key")
sm3.sm3_hmac_update(ctx, b"message")
print(sm3.sm3_hmac_finish(ctx).hex())

# KDF（派生 32 字节密钥）
ctx = sm3.sm3_kdf_init(32)
sm3.sm3_kdf_update(ctx, b"shared-secret")
print(sm3.sm3_kdf_finish(ctx).hex())

# PBKDF2 与 HKDF
key = sm3.sm3_pbkdf2("password", b"8-byte-salt", 10000, 32)
salt = b"0123456789abcdef"
prk = sm3.sm3_hkdf_extract(salt, b"input-key-material")
okm = sm3.sm3_hkdf_expand(prk, b"info", 48)
```

## 2. SM4：CBC 与 GCM

```python
import gmllc
from gmllc import sm4

key = gmllc.rand_bytes(16)
iv = gmllc.rand_bytes(16)
msg = b"SM4 test message"

# CBC + PKCS#7 填充：加密用加密轮密钥，解密用解密轮密钥
enc_key = sm4.sm4_set_encrypt_key(key)
dec_key = sm4.sm4_set_decrypt_key(key)
ct = sm4.sm4_cbc_padding_encrypt(enc_key, iv, msg)
pt = sm4.sm4_cbc_padding_decrypt(dec_key, iv, ct)
assert pt == msg

# GCM 认证加密（iv 1..64 字节，taglen 12..16）
gcm_iv = gmllc.rand_bytes(12)
ct, tag = sm4.sm4_gcm_encrypt(enc_key, gcm_iv, b"aad", msg, 16)
pt = sm4.sm4_gcm_decrypt(enc_key, gcm_iv, b"aad", ct, tag)
assert pt == msg
```

也可以使用便捷类完成流式加解密：

```python
import gmllc
from gmllc import sm4

key = gmllc.rand_bytes(16)
iv = gmllc.rand_bytes(16)
msg = b"SM4 test message"

cbc = sm4.Sm4Cbc(key, iv, encrypt=True)
ct_stream = cbc.update(msg[:5]) + cbc.update(msg[5:]) + cbc.finish()

dec = sm4.Sm4Cbc(key, iv, encrypt=False)
pt_stream = dec.update(ct_stream) + dec.finish()
assert pt_stream == msg
```

CTR/OFB/CFB/CCM/XTS、CBC-MAC、CBC/CTR-SM3-HMAC 等见 [SM4 模块手册](sm4.md)。

## 3. SM2：密钥、签名与加密

```python
from gmllc import sm2, sm3

# 生成密钥对
key = sm2.sm2_key_generate()

# 对消息流式签名（自动计算 ZA 与 SM3 摘要）
ctx = sm2.sm2_sign_init(key)          # 默认 signer_id = "1234567812345678"
sm2.sm2_sign_update(ctx, b"Hello ")
sm2.sm2_sign_update(ctx, b"SM2!")
sig = sm2.sm2_sign_finish(ctx)        # DER 编码签名

# 流式验签
ctx = sm2.sm2_verify_init(key)
sm2.sm2_verify_update(ctx, b"Hello ")
sm2.sm2_verify_update(ctx, b"SM2!")
assert sm2.sm2_verify_finish(ctx, sig)

# 加解密（明文 1..255 字节，返回 DER 密文）
ct = sm2.sm2_encrypt(key, b"secret message")
assert sm2.sm2_decrypt(key, ct) == b"secret message"

# 只对已有 32 字节摘要签名/验签
digest_ctx = sm3.sm3_init()
sm3.sm3_update(digest_ctx, b"abc")
digest = sm3.sm3_finish(digest_ctx)
sig2 = sm2.sm2_sign(key, digest)
assert sm2.sm2_verify(key, digest, sig2)

# PEM 导入导出
pub_pem = sm2.sm2_public_key_info_to_pem(key)
pub_key = sm2.sm2_public_key_info_from_pem(pub_pem)
priv_pem = sm2.sm2_private_key_info_encrypt_to_pem(key, "passphrase")
priv_key = sm2.sm2_private_key_info_decrypt_from_pem("passphrase", priv_pem)
```

> 注意：`sm2_sign(key, digest)` / `sm2_verify(key, digest, sig)` 期望的是 **32 字节摘要**；`sm2_sign_init`/`sm2_verify_init` 才是直接接收原始消息并内部计算摘要的流式接口。

## 4. SM9：标识密码签名与加密

```python
from gmllc import sm9

identity = "alice@example.com"
msg = b"Hello SM9"

# 签名主密钥 → 用户签名密钥 → 签名/验签
msk = sm9.sm9_sign_master_key_generate()
usk = sm9.sm9_sign_master_key_extract_key(msk, identity)

ctx = sm9.sm9_sign_init()
sm9.sm9_sign_update(ctx, msg)
sig = sm9.sm9_sign_finish(ctx, usk)

ctx = sm9.sm9_verify_init()
sm9.sm9_verify_update(ctx, msg)
assert sm9.sm9_verify_finish(ctx, sig, msk, identity)

# 加密主密钥 → 用户加密密钥 → 加密/解密
emk = sm9.sm9_enc_master_key_generate()
uek = sm9.sm9_enc_master_key_extract_key(emk, identity)
ct = sm9.sm9_encrypt(emk, identity, msg)
assert sm9.sm9_decrypt(uek, identity, ct) == msg
```

密钥交换、KEM、DER/PEM 导入导出见 [SM9 模块手册](sm9.md)。

## 5. ZUC：流密码与 MAC

```python
from gmllc import zuc

key = bytes(range(16))
iv = bytes(range(16, 32))
msg = b"ZUC stream cipher message"

# ZUC-128 流式加解密
enc = zuc.Zuc(key, iv)
ct = enc.update(msg[:8]) + enc.update(msg[8:]) + enc.finish()
dec = zuc.Zuc(key, iv)
pt = dec.update(ct) + dec.finish()
assert pt == msg

# ZUC-128 MAC
mac_ctx = zuc.ZUC_MAC_CTX()
zuc.zuc_mac_init(mac_ctx, key, iv)
zuc.zuc_mac_update(mac_ctx, msg)
mac = zuc.zuc_mac_finish(mac_ctx, b"", 0)   # 4 字节
assert len(mac) == 4
```

## 6. 常用任务速查

| 用途 | 调用 |
| --- | --- |
| 生成随机密钥/IV | `gmllc.rand_bytes(n)` |
| 计算摘要 | `sm3.sm3_init` → `sm3_update` → `sm3_finish`，或用 `sm3.Sm3` |
| 对消息签名 | `sm2.sm2_sign_init/update/finish`（或 `sm9.sm9_sign_init/update/finish`） |
| 对摘要签名 | `sm2.sm2_sign(key, 32字节摘要)` |
| AEAD 加密 | `sm4.sm4_gcm_encrypt(...)` 或 `sm4.Sm4Gcm` |
| 导入导出密钥 | SM2/SM9 的 `*_to_der` / `*_from_der`、`*_to_pem` / `*_from_pem` |
| 查看函数参数说明 | `help(gmllc.sm4.sm4_gcm_encrypt)` 或查 [API 文档](index.md#文档导航) |
