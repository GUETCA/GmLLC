# SM9 标识密码

`gmllc.sm9` 封装 GmSSL 3.2.0 的 SM9 标识签名/验签、加解密、KEM、密钥交换，以及 OID、算法标识、密钥/签名/密文的 DER/PEM/bytes 编解码和可读文本输出。

```python
from gmllc import sm9
```

## 常量

| 常量 | 值 | 说明 |
| --- | --- | --- |
| `SM9_HID_SIGN` | 1 | 签名/验签 HID |
| `SM9_HID_EXCH` | 2 | 密钥交换 HID |
| `SM9_HID_ENC` | 3 | 加密 HID |
| `SM9_HASH1_PREFIX` / `SM9_HASH2_PREFIX` | 1 / 2 | HASH1/HASH2 前缀字节 |
| `SM9_MAX_ID_SIZE` | 8191 | 身份最大字节数 |
| `SM9_MAX_PLAINTEXT_SIZE` | 255 | 明文最大字节数 |
| `SM9_MAX_CIPHERTEXT_SIZE` | 367 | 底层密文结构上限 |
| `SM9_SIGNATURE_SIZE` | 104 | 签名结构长度 |
| `SM9_SIGN_MASTER_PUBLIC_KEY_BYTES` | 129 | 签名主公钥原始字节数 |
| `SM9_ENC_MASTER_PUBLIC_KEY_BYTES` | 65 | 加密主公钥原始字节数 |

## 密钥结构概念

| 结构体 | 用途 | 生成/提取 |
| --- | --- | --- |
| `SM9_SIGN_MASTER_KEY` | 签名主密钥对（含主公钥） | `sm9_sign_master_key_generate()` |
| `SM9_SIGN_KEY` | 用户签名私钥 | `sm9_sign_master_key_extract_key(master, identity)` |
| `SM9_ENC_MASTER_KEY` | 加密主密钥对 | `sm9_enc_master_key_generate()` |
| `SM9_ENC_KEY` | 用户加密私钥 | `sm9_enc_master_key_extract_key(master, identity)` |
| `SM9_EXCH_MASTER_KEY` / `SM9_EXCH_KEY` | 密钥交换主密钥/用户密钥（结构与加密密钥相同，HID=0x02） | `sm9_exch_master_key_generate()` / `sm9_exch_master_key_extract_key(...)` |

> 签名/验签与加解密的 `mpk` 参数实际接收包含主公钥的主密钥结构（例如 `sm9_sign_master_key_generate()` 或 `sm9_enc_master_key_generate()` 返回的对象）；身份 `identity` 支持 `str` 或 bytes-like（编码后长度 1..8191 字节）。

## 核心 API 速查

| 功能 | 接口 | 返回值 |
| --- | --- | --- |
| 生成/提取签名密钥 | `sm9_sign_master_key_generate()`, `sm9_sign_master_key_extract_key(master, identity)` | 主密钥 / 用户签名私钥 |
| 流式签名/验签 | `sm9_sign_init()`, `sm9_sign_update(ctx, data)`, `sm9_sign_finish(ctx, key)`；`sm9_verify_init()`, `sm9_verify_update`, `sm9_verify_finish(ctx, sig, mpk, identity)` | DER 签名 / 验签结果 |
| 底层签名/验签 | `sm9_do_sign(key, sm3_ctx)`, `sm9_do_verify(mpk, identity, sm3_ctx, sig)` | `SM9_SIGNATURE` / 结果 |
| HASH1 | `sm9_z256_hash1(identity, hid)` | z256 |
| 生成/提取加密密钥 | `sm9_enc_master_key_generate()`, `sm9_enc_master_key_extract_key(master, identity)` | 主密钥 / 用户加密私钥 |
| 加密/解密 | `sm9_encrypt(mpk, identity, plaintext)` / `sm9_decrypt(key, identity, ciphertext)` | DER 密文 / 明文 |
| 底层加密/解密 | `sm9_do_encrypt(mpk, identity, plaintext)` → `(C1, c2, c3)`；`sm9_do_decrypt(key, identity, C1, c2, c3)` | 三元组 / 明文 |
| KEM | `sm9_kem_encrypt(mpk, identity, klen)` → `(kbuf, C)`；`sm9_kem_decrypt(key, identity, C, klen)` | 密钥+封装 / 解封密钥 |
| 密钥交换 | `sm9_exch_master_key_generate()`, `sm9_exch_master_key_extract_key()`；`sm9_exch_step_1A`、`sm9_exch_step_1B`、`sm9_exch_step_2A` | 见下方示例；`sm9_exch_step_2B()` 为占位接口 |
| OID/算法标识 | `sm9_oid_name(oid)`、`sm9_oid_from_name(name)`、`sm9_oid_to_der`、`sm9_oid_from_der`、`sm9_algor_to_der`、`sm9_algor_from_der` | 名称/整数/字节 |
| 密钥 DER/PEM | `sm9_sign_master_key_to_der`、`*_from_der`、`*_to_pem`、`*_from_pem`、`*_info_encrypt_to_der/pem`、`*_info_decrypt_from_der/pem` 等 | 字节串或密钥对象 |
| 公钥 bytes/PEM | `sm9_sign_master_public_key_to_bytes/from_bytes`、`sm9_enc_master_public_key_to_bytes/from_bytes` 等 | 原始串或对象 |
| 签名/密文编解码 | `sm9_signature_to_der(sig)`、`sm9_signature_from_der(data)`、`sm9_ciphertext_to_der(C1, c2, c3)`、`sm9_ciphertext_from_der(data)` | 字节串 / 结构 |
| 可读文本 | `sm9_sign_master_key_print`、`sm9_signature_print`、`sm9_ciphertext_print` 等 | `str` |

## 使用示例

### 签名与验签

```python
from gmllc import sm9

identity = "alice@example.com"
message = b"Hello, SM9!"

# 生成签名主密钥并提取用户签名私钥
sign_master = sm9.sm9_sign_master_key_generate()
sign_key = sm9.sm9_sign_master_key_extract_key(sign_master, identity)

# 流式签名（内部自动写入 HASH2 前缀 0x02）
ctx = sm9.sm9_sign_init()
sm9.sm9_sign_update(ctx, message[:6])
sm9.sm9_sign_update(ctx, message[6:])
sig = sm9.sm9_sign_finish(ctx, sign_key)       # DER 编码签名

ctx = sm9.sm9_verify_init()
sm9.sm9_verify_update(ctx, message)
assert sm9.sm9_verify_finish(ctx, sig, sign_master, identity)
```

### 加密与解密

```python
from gmllc import sm9

identity = "bob@example.com"
message = b"SM9 encryption test"

enc_master = sm9.sm9_enc_master_key_generate()
enc_key = sm9.sm9_enc_master_key_extract_key(enc_master, identity)

ct = sm9.sm9_encrypt(enc_master, identity, message)
assert sm9.sm9_decrypt(enc_key, identity, ct) == message

# 底层三元组
C1, c2, c3 = sm9.sm9_do_encrypt(enc_master, identity, message)
assert sm9.sm9_do_decrypt(enc_key, identity, C1, c2, c3) == message
```

### KEM 密钥封装

```python
from gmllc import sm9

identity = "carol@example.com"
enc_master = sm9.sm9_enc_master_key_generate()
enc_key = sm9.sm9_enc_master_key_extract_key(enc_master, identity)

klen = 32
kbuf, C = sm9.sm9_kem_encrypt(enc_master, identity, klen)
kbuf2 = sm9.sm9_kem_decrypt(enc_key, identity, C, klen)
assert kbuf == kbuf2 and len(kbuf) == klen
```

### 密钥交换

```python
from gmllc import sm9

idA = "alice@example.com"
idB = "bob@example.com"

exch_master = sm9.sm9_exch_master_key_generate()
keyA = sm9.sm9_exch_master_key_extract_key(exch_master, idA)
keyB = sm9.sm9_exch_master_key_extract_key(exch_master, idB)

# 1A：A 生成 RA 和临时值 rA
RA, rA = sm9.sm9_exch_step_1A(exch_master, idB)

# 1B：B 收到 RA 后生成 RB 并计算共享密钥 skB
RB, skB = sm9.sm9_exch_step_1B(exch_master, idA, idB, keyB, RA)

# 2A：A 用 rA、RA、RB 计算共享密钥 skA
skA = sm9.sm9_exch_step_2A(exch_master, idA, idB, keyA, rA, RA, RB)
assert skA == skB
```

> GmSSL 3.2.0 的 `sm9_exch_step_2B()` 是无参数占位声明（源码标注 To be continued），调用仅返回 1，不产生共享密钥；完整密钥交换使用上面 1A/1B/2A 流程。

### DER / PEM 导入导出

```python
from gmllc import sm9

master = sm9.sm9_sign_master_key_generate()

# DER 往返
der = sm9.sm9_sign_master_key_to_der(master)
master2 = sm9.sm9_sign_master_key_from_der(der)

# 加密 PEM 往返
pem = sm9.sm9_sign_master_key_info_encrypt_to_pem(master, "passphrase")
master3 = sm9.sm9_sign_master_key_info_decrypt_from_pem("passphrase", pem)

# 主公钥原始字节
pub_bytes = sm9.sm9_sign_master_public_key_to_bytes(master)
master_pub = sm9.sm9_sign_master_public_key_from_bytes(pub_bytes)
```

## 注意事项

- 底层 `sm9_do_sign` / `sm9_do_verify` 要求调用方先在 SM3 上下文中 update `bytes([sm9.SM9_HASH2_PREFIX])` 和消息，然后再传给 `sm9_do_sign`/`sm9_do_verify`；流式 `sm9_sign_init/sm9_verify_init` 已自动处理。
- `sm9_kem_encrypt`、`sm9_kem_decrypt`、`sm9_exch_step_1B`、`sm9_exch_step_2A` 的 `klen` 必须为正整数（底层 `klen=0` 会死循环）。
- SM9 支持空明文加解密（`sm9_encrypt` / `sm9_do_encrypt`）；`c2` 在 DER 密文中长度上限 255 字节；`sm9_do_decrypt` 的 `c3` 必须为 32 字节。
- `sm9_z256_hash1(identity, hid)` 的 `hid` 必须为 0..255 的整数。
- DER/PEM 解析要求输入被完整消费，多余尾随字节会抛出 `ValueError`。

完整签名见 [SM9 API 参考](api/sm9.md)；完整示例见 `examples/example_sm9.py`；低层数学见 [SM9 Z256 手册](sm9_z256.md)。
