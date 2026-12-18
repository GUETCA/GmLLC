# SM2 公钥密码

`gmllc.sm2` 封装 GmSSL 3.2.0 的 SM2 密钥生成、签名/验签、加解密、ECDH、KDF 以及 DER/PEM 编解码和可读文本输出接口。

```python
from gmllc import sm2
```

## 常量

| 常量 | 值 | 说明 |
| --- | --- | --- |
| `SM2_DEFAULT_ID` | `"1234567812345678"` | 默认签名者 ID |
| `SM2_MAX_ID_LENGTH` | 8191 | signer_id 最大字节数 |
| `SM2_MIN_PLAINTEXT_SIZE` / `MAX_PLAINTEXT_SIZE` | 1 / 255 | 加密明文长度范围 |
| `SM2_MIN_CIPHERTEXT_SIZE` / `MAX_CIPHERTEXT_SIZE` | 45 / 366 | DER 密文长度范围（底层结构上限） |
| `SM2_MAX_SIGNATURE_SIZE` | 72 | DER 签名最大长度 |
| `SM2_FIXLEN_SIGNATURE_SIZES` | `(70, 71, 72)` | 固定长度签名允许的 `siglen` |
| `SM2_FIXLEN_CIPHERTEXT_POINT_SIZES` | `(68, 69, 70)` | 定长加密允许的 `point_size` |
| `SM2_SIGN_PRE_COMP_COUNT` / `SM2_ENC_PRE_COMP_NUM` / `SM2_POINT_TABLE_SIZE` | 32 / 8 / 16 | 预计算表项数 |

## 核心 API 速查

| 功能 | 接口 | 返回值 |
| --- | --- | --- |
| 生成密钥 | `sm2_key_generate()` | `SM2_KEY`（含 `private_key` / `public_key`） |
| 设置私钥 | `sm2_key_set_private_key(key, private_key)` | `None`（原地修改 `key`；private_key 支持 32 字节 bytes 或 sm2_z256_t） |
| 设置公钥 | `sm2_key_set_public_key(key, public_key)` | `None`（public_key 为 `SM2_Z256_POINT`） |
| 计算 ZA | `sm2_compute_z(pub_key, signer_id=SM2_DEFAULT_ID)` | 32 字节 ZA |
| 公钥摘要 | `sm2_public_key_digest(key)` | 32 字节 SM3 摘要 |
| 底层签名/验签（摘要） | `sm2_do_sign(key, dgst)` → `(r, s)`；`sm2_do_verify(key, dgst, r, s)` | 32 字节分量 / 验签结果 |
| DER 签名/验签（摘要） | `sm2_sign(key, dgst)` / `sm2_verify(key, dgst, sig)` | DER 签名 / 验签结果 |
| 固定长度签名 | `sm2_sign_fixlen(key, dgst, siglen)` | DER 签名（`siglen` 为 70/71/72） |
| 流式签名/验签（消息） | `sm2_sign_init(key, signer_id=...)`, `update`, `finish`；`sm2_verify_init/update/finish` | DER 签名 / 验签结果 |
| 快速签名/验签 | `sm2_fast_sign_compute_key(key)`、`sm2_fast_sign_pre_compute()`、`sm2_fast_sign(...)`、`sm2_fast_verify(...)` | 预计算表与 `(r, s)` / 结果 |
| 底层加密/解密 | `sm2_do_encrypt(key, plaintext)` → `SM2_CIPHERTEXT`；`sm2_do_decrypt(key, ct)` | 结构体 / 明文 |
| DER 加密/解密 | `sm2_encrypt(key, plaintext)` / `sm2_decrypt(key, ciphertext)` | DER 密文 / 明文 |
| 定长加密 | `sm2_do_encrypt_fixlen(key, plaintext, point_size)` / `sm2_encrypt_fixlen(...)` | 结构体 / DER 密文 |
| 流式加解密 | `sm2_encrypt_init/update/finish(ctx, public_key)`；`sm2_decrypt_init/update/finish(ctx, key)` | DER 密文 / 明文 |
| ECDH | `sm2_do_ecdh(key, peer_key)` / `sm2_ecdh(key, uncompressed_point)` | 32 字节共享密钥 |
| KDF | `sm2_kdf(data, outlen)` | `outlen` 字节（允许 0） |
| DER/PEM 导出 | `*_to_der(key)` / `*_to_pem(key)` | DER/PEM 字节串 |
| DER/PEM 导入（原地） | `sm2_public_key_from_der(key, data)`、`sm2_private_key_from_der(key, data)` 等 | `None`，结果写入传入 `SM2_KEY` |
| DER/PEM 导入（返回新对象） | `sm2_public_key_info_from_pem(data)`、`sm2_private_key_from_pem(data)`、`sm2_private_key_info_decrypt_from_pem(passwd, data)` 等 | 新 `SM2_KEY` |
| 可读文本 | `sm2_key_print`、`sm2_public_key_print`、`sm2_signature_print` 等 | `str` |

## 使用示例

### 生成密钥与设置密钥

```python
from gmllc import sm2, sm2_z256

key = sm2.sm2_key_generate()

# 从私钥恢复密钥对（32 字节大端序）
key2 = sm2.SM2_KEY()
sm2.sm2_key_set_private_key(key2, key.private_key)
assert sm2.sm2_public_key_equ(key, key2)

# 从公钥点设置公钥
pub_only = sm2.SM2_KEY()
sm2.sm2_key_set_public_key(pub_only, key.public_key)
```

### 签名与验签

```python
from gmllc import sm2, sm3

key = sm2.sm2_key_generate()
message = b"Hello, SM2!"
signer_id = "alice@example.com"

# 方式 1：流式接口——直接传原始消息，内部计算 ZA 和摘要
sctx = sm2.sm2_sign_init(key, signer_id)
sm2.sm2_sign_update(sctx, message[:5])
sm2.sm2_sign_update(sctx, message[5:])
sig = sm2.sm2_sign_finish(sctx)                 # DER 签名

vctx = sm2.sm2_verify_init(key, signer_id)
sm2.sm2_verify_update(vctx, message)
assert sm2.sm2_verify_finish(vctx, sig)

# 方式 2：对已有 32 字节摘要签名/验签
h = sm3.sm3_init()
sm3.sm3_update(h, message)
dgst = sm3.sm3_finish(h)
r, s = sm2.sm2_do_sign(key, dgst)               # 底层 (r, s)
assert sm2.sm2_do_verify(key, dgst, r, s)

sig_der = sm2.sm2_sign(key, dgst)               # DER 签名
assert sm2.sm2_verify(key, dgst, sig_der)
```

> 注意：`sm2_sign`/`sm2_verify`/`sm2_do_sign`/`sm2_do_verify` 的 `dgst` 必须是 32 字节摘要；只有 `sm2_sign_init`/`sm2_verify_init` 系列直接接收消息。

### 加密与解密

```python
from gmllc import sm2

key = sm2.sm2_key_generate()

# 一次性 DER 接口（明文长度 1..255 字节）
ct = sm2.sm2_encrypt(key, b"secret message")
assert sm2.sm2_decrypt(key, ct) == b"secret message"

# 底层结构体接口
ct_struct = sm2.sm2_do_encrypt(key, b"secret message")
assert sm2.sm2_do_decrypt(key, ct_struct) == b"secret message"

# 流式接口
ectx = sm2.sm2_encrypt_init()
sm2.sm2_encrypt_update(ectx, b"secret ")
sm2.sm2_encrypt_update(ectx, b"message")
ct_stream = sm2.sm2_encrypt_finish(ectx, key)

dctx = sm2.sm2_decrypt_init()
sm2.sm2_decrypt_update(dctx, ct_stream)
pt = sm2.sm2_decrypt_finish(dctx, key)
assert pt == b"secret message"

# 定长加密（point_size 仅支持 68/69/70）
ct_fix = sm2.sm2_encrypt_fixlen(key, b"secret", 70)
assert sm2.sm2_decrypt(key, ct_fix) == b"secret"
```

### ECDH 与 KDF

```python
from gmllc import sm2, sm2_z256

keyA = sm2.sm2_key_generate()
keyB = sm2.sm2_key_generate()

# 双方计算共享密钥（peer_key 为含公钥的 SM2_KEY）
sharedA = sm2.sm2_do_ecdh(keyA, keyB)
sharedB = sm2.sm2_do_ecdh(keyB, keyA)
assert sharedA == sharedB and len(sharedA) == 32

# 也可传入非压缩公钥点（65 字节 0x04||X||Y）
pubB = sm2_z256.sm2_z256_point_to_uncompressed_octets(keyB.public_key)
assert sm2.sm2_ecdh(keyA, pubB) == sharedA

# KDF（outlen 允许 0）
derived = sm2.sm2_kdf(sharedA, 32)
```

### DER / PEM 导入导出

```python
from gmllc import sm2

key = sm2.sm2_key_generate()

# 导出 PEM
pub_pem = sm2.sm2_public_key_info_to_pem(key)
pub_key = sm2.sm2_public_key_info_from_pem(pub_pem)
assert sm2.sm2_public_key_equ(key, pub_key)

priv_pem = sm2.sm2_private_key_info_encrypt_to_pem(key, "passphrase")
priv_key = sm2.sm2_private_key_info_decrypt_from_pem("passphrase", priv_pem)
```

DER 的 `*_from_der(key, data)` 会原地写入传入的 `SM2_KEY` 并返回 `None`：

```python
from gmllc import sm2

key = sm2.sm2_key_generate()

pub_der = sm2.sm2_public_key_to_der(key)
tmp = sm2.SM2_KEY()
sm2.sm2_public_key_from_der(tmp, pub_der)

priv_der = sm2.sm2_private_key_to_der(key)
tmp2 = sm2.SM2_KEY()
sm2.sm2_private_key_from_der(tmp2, priv_der)
```

## 注意事项

- 加密明文长度必须为 1..255 字节；`sm2_kdf` 的 `outlen` 必须为非负整数（允许 0）。
- `sm2_sign_fixlen` / `sm2_sign_finish_fixlen` 的 `siglen` 仅允许 `70`、`71`、`72`；定长加密 `point_size` 仅允许 `68`、`69`、`70`。
- 快速签名/验签、预计算加密的预计算表长度分别为 32、16、8 项，Python 层会校验。
- `signer_id` 支持 `str` 或 bytes-like，编码后长度须为 1..8191 字节。
- `sm2_do_ecdh` 的 `peer_key` 需要包含公钥；`sm2_ecdh` 接收 65 字节非压缩公钥点。
- DER/PEM 解析严格要求输入被完整消费，末尾有多余字节抛出 `ValueError`。

完整签名见 [SM2 API 参考](api/sm2.md)；完整示例见 `examples/example_sm2.py`；SM2 低层数学见 [SM2 Z256 手册](sm2_z256.md)。
