# SM2 公钥密码 API 参考

> 对应模块：`GmLLC.sm2`  
> 模块手册：[../sm2.md](../sm2.md)  
> 本文由 `tools/generate_api_docs.py` 根据公开签名与文档字符串自动生成。

SM2 签名、加解密、ECDH、DER/PEM 编解码。

## 常量

| 常量 | 值 |
| --- | --- |
| `SM2_DEFAULT_ID` | `'1234567812345678'` |
| `SM2_DEFAULT_ID_LENGTH` | `16` |
| `SM2_ENC_PRE_COMP_NUM` | `8` |
| `SM2_FIXLEN_CIPHERTEXT_POINT_SIZES` | `(68, 69, 70)` |
| `SM2_FIXLEN_SIGNATURE_SIZES` | `(70, 71, 72)` |
| `SM2_MAX_CIPHERTEXT_SIZE` | `366` |
| `SM2_MAX_ID_BITS` | `65535` |
| `SM2_MAX_ID_LENGTH` | `8191` |
| `SM2_MAX_PLAINTEXT_SIZE` | `255` |
| `SM2_MAX_SIGNATURE_SIZE` | `72` |
| `SM2_MIN_CIPHERTEXT_SIZE` | `45` |
| `SM2_MIN_PLAINTEXT_SIZE` | `1` |
| `SM2_MIN_SIGNATURE_SIZE` | `8` |
| `SM2_POINT_TABLE_SIZE` | `16` |
| `SM2_PRIVATE_KEY_BUF_SIZE` | `512` |
| `SM2_PRIVATE_KEY_DEFAULT_SIZE` | `120` |
| `SM2_PRIVATE_KEY_SIZE` | `96` |
| `SM2_PUBLIC_KEY_SIZE` | `64` |
| `SM2_SIGN_PRE_COMP_COUNT` | `32` |
| `SM3_BLOCK_SIZE` | `64` |
| `SM3_DIGEST_SIZE` | `32` |
| `SM3_STATE_WORDS` | `8` |

## 函数

### `sm2_key_generate`

```python
sm2_key_generate()
```

生成SM2密钥对

### `sm2_key_set_private_key`

```python
sm2_key_set_private_key(key, private_key)
```

设置SM2私钥。
private_key 可为 32 字节大端序 bytes，或内部 sm2_z256_t（c_uint64*4）数组。

### `sm2_key_set_public_key`

```python
sm2_key_set_public_key(key, public_key)
```

设置SM2公钥（public_key 为 SM2_Z256_POINT，可传 SM2_KEY.public_key）

### `sm2_public_key_equ`

```python
sm2_public_key_equ(key1, key2)
```

判断两公钥是否相等，返回 bool

### `sm2_public_key_digest`

```python
sm2_public_key_digest(key)
```

计算公钥的SM3摘要

### `sm2_public_key_from_der`

```python
sm2_public_key_from_der(key, data)
```

从 DER 解码公钥，结果写入 key（原地修改），返回 None

### `sm2_private_key_from_der`

```python
sm2_private_key_from_der(key, data)
```

从 DER 解码私钥，结果写入 key（原地修改），返回 None

### `sm2_public_key_info_from_der`

```python
sm2_public_key_info_from_der(key, data)
```

从 DER 解码公钥信息，结果写入 key（原地修改），返回 None

### `sm2_private_key_info_from_der`

```python
sm2_private_key_info_from_der(key, data)
```

从 DER 解码私钥信息，结果写入 key（原地修改），返回 None

### `sm2_private_key_info_decrypt_from_der`

```python
sm2_private_key_info_decrypt_from_der(key, passwd, data)
```

从 DER 解密私钥信息，结果写入 key（原地修改），返回 None
passwd 支持 str（UTF-8）或 bytes-like。

### `sm2_do_sign`

```python
sm2_do_sign(key, dgst)
```

SM2底层签名: 返回(r, s)

### `sm2_do_verify`

```python
sm2_do_verify(key, dgst, sig_r, sig_s)
```

SM2底层验签

### `sm2_compute_z`

```python
sm2_compute_z(pub_key, signer_id='1234567812345678')
```

计算SM2签名中的ZA值。
signer_id 支持 str（UTF-8）或 bytes-like，长度必须为 1..8191 字节。

### `sm2_signature_from_der`

```python
sm2_signature_from_der(data)
```

从 DER 解码签名

### `sm2_sign`

```python
sm2_sign(key, dgst)
```

SM2签名: 返回DER编码签名

### `sm2_verify`

```python
sm2_verify(key, dgst, sig)
```

SM2验签

### `sm2_sign_fixlen`

```python
sm2_sign_fixlen(key, dgst, siglen)
```

SM2固定长度签名（siglen只允许70、71或72字节）

### `sm2_fast_sign_compute_key`

```python
sm2_fast_sign_compute_key(key)
```

计算快速签名所需的私钥变换

### `sm2_fast_sign_pre_compute`

```python
sm2_fast_sign_pre_compute()
```

预计算快速签名参数

### `sm2_fast_sign`

```python
sm2_fast_sign(fast_private, pre_comp, dgst)
```

快速签名（fast_private 为4项uint64数组，pre_comp 须为32项预计算表）

### `sm2_fast_verify`

```python
sm2_fast_verify(point_table, dgst, sig_r, sig_s)
```

快速验签（point_table 须为16项公钥点预计算表）

### `sm2_sign_init`

```python
sm2_sign_init(key, signer_id='1234567812345678')
```

初始化签名上下文（signer_id 支持 str 或 bytes-like，长度 1..8191 字节）

### `sm2_sign_update`

```python
sm2_sign_update(ctx, data)
```

更新签名数据

### `sm2_sign_finish`

```python
sm2_sign_finish(ctx)
```

完成签名，返回DER编码签名

### `sm2_sign_reset`

```python
sm2_sign_reset(ctx)
```

重置签名上下文

### `sm2_sign_finish_fixlen`

```python
sm2_sign_finish_fixlen(ctx, siglen)
```

完成签名（固定长度，siglen只允许70、71或72字节）

### `sm2_verify_init`

```python
sm2_verify_init(key, signer_id='1234567812345678')
```

初始化验签上下文（signer_id 支持 str 或 bytes-like，长度 1..8191 字节）

### `sm2_verify_update`

```python
sm2_verify_update(ctx, data)
```

更新验签数据

### `sm2_verify_finish`

```python
sm2_verify_finish(ctx, sig)
```

完成验签

### `sm2_verify_reset`

```python
sm2_verify_reset(ctx)
```

重置验签上下文

### `sm2_kdf`

```python
sm2_kdf(data, outlen)
```

SM2 KDF密钥派生函数（outlen 必须为非负整数，允许为 0）

### `sm2_do_encrypt`

```python
sm2_do_encrypt(key, plaintext)
```

SM2底层加密: 返回SM2_CIPHERTEXT结构（明文长度 1..255 字节）

### `sm2_do_decrypt`

```python
sm2_do_decrypt(key, ct)
```

SM2底层解密

### `sm2_ciphertext_from_der`

```python
sm2_ciphertext_from_der(data)
```

从 DER 解码密文

### `sm2_encrypt`

```python
sm2_encrypt(key, plaintext)
```

SM2加密: 返回DER编码密文（明文长度 1..255 字节）

### `sm2_decrypt`

```python
sm2_decrypt(key, ciphertext)
```

SM2解密: 输入DER编码密文

### `sm2_do_encrypt_fixlen`

```python
sm2_do_encrypt_fixlen(key, plaintext, point_size)
```

SM2定长加密（point_size只允许68、69或70字节；明文长度 1..255 字节）

### `sm2_encrypt_fixlen`

```python
sm2_encrypt_fixlen(key, plaintext, point_size)
```

SM2定长加密: 返回DER编码密文（point_size只允许68、69或70字节；明文长度 1..255 字节）

### `sm2_encrypt_pre_compute`

```python
sm2_encrypt_pre_compute()
```

预计算加密参数

### `sm2_do_encrypt_ex`

```python
sm2_do_encrypt_ex(key, pre_comp, plaintext)
```

使用预计算参数的加密（pre_comp 须为8项预计算表；明文长度 1..255 字节）

### `sm2_encrypt_init`

```python
sm2_encrypt_init()
```

初始化加密上下文

### `sm2_encrypt_update`

```python
sm2_encrypt_update(ctx, data)
```

更新流式加密明文数据（明文总长度须为1..255字节）

### `sm2_encrypt_finish`

```python
sm2_encrypt_finish(ctx, public_key)
```

完成流式加密，返回DER编码密文；public_key 为包含公钥的 SM2_KEY

### `sm2_encrypt_reset`

```python
sm2_encrypt_reset(ctx)
```

重置加密上下文

### `sm2_decrypt_init`

```python
sm2_decrypt_init()
```

初始化解密上下文

### `sm2_decrypt_update`

```python
sm2_decrypt_update(ctx, data)
```

更新流式解密密文数据（密文总长度不得超过SM2_MAX_CIPHERTEXT_SIZE）

### `sm2_decrypt_finish`

```python
sm2_decrypt_finish(ctx, key)
```

完成流式解密，返回明文；key 为包含私钥的 SM2_KEY

### `sm2_decrypt_reset`

```python
sm2_decrypt_reset(ctx)
```

重置解密上下文

### `sm2_do_ecdh`

```python
sm2_do_ecdh(key, peer_key)
```

SM2 ECDH: 计算共享密钥，返回32字节

### `sm2_ecdh`

```python
sm2_ecdh(key, uncompressed_point)
```

SM2 ECDH: 使用非压缩公钥点计算共享密钥

### `sm2_public_key_to_der`

```python
sm2_public_key_to_der(key)
```

将SM2公钥编码为DER

### `sm2_private_key_to_der`

```python
sm2_private_key_to_der(key)
```

将SM2私钥编码为DER

### `sm2_public_key_info_to_der`

```python
sm2_public_key_info_to_der(key)
```

将SM2 SubjectPublicKeyInfo 编码为DER

### `sm2_private_key_info_to_der`

```python
sm2_private_key_info_to_der(key)
```

将SM2 PrivateKeyInfo 编码为DER

### `sm2_private_key_info_encrypt_to_der`

```python
sm2_private_key_info_encrypt_to_der(key, passwd)
```

将SM2私钥信息加密后编码为DER（passwd 支持 str 或 bytes-like）

### `sm2_public_key_algor_to_der`

```python
sm2_public_key_algor_to_der()
```

将SM2公钥算法标识编码为DER

### `sm2_public_key_algor_from_der`

```python
sm2_public_key_algor_from_der(data)
```

校验SM2公钥算法标识DER

### `sm2_signature_to_der`

```python
sm2_signature_to_der(sig_r, sig_s=None)
```

将(r, s)编码为DER签名；可传 (r, s) 元组或两个32字节参数

### `sm2_ciphertext_to_der`

```python
sm2_ciphertext_to_der(ct)
```

将SM2_CIPHERTEXT 编码为DER

### `sm2_public_key_info_to_pem`

```python
sm2_public_key_info_to_pem(key)
```

导出SM2公钥 SubjectPublicKeyInfo PEM

### `sm2_public_key_info_from_pem`

```python
sm2_public_key_info_from_pem(data)
```

从PEM导入SM2公钥，返回SM2_KEY

### `sm2_private_key_to_pem`

```python
sm2_private_key_to_pem(key)
```

导出SM2私钥 PEM

### `sm2_private_key_from_pem`

```python
sm2_private_key_from_pem(data)
```

从PEM导入SM2私钥，返回SM2_KEY

### `sm2_private_key_info_to_pem`

```python
sm2_private_key_info_to_pem(key)
```

导出SM2 PrivateKeyInfo PEM

### `sm2_private_key_info_from_pem`

```python
sm2_private_key_info_from_pem(data)
```

从PEM导入SM2 PrivateKeyInfo，返回SM2_KEY

### `sm2_private_key_info_encrypt_to_pem`

```python
sm2_private_key_info_encrypt_to_pem(key, passwd)
```

导出加密的SM2私钥信息 PEM

### `sm2_private_key_info_decrypt_from_pem`

```python
sm2_private_key_info_decrypt_from_pem(passwd, data)
```

从加密PEM导入SM2私钥，返回SM2_KEY

### `sm2_key_print`

```python
sm2_key_print(key, fmt=16, ind=0, label='key')
```

返回SM2密钥的可读文本表示

### `sm2_public_key_print`

```python
sm2_public_key_print(key, fmt=16, ind=0, label='publicKey')
```

返回SM2公钥可读文本（key 为 SM2_KEY）

### `sm2_private_key_print`

```python
sm2_private_key_print(data, fmt=16, ind=0, label='privateKey')
```

返回 ECPrivateKey DER 字节的可读文本

### `sm2_private_key_info_print`

```python
sm2_private_key_info_print(data, fmt=16, ind=0, label='privateKeyInfo')
```

返回 PrivateKeyInfo DER 字节的可读文本

### `sm2_signature_print`

```python
sm2_signature_print(sig, fmt=16, ind=0, label='signature')
```

返回 DER 签名的可读文本

### `sm2_ciphertext_print`

```python
sm2_ciphertext_print(ciphertext, fmt=16, ind=0, label='ciphertext')
```

返回 DER 密文的可读文本

## 类与结构体

### `SM3_CTX`

```python
class SM3_CTX
```

SM3 上下文（内部使用，布局与 GmSSL 一致）

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `digest` | `c_ulong[8]` |
| `nblocks` | `c_ulonglong` |
| `block` | `c_ubyte[64]` |
| `num` | `c_ulonglong` |

### `SM2_KEY`

```python
class SM2_KEY
```

SM2 密钥对（私钥与公钥）

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `public_key` | `SM2_Z256_POINT` |
| `private_key` | `c_ulonglong[4]` |

### `SM2_SIGNATURE`

```python
class SM2_SIGNATURE
```

SM2 签名结构（r/s 各32字节）

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `r` | `c_ubyte[32]` |
| `s` | `c_ubyte[32]` |

### `SM2_SIGN_PRE_COMP`

```python
class SM2_SIGN_PRE_COMP
```

快速签名预计算项

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `k` | `c_ulonglong[4]` |
| `x1_modn` | `c_ulonglong[4]` |

### `SM2_POINT`

```python
class SM2_POINT
```

SM2 公钥点坐标（x/y 各32字节）

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `x` | `c_ubyte[32]` |
| `y` | `c_ubyte[32]` |

### `SM2_CIPHERTEXT`

```python
class SM2_CIPHERTEXT
```

SM2 密文结构（总计 352 字节）

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `point` | `SM2_POINT` |
| `hash` | `c_ubyte[32]` |
| `ciphertext_size` | `c_ubyte` |
| `ciphertext` | `c_ubyte[255]` |

### `SM2_ENC_PRE_COMP`

```python
class SM2_ENC_PRE_COMP
```

加密预计算项

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `k` | `c_ulonglong[4]` |
| `C1` | `SM2_POINT` |

### `SM2_SIGN_CTX`

```python
class SM2_SIGN_CTX
```

SM2 流式签名上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `sm3_ctx` | `SM3_CTX` |
| `saved_sm3_ctx` | `SM3_CTX` |
| `key` | `SM2_KEY` |
| `fast_sign_private` | `c_ulonglong[4]` |
| `pre_comp` | `SM2_SIGN_PRE_COMP[32]` |
| `num_pre_comp` | `c_ulong` |
| `public_point_table` | `SM2_Z256_POINT[16]` |

### `SM2_VERIFY_CTX`

```python
class SM2_VERIFY_CTX
```

SM2 流式验签上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `sm3_ctx` | `SM3_CTX` |
| `saved_sm3_ctx` | `SM3_CTX` |
| `key` | `SM2_KEY` |
| `public_point_table` | `SM2_Z256_POINT[16]` |

### `SM2_ENC_CTX`

```python
class SM2_ENC_CTX
```

SM2 流式加密上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `pre_comp` | `SM2_ENC_PRE_COMP[8]` |
| `pre_comp_num` | `c_ulonglong` |
| `buf` | `c_ubyte[255]` |
| `buf_size` | `c_ulonglong` |

### `SM2_DEC_CTX`

```python
class SM2_DEC_CTX
```

SM2 流式解密上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `buf` | `c_ubyte[366]` |
| `buf_size` | `c_ulonglong` |
