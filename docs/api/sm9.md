# SM9 标识密码 API 参考

> 对应模块：`GmLLC.sm9`  
> 模块手册：[../sm9.md](../sm9.md)  
> 本文由 `tools/generate_api_docs.py` 根据公开签名与文档字符串自动生成。

SM9 签名、加解密、KEM、密钥交换与编解码。

## 常量

| 常量 | 值 |
| --- | --- |
| `SM3_BLOCK_SIZE` | `64` |
| `SM3_DIGEST_SIZE` | `32` |
| `SM3_STATE_WORDS` | `8` |
| `SM9_ENC_KEY_SIZE` | `204` |
| `SM9_ENC_MASTER_KEY_MAX_SIZE` | `105` |
| `SM9_ENC_MASTER_PUBLIC_KEY_BYTES` | `65` |
| `SM9_ENC_MASTER_PUBLIC_KEY_SIZE` | `70` |
| `SM9_HASH1_PREFIX` | `1` |
| `SM9_HASH2_PREFIX` | `2` |
| `SM9_HID_ENC` | `3` |
| `SM9_HID_EXCH` | `2` |
| `SM9_HID_SIGN` | `1` |
| `SM9_MAX_CIPHERTEXT_SIZE` | `367` |
| `SM9_MAX_ENCED_PRIVATE_KEY_INFO_SIZE` | `1024` |
| `SM9_MAX_ID_SIZE` | `8191` |
| `SM9_MAX_PLAINTEXT_SIZE` | `255` |
| `SM9_MAX_PRIVATE_KEY_INFO_SIZE` | `512` |
| `SM9_MAX_PRIVATE_KEY_SIZE` | `204` |
| `SM9_SIGNATURE_SIZE` | `104` |
| `SM9_SIGN_KEY_SIZE` | `204` |
| `SM9_SIGN_MASTER_KEY_MAX_SIZE` | `171` |
| `SM9_SIGN_MASTER_PUBLIC_KEY_BYTES` | `129` |
| `SM9_SIGN_MASTER_PUBLIC_KEY_SIZE` | `136` |

## 函数

### `sm9_z256_hash1`

```python
sm9_z256_hash1(identity, hid)
```

SM9密码杂凑函数H1: 计算h1 = H1(ID||hid, N)
identity 支持 str（UTF-8）或 bytes-like（长度 1..8191 字节）；hid 必须为 0..255 的整数。

### `sm9_oid_name`

```python
sm9_oid_name(oid)
```

获取SM9 OID名称，无效OID返回None

### `sm9_oid_from_name`

```python
sm9_oid_from_name(name)
```

从名称获取SM9 OID

### `sm9_sign_master_key_generate`

```python
sm9_sign_master_key_generate(master_key=None)
```

生成SM9签名主密钥对

### `sm9_sign_master_key_extract_key`

```python
sm9_sign_master_key_extract_key(master, identity)
```

从签名主密钥提取用户签名私钥

### `sm9_sign_master_key_from_der`

```python
sm9_sign_master_key_from_der(data)
```

从 DER 解码签名主密钥

### `sm9_sign_master_public_key_from_der`

```python
sm9_sign_master_public_key_from_der(master, data)
```

从 DER 解码签名主公钥，结果写入 master（原地修改），返回 None

### `sm9_sign_key_from_der`

```python
sm9_sign_key_from_der(data)
```

从 DER 解码签名密钥

### `sm9_do_sign`

```python
sm9_do_sign(key, sm3_ctx)
```

SM9底层签名。
sm3_ctx 必须已经依次 update 了 SM9_HASH2_PREFIX(0x02) 和消息，且尚未 finish
（与 sm9_sign_init() + sm9_sign_update() 得到的上下文等价；
sm9_do_sign 内部会复制上下文并自行 finish）。

### `sm9_do_verify`

```python
sm9_do_verify(mpk, identity, sm3_ctx, sig)
```

SM9底层验签。
sm3_ctx 必须已经依次 update 了 SM9_HASH2_PREFIX(0x02) 和消息，且尚未 finish。

### `sm9_signature_from_der`

```python
sm9_signature_from_der(data)
```

从 DER 解码签名

### `sm9_signature_to_der`

```python
sm9_signature_to_der(sig)
```

将签名编码为 DER（调用方提供缓冲区，GmSSL 不分配内存）

### `sm9_sign_init`

```python
sm9_sign_init()
```

初始化SM9签名上下文

### `sm9_sign_update`

```python
sm9_sign_update(ctx, data)
```

更新SM9签名数据

### `sm9_sign_finish`

```python
sm9_sign_finish(ctx, key)
```

完成SM9签名，返回DER编码签名

### `sm9_verify_init`

```python
sm9_verify_init()
```

初始化SM9验签上下文

### `sm9_verify_update`

```python
sm9_verify_update(ctx, data)
```

更新SM9验签数据

### `sm9_verify_finish`

```python
sm9_verify_finish(ctx, sig, mpk, identity)
```

完成SM9验签

### `sm9_enc_master_key_generate`

```python
sm9_enc_master_key_generate(master_key=None)
```

生成SM9加密主密钥对

### `sm9_enc_master_key_extract_key`

```python
sm9_enc_master_key_extract_key(master, identity)
```

从加密主密钥提取用户加密私钥

### `sm9_enc_master_key_from_der`

```python
sm9_enc_master_key_from_der(data)
```

从 DER 解码加密主密钥

### `sm9_enc_master_public_key_from_der`

```python
sm9_enc_master_public_key_from_der(master, data)
```

从 DER 解码加密主公钥，结果写入 master（原地修改），返回 None

### `sm9_enc_key_from_der`

```python
sm9_enc_key_from_der(data)
```

从 DER 解码加密密钥

### `sm9_kem_encrypt`

```python
sm9_kem_encrypt(mpk, identity, klen)
```

SM9 KEM加密: 封装密钥

### `sm9_kem_decrypt`

```python
sm9_kem_decrypt(key, identity, C, klen)
```

SM9 KEM解密: 解封密钥

### `sm9_do_encrypt`

```python
sm9_do_encrypt(mpk, identity, plaintext)
```

SM9底层加密: 加密不超过 SM9_MAX_PLAINTEXT_SIZE(255) 字节的明文（允许空明文）

### `sm9_do_decrypt`

```python
sm9_do_decrypt(key, identity, C1, c2, c3)
```

SM9底层解密

### `sm9_encrypt`

```python
sm9_encrypt(mpk, identity, plaintext)
```

SM9加密: 返回DER编码密文

### `sm9_decrypt`

```python
sm9_decrypt(key, identity, ciphertext)
```

SM9解密: 输入DER编码密文

### `sm9_ciphertext_from_der`

```python
sm9_ciphertext_from_der(data)
```

从 DER 解码密文，返回 (C1, c2, c3)；c2 长度上限为 255 字节

### `sm9_exch_master_key_generate`

```python
sm9_exch_master_key_generate(master_key=None)
```

生成SM9密钥交换主密钥对（与加密主密钥结构相同，HID=0x02）

### `sm9_exch_master_key_extract_key`

```python
sm9_exch_master_key_extract_key(master, identity)
```

从交换主密钥提取用户密钥（HID=0x02）

### `sm9_exch_step_1A`

```python
sm9_exch_step_1A(mpk, idB)
```

密钥交换第1步A: 生成RA和rA

### `sm9_exch_step_1B`

```python
sm9_exch_step_1B(mpk, idA, idB, key, RA, klen=32)
```

密钥交换第1步B: 生成RB和共享密钥sk（klen为共享密钥字节数，默认32）

### `sm9_exch_step_2A`

```python
sm9_exch_step_2A(mpk, idA, idB, key, rA, RA, RB, klen=32)
```

密钥交换第2步A: 计算共享密钥sk（klen为共享密钥字节数，默认32）

### `sm9_exch_step_2B`

```python
sm9_exch_step_2B()
```

SM9 密钥交换第2步B占位接口。
注意：GmSSL 3.2.0 sm9.h 中该函数声明为 int sm9_exch_step_2B()（无参数），
源码尚未实现（To be continued），调用仅返回占位成功值 1，不产生共享密钥。

### `sm9_oid_to_der`

```python
sm9_oid_to_der(oid)
```

将SM9 OID编码为DER

### `sm9_oid_from_der`

```python
sm9_oid_from_der(data)
```

从DER解码SM9 OID

### `sm9_algor_to_der`

```python
sm9_algor_to_der(alg, params)
```

将SM9算法标识编码为DER

### `sm9_algor_from_der`

```python
sm9_algor_from_der(data)
```

从DER解码SM9算法标识，返回(alg, params)

### `sm9_sign_master_key_to_der`

```python
sm9_sign_master_key_to_der(msk)
```

将SM9签名主密钥编码为DER

### `sm9_sign_master_key_info_encrypt_to_der`

```python
sm9_sign_master_key_info_encrypt_to_der(msk, passwd)
```

将SM9签名主密钥信息加密编码为DER

### `sm9_sign_master_key_info_decrypt_from_der`

```python
sm9_sign_master_key_info_decrypt_from_der(passwd, data)
```

从加密DER解码SM9签名主密钥

### `sm9_sign_master_key_info_encrypt_to_pem`

```python
sm9_sign_master_key_info_encrypt_to_pem(msk, passwd)
```

将SM9签名主密钥信息加密导出为PEM

### `sm9_sign_master_key_info_decrypt_from_pem`

```python
sm9_sign_master_key_info_decrypt_from_pem(passwd, data)
```

从加密PEM导入SM9签名主密钥

### `sm9_sign_master_key_print`

```python
sm9_sign_master_key_print(msk, fmt=16, ind=0, label='sm9SignMasterKey')
```

返回SM9签名主密钥可读文本

### `sm9_sign_master_public_key_to_bytes`

```python
sm9_sign_master_public_key_to_bytes(msk)
```

将SM9签名主公钥编码为129字节原始串

### `sm9_sign_master_public_key_from_bytes`

```python
sm9_sign_master_public_key_from_bytes(data)
```

从原始字节串导入SM9签名主公钥，返回SM9_SIGN_MASTER_KEY

### `sm9_sign_master_public_key_to_der`

```python
sm9_sign_master_public_key_to_der(msk)
```

将SM9签名主公钥编码为DER

### `sm9_sign_master_public_key_to_pem`

```python
sm9_sign_master_public_key_to_pem(msk)
```

导出SM9签名主公钥PEM

### `sm9_sign_master_public_key_from_pem`

```python
sm9_sign_master_public_key_from_pem(data)
```

从PEM导入SM9签名主公钥

### `sm9_sign_master_public_key_print`

```python
sm9_sign_master_public_key_print(msk, fmt=16, ind=0, label='sm9SignMasterPublicKey')
```

返回SM9签名主公钥可读文本

### `sm9_sign_key_to_der`

```python
sm9_sign_key_to_der(key)
```

将SM9签名密钥编码为DER

### `sm9_sign_key_info_encrypt_to_der`

```python
sm9_sign_key_info_encrypt_to_der(key, passwd)
```

将SM9签名密钥信息加密编码为DER

### `sm9_sign_key_info_decrypt_from_der`

```python
sm9_sign_key_info_decrypt_from_der(passwd, data)
```

从加密DER解码SM9签名密钥

### `sm9_sign_key_info_encrypt_to_pem`

```python
sm9_sign_key_info_encrypt_to_pem(key, passwd)
```

将SM9签名密钥信息加密导出为PEM

### `sm9_sign_key_info_decrypt_from_pem`

```python
sm9_sign_key_info_decrypt_from_pem(passwd, data)
```

从加密PEM导入SM9签名密钥

### `sm9_sign_key_print`

```python
sm9_sign_key_print(key, fmt=16, ind=0, label='sm9SignKey')
```

返回SM9签名密钥可读文本

### `sm9_signature_print`

```python
sm9_signature_print(sig, fmt=16, ind=0, label='sm9Signature')
```

返回SM9 DER签名的可读文本

### `sm9_enc_master_key_to_der`

```python
sm9_enc_master_key_to_der(msk)
```

将SM9加密主密钥编码为DER

### `sm9_enc_master_key_info_encrypt_to_der`

```python
sm9_enc_master_key_info_encrypt_to_der(msk, passwd)
```

将SM9加密主密钥信息加密编码为DER

### `sm9_enc_master_key_info_decrypt_from_der`

```python
sm9_enc_master_key_info_decrypt_from_der(passwd, data)
```

从加密DER解码SM9加密主密钥

### `sm9_enc_master_key_info_encrypt_to_pem`

```python
sm9_enc_master_key_info_encrypt_to_pem(msk, passwd)
```

将SM9加密主密钥信息加密导出为PEM

### `sm9_enc_master_key_info_decrypt_from_pem`

```python
sm9_enc_master_key_info_decrypt_from_pem(passwd, data)
```

从加密PEM导入SM9加密主密钥

### `sm9_enc_master_key_print`

```python
sm9_enc_master_key_print(msk, fmt=16, ind=0, label='sm9EncMasterKey')
```

返回SM9加密主密钥可读文本

### `sm9_enc_master_public_key_to_bytes`

```python
sm9_enc_master_public_key_to_bytes(mpk)
```

将SM9加密主公钥编码为65字节原始串

### `sm9_enc_master_public_key_from_bytes`

```python
sm9_enc_master_public_key_from_bytes(data)
```

从原始字节串导入SM9加密主公钥

### `sm9_enc_master_public_key_to_der`

```python
sm9_enc_master_public_key_to_der(mpk)
```

将SM9加密主公钥编码为DER

### `sm9_enc_master_public_key_to_pem`

```python
sm9_enc_master_public_key_to_pem(mpk)
```

导出SM9加密主公钥PEM

### `sm9_enc_master_public_key_from_pem`

```python
sm9_enc_master_public_key_from_pem(data)
```

从PEM导入SM9加密主公钥

### `sm9_enc_master_public_key_print`

```python
sm9_enc_master_public_key_print(mpk, fmt=16, ind=0, label='sm9EncMasterPublicKey')
```

返回SM9加密主公钥可读文本

### `sm9_enc_key_to_der`

```python
sm9_enc_key_to_der(key)
```

将SM9加密密钥编码为DER

### `sm9_enc_key_info_encrypt_to_der`

```python
sm9_enc_key_info_encrypt_to_der(key, passwd)
```

将SM9加密密钥信息加密编码为DER

### `sm9_enc_key_info_decrypt_from_der`

```python
sm9_enc_key_info_decrypt_from_der(passwd, data)
```

从加密DER解码SM9加密密钥

### `sm9_enc_key_info_encrypt_to_pem`

```python
sm9_enc_key_info_encrypt_to_pem(key, passwd)
```

将SM9加密密钥信息加密导出为PEM

### `sm9_enc_key_info_decrypt_from_pem`

```python
sm9_enc_key_info_decrypt_from_pem(passwd, data)
```

从加密PEM导入SM9加密密钥

### `sm9_enc_key_print`

```python
sm9_enc_key_print(key, fmt=16, ind=0, label='sm9EncKey')
```

返回SM9加密密钥可读文本

### `sm9_ciphertext_to_der`

```python
sm9_ciphertext_to_der(C1, c2, c3)
```

由(C1, c2, c3)组装DER编码SM9密文

### `sm9_ciphertext_print`

```python
sm9_ciphertext_print(ciphertext, fmt=16, ind=0, label='sm9Ciphertext')
```

返回SM9 DER密文的可读文本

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

### `SM9_SIGN_MASTER_KEY`

```python
class SM9_SIGN_MASTER_KEY
```

SM9 签名主密钥对

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `Ppubs` | `Sm9TwistPoint` |
| `ks` | `c_ulonglong[4]` |

### `SM9_SIGN_KEY`

```python
class SM9_SIGN_KEY
```

SM9 用户签名私钥

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `Ppubs` | `Sm9TwistPoint` |
| `ds` | `Sm9Point` |

### `SM9_SIGNATURE`

```python
class SM9_SIGNATURE
```

SM9 签名结构（h 与 S）

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `h` | `c_ulonglong[4]` |
| `S` | `Sm9Point` |

### `SM9_SIGN_CTX`

```python
class SM9_SIGN_CTX
```

SM9 流式签名/验签上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `sm3_ctx` | `SM3_CTX` |

### `SM9_ENC_MASTER_KEY`

```python
class SM9_ENC_MASTER_KEY
```

SM9 加密主密钥对

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `Ppube` | `Sm9Point` |
| `ke` | `c_ulonglong[4]` |

### `SM9_EXCH_MASTER_KEY`

```python
class SM9_EXCH_MASTER_KEY
```

SM9 加密主密钥对

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `Ppube` | `Sm9Point` |
| `ke` | `c_ulonglong[4]` |

### `SM9_ENC_KEY`

```python
class SM9_ENC_KEY
```

SM9 用户加密私钥

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `Ppube` | `Sm9Point` |
| `de` | `Sm9TwistPoint` |

### `SM9_EXCH_KEY`

```python
class SM9_EXCH_KEY
```

SM9 用户加密私钥

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `Ppube` | `Sm9Point` |
| `de` | `Sm9TwistPoint` |
