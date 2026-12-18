# SM4 分组密码 API 参考

> 对应模块：`GmLLC.sm4`  
> 模块手册：[../sm4.md](../sm4.md)  
> 本文由 `tools/generate_api_docs.py` 根据公开签名与文档字符串自动生成。

SM4 各工作模式、GF128/GHASH 与组合模式。

## 常量

| 常量 | 值 |
| --- | --- |
| `SM3_HMAC_SIZE` | `32` |
| `SM4_BLOCK_SIZE` | `16` |
| `SM4_CBC_MAC_SIZE` | `16` |
| `SM4_CBC_SM3_HMAC_IV_SIZE` | `16` |
| `SM4_CBC_SM3_HMAC_KEY_SIZE` | `48` |
| `SM4_CTR_SM3_HMAC_IV_SIZE` | `16` |
| `SM4_CTR_SM3_HMAC_KEY_SIZE` | `48` |
| `SM4_GCM_DEFAULT_IV_SIZE` | `12` |
| `SM4_GCM_DEFAULT_TAG_SIZE` | `16` |
| `SM4_GCM_MAX_IV_SIZE` | `64` |
| `SM4_GCM_MAX_TAG_SIZE` | `16` |
| `SM4_GCM_MIN_IV_SIZE` | `1` |
| `SM4_GCM_MIN_TAG_SIZE` | `12` |
| `SM4_KEY_SIZE` | `16` |
| `SM4_NUM_ROUNDS` | `32` |

## 函数

### `sm4_set_encrypt_key`

```python
sm4_set_encrypt_key(raw_key)
```

设置SM4加密轮密钥（raw_key 为16字节原始密钥）

### `sm4_set_decrypt_key`

```python
sm4_set_decrypt_key(raw_key)
```

设置SM4解密轮密钥（raw_key 为16字节原始密钥）

### `sm4_encrypt`

```python
sm4_encrypt(key, block)
```

SM4单块运算（加密须由 sm4_set_encrypt_key 设置 key；解密须由 sm4_set_decrypt_key 设置 key）

### `sm4_encrypt_blocks`

```python
sm4_encrypt_blocks(key, data)
```

SM4 ECB批量运算（加密用 sm4_set_encrypt_key 设置的 key，解密用 sm4_set_decrypt_key 设置的 key）

### `sm4_cbc_encrypt_blocks`

```python
sm4_cbc_encrypt_blocks(key, iv, data)
```

SM4 CBC批量加密块（key 须由 sm4_set_encrypt_key 设置）

### `sm4_cbc_decrypt_blocks`

```python
sm4_cbc_decrypt_blocks(key, iv, data)
```

SM4 CBC批量解密块（key 须由 sm4_set_decrypt_key 设置）

### `sm4_ctr_encrypt_blocks`

```python
sm4_ctr_encrypt_blocks(key, ctr, data)
```

SM4 CTR批量加密块（key 须由 sm4_set_encrypt_key 设置）

### `sm4_ctr32_encrypt_blocks`

```python
sm4_ctr32_encrypt_blocks(key, ctr, data)
```

SM4 CTR32批量加密块（key 须由 sm4_set_encrypt_key 设置）

### `sm4_cbc_padding_encrypt`

```python
sm4_cbc_padding_encrypt(key, iv, data)
```

SM4 CBC PKCS#7 Padding加密（key 须由 sm4_set_encrypt_key 设置）

### `sm4_cbc_padding_decrypt`

```python
sm4_cbc_padding_decrypt(key, iv, data)
```

SM4 CBC PKCS#7 Padding解密（key 须由 sm4_set_decrypt_key 设置）

### `sm4_ctr_encrypt`

```python
sm4_ctr_encrypt(key, ctr, data)
```

SM4 CTR一次性加密/解密（key 须由 sm4_set_encrypt_key 设置；返回更新后的 CTR 与输出）

### `sm4_ctr32_encrypt`

```python
sm4_ctr32_encrypt(key, ctr, data)
```

SM4 CTR32一次性加密/解密（key 须由 sm4_set_encrypt_key 设置；返回更新后的 CTR 与输出）

### `sm4_cbc_encrypt_init`

```python
sm4_cbc_encrypt_init(key, iv)
```

初始化SM4 CBC加密上下文（key 为16字节原始密钥，iv 为16字节）

### `sm4_cbc_encrypt_update`

```python
sm4_cbc_encrypt_update(ctx, data)
```

更新SM4 CBC加密数据

### `sm4_cbc_encrypt_finish`

```python
sm4_cbc_encrypt_finish(ctx)
```

完成SM4 CBC加密

### `sm4_cbc_decrypt_init`

```python
sm4_cbc_decrypt_init(key, iv)
```

初始化SM4 CBC解密上下文（key 为16字节原始密钥，iv 为16字节）

### `sm4_cbc_decrypt_update`

```python
sm4_cbc_decrypt_update(ctx, data)
```

更新SM4 CBC解密数据

### `sm4_cbc_decrypt_finish`

```python
sm4_cbc_decrypt_finish(ctx)
```

完成SM4 CBC解密

### `sm4_ctr_encrypt_init`

```python
sm4_ctr_encrypt_init(key, ctr)
```

初始化SM4 CTR加密上下文（key 为16字节原始密钥，ctr 为16字节）

### `sm4_ctr_encrypt_update`

```python
sm4_ctr_encrypt_update(ctx, data)
```

更新SM4 CTR加密数据

### `sm4_ctr_encrypt_finish`

```python
sm4_ctr_encrypt_finish(ctx)
```

完成SM4 CTR加密

### `sm4_ctr32_encrypt_init`

```python
sm4_ctr32_encrypt_init(key, ctr)
```

初始化SM4 CTR32加密上下文（key 为16字节原始密钥，ctr 为16字节初始计数器）

### `sm4_ctr32_encrypt_update`

```python
sm4_ctr32_encrypt_update(ctx, data)
```

更新SM4 CTR32加密数据

### `sm4_ctr32_encrypt_finish`

```python
sm4_ctr32_encrypt_finish(ctx)
```

完成SM4 CTR32加密

### `sm4_gcm_encrypt`

```python
sm4_gcm_encrypt(key, iv, aad, plaintext, taglen=16)
```

SM4 GCM加密: 一次性接口（key 须由 sm4_set_encrypt_key 设置；IV 1..64 字节，taglen 12..16）

### `sm4_gcm_decrypt`

```python
sm4_gcm_decrypt(key, iv, aad, ciphertext, tag)
```

SM4 GCM解密: 一次性接口（key 须由 sm4_set_encrypt_key 设置；IV 1..64 字节，tag 12..16 字节）

### `sm4_gcm_encrypt_init`

```python
sm4_gcm_encrypt_init(key, keylen, iv, aad, taglen=16)
```

初始化SM4 GCM加密上下文（key 为 keylen 字节原始密钥；keylen 仅支持整数16）

### `sm4_gcm_encrypt_update`

```python
sm4_gcm_encrypt_update(ctx, data)
```

更新SM4 GCM加密数据

### `sm4_gcm_encrypt_finish`

```python
sm4_gcm_encrypt_finish(ctx)
```

完成SM4 GCM加密，返回剩余密文并追加 taglen 字节认证标签

### `sm4_gcm_decrypt_init`

```python
sm4_gcm_decrypt_init(key, keylen, iv, aad, taglen=16)
```

初始化SM4 GCM解密上下文（key 为 keylen 字节原始密钥；keylen 仅支持整数16）

### `sm4_gcm_decrypt_update`

```python
sm4_gcm_decrypt_update(ctx, data)
```

更新SM4 GCM解密数据（流式输入为密文后接 taglen 字节标签，按字节流处理；
标签可与其他密文一起或分段传入，finish 时验证）

### `sm4_gcm_decrypt_finish`

```python
sm4_gcm_decrypt_finish(ctx)
```

完成SM4 GCM解密

### `gf128_set_zero`

```python
gf128_set_zero()
```

返回 GF(2^128) 零元

### `gf128_set_one`

```python
gf128_set_one()
```

返回 GF(2^128) 单位元

### `gf128_add`

```python
gf128_add(a, b)
```

GF(2^128) 加法（异或）

### `gf128_mul`

```python
gf128_mul(a, b)
```

GF(2^128) 乘法

### `gf128_mul_by_2`

```python
gf128_mul_by_2(a)
```

GF(2^128) 乘 x

### `gf128_from_bytes`

```python
gf128_from_bytes(data)
```

从16字节转换为 gf128_t

### `gf128_to_bytes`

```python
gf128_to_bytes(a)
```

将 gf128_t 转换为16字节

### `gf128_from_hex`

```python
gf128_from_hex(hex_str)
```

从32字符十六进制串解析 gf128_t

### `gf128_equ_hex`

```python
gf128_equ_hex(a, hex_str)
```

判断 gf128_t 是否等于给定十六进制串；非法格式返回False

### `gf128_print`

```python
gf128_print(a, fmt=16, ind=0, label='a')
```

返回 gf128_t 的可读文本

### `ghash`

```python
ghash(h, aad, ciphertext)
```

GHASH 一次性计算，h/aad/ciphertext 为字节串，返回16字节

### `ghash_init`

```python
ghash_init(h, aad)
```

初始化 GHASH 上下文（void）

### `ghash_update`

```python
ghash_update(ctx, ciphertext)
```

更新 GHASH 数据（void）

### `ghash_finish`

```python
ghash_finish(ctx)
```

完成 GHASH，返回16字节

### `sm4_ecb_encrypt_init`

```python
sm4_ecb_encrypt_init(key)
```

初始化SM4 ECB加密上下文（key 为16字节原始密钥）

### `sm4_ecb_encrypt_update`

```python
sm4_ecb_encrypt_update(ctx, data)
```

更新SM4 ECB加密数据

### `sm4_ecb_encrypt_finish`

```python
sm4_ecb_encrypt_finish(ctx)
```

完成SM4 ECB加密

### `sm4_ecb_decrypt_init`

```python
sm4_ecb_decrypt_init(key)
```

初始化SM4 ECB解密上下文（key 为16字节原始密钥）

### `sm4_ecb_decrypt_update`

```python
sm4_ecb_decrypt_update(ctx, data)
```

更新SM4 ECB解密数据

### `sm4_ecb_decrypt_finish`

```python
sm4_ecb_decrypt_finish(ctx)
```

完成SM4 ECB解密

### `sm4_ofb_encrypt`

```python
sm4_ofb_encrypt(key, iv, data)
```

SM4 OFB 一次性加密/解密（key 须由 sm4_set_encrypt_key 设置；返回更新后的 IV 与输出）

### `sm4_ofb_encrypt_init`

```python
sm4_ofb_encrypt_init(key, iv)
```

初始化SM4 OFB上下文（key 为16字节原始密钥，iv 为16字节）

### `sm4_ofb_encrypt_update`

```python
sm4_ofb_encrypt_update(ctx, data)
```

更新SM4 OFB数据

### `sm4_ofb_encrypt_finish`

```python
sm4_ofb_encrypt_finish(ctx)
```

完成SM4 OFB

### `sm4_cfb_encrypt`

```python
sm4_cfb_encrypt(key, sbytes, iv, data)
```

SM4 CFB 一次性加密（key 须由 sm4_set_encrypt_key 设置；返回更新后的 IV 与输出）

### `sm4_cfb_decrypt`

```python
sm4_cfb_decrypt(key, sbytes, iv, data)
```

SM4 CFB 一次性解密（key 须由 sm4_set_encrypt_key 设置；返回更新后的 IV 与输出）

### `sm4_cfb_encrypt_init`

```python
sm4_cfb_encrypt_init(key, iv, sbytes=16)
```

初始化SM4 CFB加密上下文（key 为16字节原始密钥，iv 为16字节，sbytes 为1..16）

### `sm4_cfb_encrypt_update`

```python
sm4_cfb_encrypt_update(ctx, data)
```

更新SM4 CFB加密数据

### `sm4_cfb_encrypt_finish`

```python
sm4_cfb_encrypt_finish(ctx)
```

完成SM4 CFB加密

### `sm4_cfb_decrypt_init`

```python
sm4_cfb_decrypt_init(key, iv, sbytes=16)
```

初始化SM4 CFB解密上下文（key 为16字节原始密钥，iv 为16字节，sbytes 为1..16）

### `sm4_cfb_decrypt_update`

```python
sm4_cfb_decrypt_update(ctx, data)
```

更新SM4 CFB解密数据

### `sm4_cfb_decrypt_finish`

```python
sm4_cfb_decrypt_finish(ctx)
```

完成SM4 CFB解密

### `sm4_ccm_encrypt`

```python
sm4_ccm_encrypt(key, iv, aad, plaintext, taglen=16)
```

SM4 CCM 加密（key 须由 sm4_set_encrypt_key 设置），返回 (密文, tag)。
IV 长度 7..13 字节；taglen 为 4..16 的偶整数；
明文长度须小于 2^(8*(15-len(iv))) 字节（IV 长度 8..13 时有此上限）。

### `sm4_ccm_decrypt`

```python
sm4_ccm_decrypt(key, iv, aad, ciphertext, tag)
```

SM4 CCM 解密（key 须由 sm4_set_encrypt_key 设置），验证 tag 并返回明文。
IV 长度 7..13 字节；tag 长度 4..16 且为偶数；
密文长度须小于 2^(8*(15-len(iv))) 字节（IV 长度 8..13 时有此上限）。

### `sm4_xts_encrypt`

```python
sm4_xts_encrypt(key1, key2, tweak, data)
```

SM4 XTS 加密（key1/key2 均须由 sm4_set_encrypt_key 设置，data 长度>=16）

### `sm4_xts_decrypt`

```python
sm4_xts_decrypt(key1, key2, tweak, data)
```

SM4 XTS 解密（key1 须由 sm4_set_decrypt_key 设置，key2 由 sm4_set_encrypt_key 设置）

### `sm4_xts_encrypt_init`

```python
sm4_xts_encrypt_init(key32, iv, data_unit_size=512)
```

初始化 SM4 XTS 加密上下文。
key32 为 32 字节 key1||key2，data_unit_size 为 >=16 的整数；
流式输入总长度需为 data_unit_size 的整数倍。

### `sm4_xts_encrypt_update`

```python
sm4_xts_encrypt_update(ctx, data)
```

更新 SM4 XTS 加密数据（输出缓冲区含 data_unit_size+16 余量）

### `sm4_xts_encrypt_finish`

```python
sm4_xts_encrypt_finish(ctx)
```

完成 SM4 XTS 加密（释放内部缓冲区）

### `sm4_xts_decrypt_init`

```python
sm4_xts_decrypt_init(key32, iv, data_unit_size=512)
```

初始化 SM4 XTS 解密上下文。
key32 为 32 字节 key1||key2，data_unit_size 为 >=16 的整数；
流式输入总长度需为 data_unit_size 的整数倍。

### `sm4_xts_decrypt_update`

```python
sm4_xts_decrypt_update(ctx, data)
```

更新 SM4 XTS 解密数据（输出缓冲区含 data_unit_size+16 余量）

### `sm4_xts_decrypt_finish`

```python
sm4_xts_decrypt_finish(ctx)
```

完成 SM4 XTS 解密（释放内部缓冲区）

### `sm4_cbc_mac_init`

```python
sm4_cbc_mac_init(key)
```

初始化 SM4-CBC-MAC，key 为 16 字节密钥，初始 IV 为全零

### `sm4_cbc_mac_update`

```python
sm4_cbc_mac_update(ctx, data)
```

更新 SM4-CBC-MAC 数据（空数据为空操作）

### `sm4_cbc_mac_finish`

```python
sm4_cbc_mac_finish(ctx)
```

完成 SM4-CBC-MAC 并返回 16 字节 MAC；末尾不足一块时按零填充后加密

### `sm4_cbc_sm3_hmac_encrypt_init`

```python
sm4_cbc_sm3_hmac_encrypt_init(key, iv, aad=b'')
```

初始化 SM4-CBC-SM3-HMAC 加密上下文（key 48 字节，iv 16 字节）

### `sm4_cbc_sm3_hmac_encrypt_update`

```python
sm4_cbc_sm3_hmac_encrypt_update(ctx, data)
```

更新 SM4-CBC-SM3-HMAC 加密数据（输出缓冲区额外预留一块）

### `sm4_cbc_sm3_hmac_encrypt_finish`

```python
sm4_cbc_sm3_hmac_encrypt_finish(ctx)
```

完成加密，返回 PKCS#7 填充后的末尾密文及 32 字节 HMAC 标签

### `sm4_cbc_sm3_hmac_decrypt_init`

```python
sm4_cbc_sm3_hmac_decrypt_init(key, iv, aad=b'')
```

初始化 SM4-CBC-SM3-HMAC 解密上下文（key 48 字节，iv 16 字节）

### `sm4_cbc_sm3_hmac_decrypt_update`

```python
sm4_cbc_sm3_hmac_decrypt_update(ctx, data)
```

更新 SM4-CBC-SM3-HMAC 解密数据（输入流末尾保留32字节HMAC标签，可分段传入）

### `sm4_cbc_sm3_hmac_decrypt_finish`

```python
sm4_cbc_sm3_hmac_decrypt_finish(ctx)
```

完成解密并校验 HMAC 标签、去除 PKCS#7 填充；标签不匹配抛出 NativeError

### `sm4_ctr_sm3_hmac_encrypt_init`

```python
sm4_ctr_sm3_hmac_encrypt_init(key, iv, aad=b'')
```

初始化 SM4-CTR-SM3-HMAC 加密上下文（key 48 字节，iv 16 字节）

### `sm4_ctr_sm3_hmac_encrypt_update`

```python
sm4_ctr_sm3_hmac_encrypt_update(ctx, data)
```

更新 SM4-CTR-SM3-HMAC 加密数据

### `sm4_ctr_sm3_hmac_encrypt_finish`

```python
sm4_ctr_sm3_hmac_encrypt_finish(ctx)
```

完成加密，返回末尾密文（CTR 无填充）及 32 字节 HMAC 标签

### `sm4_ctr_sm3_hmac_decrypt_init`

```python
sm4_ctr_sm3_hmac_decrypt_init(key, iv, aad=b'')
```

初始化 SM4-CTR-SM3-HMAC 解密上下文（key 48 字节，iv 16 字节）

### `sm4_ctr_sm3_hmac_decrypt_update`

```python
sm4_ctr_sm3_hmac_decrypt_update(ctx, data)
```

更新 SM4-CTR-SM3-HMAC 解密数据（输入流末尾保留32字节HMAC标签，可分段传入）

### `sm4_ctr_sm3_hmac_decrypt_finish`

```python
sm4_ctr_sm3_hmac_decrypt_finish(ctx)
```

完成解密并校验 HMAC 标签（CTR 无填充）；标签不匹配抛出 NativeError

## 类与结构体

### `gf128_t`

```python
class gf128_t
```

GF(2^128) 元素（hi/lo 两个 64 位字）

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `hi` | `c_ulonglong` |
| `lo` | `c_ulonglong` |

### `GHASH_CTX`

```python
class GHASH_CTX
```

GHASH 流式上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `H` | `gf128_t` |
| `X` | `gf128_t` |
| `aadlen` | `c_ulonglong` |
| `clen` | `c_ulonglong` |
| `block` | `c_ubyte[16]` |
| `num` | `c_ulonglong` |

### `SM4_KEY`

```python
class SM4_KEY
```

SM4 轮密钥结构（rk 数组）

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `rk` | `c_ulong[32]` |

### `SM4_CBC_CTX`

```python
class SM4_CBC_CTX
```

SM4 CBC 流式上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `sm4_key` | `SM4_KEY` |
| `iv` | `c_ubyte[16]` |
| `block` | `c_ubyte[16]` |
| `block_nbytes` | `c_ulonglong` |

### `SM4_CTR_CTX`

```python
class SM4_CTR_CTX
```

SM4 CTR 流式上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `sm4_key` | `SM4_KEY` |
| `ctr` | `c_ubyte[16]` |
| `block` | `c_ubyte[16]` |
| `block_nbytes` | `c_ulonglong` |

### `SM4_GCM_CTX`

```python
class SM4_GCM_CTX
```

SM4 GCM 流式上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `enc_ctx` | `SM4_CTR_CTX` |
| `mac_ctx` | `GHASH_CTX` |
| `Y` | `c_ubyte[16]` |
| `taglen` | `c_ulonglong` |
| `mac` | `c_ubyte[16]` |
| `maclen` | `c_ulonglong` |
| `encedlen` | `c_ulonglong` |

### `Sm4Ecb`

```python
class Sm4Ecb(key, encrypt=True)
```

SM4 ECB 模式

#### `Sm4Ecb.encrypt`

```python
encrypt(block)
```

加密/解密单个 16 字节分组

### `Sm4Cbc`

```python
class Sm4Cbc(key, iv, encrypt=True)
```

SM4 CBC 模式

#### `Sm4Cbc.update`

```python
update(data)
```

更新 CBC 数据并返回当前输出

#### `Sm4Cbc.finish`

```python
finish()
```

完成 CBC 并返回最终输出

### `Sm4Ctr`

```python
class Sm4Ctr(key, ctr)
```

SM4 CTR 模式

#### `Sm4Ctr.update`

```python
update(data)
```

更新 CTR 数据并返回当前输出

#### `Sm4Ctr.finish`

```python
finish()
```

完成 CTR 并返回最终输出

### `Sm4Gcm`

```python
class Sm4Gcm(key, iv, aad, taglen=16, encrypt=True)
```

SM4 GCM 模式

#### `Sm4Gcm.update`

```python
update(data)
```

更新 GCM 数据并返回当前输出

#### `Sm4Gcm.finish`

```python
finish()
```

完成 GCM 并返回最终输出

### `SM4_ECB_CTX`

```python
class SM4_ECB_CTX
```

SM4 ECB 流式上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `sm4_key` | `SM4_KEY` |
| `block` | `c_ubyte[16]` |
| `block_nbytes` | `c_ulonglong` |

### `SM4_OFB_CTX`

```python
class SM4_OFB_CTX
```

SM4 OFB 流式上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `sm4_key` | `SM4_KEY` |
| `iv` | `c_ubyte[16]` |
| `block` | `c_ubyte[16]` |
| `block_nbytes` | `c_ulonglong` |

### `SM4_CFB_CTX`

```python
class SM4_CFB_CTX
```

SM4 CFB 流式上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `sm4_key` | `SM4_KEY` |
| `iv` | `c_ubyte[16]` |
| `block` | `c_ubyte[16]` |
| `block_nbytes` | `c_ulonglong` |
| `sbytes` | `c_ulonglong` |

### `SM4_XTS_CTX`

```python
class SM4_XTS_CTX
```

SM4 XTS 流式上下文（finish 或对象回收时释放内部缓冲区）

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `key1` | `SM4_KEY` |
| `key2` | `SM4_KEY` |
| `tweak` | `c_ubyte[16]` |
| `data_unit_size` | `c_ulonglong` |
| `block` | `c_void_p` |
| `block_nbytes` | `c_ulonglong` |

#### `SM4_XTS_CTX.close`

```python
close()
```

释放流式 XTS 内部 C 缓冲区（幂等；已调用 finish 后为空操作）

### `SM4_CBC_MAC_CTX`

```python
class SM4_CBC_MAC_CTX
```

SM4-CBC-MAC 流式上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `key` | `SM4_KEY` |
| `iv` | `c_ubyte[16]` |
| `ivlen` | `c_ulonglong` |

### `SM4_CBC_SM3_HMAC_CTX`

```python
class SM4_CBC_SM3_HMAC_CTX
```

SM4-CBC-SM3-HMAC 组合模式上下文（key 前16字节用于 SM4，后32字节用于 HMAC）

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `enc_ctx` | `SM4_CBC_CTX` |
| `mac_ctx` | `SM3_HMAC_CTX` |
| `mac` | `c_ubyte[32]` |
| `maclen` | `c_ulonglong` |

### `SM4_CTR_SM3_HMAC_CTX`

```python
class SM4_CTR_SM3_HMAC_CTX
```

SM4-CTR-SM3-HMAC 组合模式上下文（key 前16字节用于 SM4，后32字节用于 HMAC）

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `enc_ctx` | `SM4_CTR_CTX` |
| `mac_ctx` | `SM3_HMAC_CTX` |
| `mac` | `c_ubyte[32]` |
| `maclen` | `c_ulonglong` |
