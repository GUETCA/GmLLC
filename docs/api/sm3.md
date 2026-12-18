# SM3 杂凑算法 API 参考

> 对应模块：`GmLLC.sm3`  
> 模块手册：[../sm3.md](../sm3.md)  
> 本文由 `tools/generate_api_docs.py` 根据公开签名与文档字符串自动生成。

SM3 哈希、HMAC、KDF、PBKDF2、DIGEST、HKDF。

## 常量

| 常量 | 值 |
| --- | --- |
| `SM3_BLOCK_SIZE` | `64` |
| `SM3_DIGEST_SIZE` | `32` |
| `SM3_HKDF_MAX_INFO_SIZE` | `8160` |
| `SM3_HMAC_SIZE` | `32` |
| `SM3_PBKDF2_DEFAULT_SALT_SIZE` | `8` |
| `SM3_PBKDF2_MAX_ITER` | `16777215` |
| `SM3_PBKDF2_MAX_SALT_SIZE` | `64` |
| `SM3_PBKDF2_MIN_ITER` | `10000` |
| `SM3_STATE_WORDS` | `8` |

## 函数

### `sm3_compress_blocks`

```python
sm3_compress_blocks(digest, data, blocks)
```

SM3块压缩: 直接压缩指定数量的块，结果会写回digest。
支持 list（原地修改，返回None）、tuple（返回新的tuple）、(c_uint32 * 8)
类型的数组（如 SM3_CTX.digest，原地修改，返回None）；其他类型抛出 TypeError。
注意: data 至少需要 blocks * 64 字节。

### `sm3_init`

```python
sm3_init()
```

初始化SM3上下文

### `sm3_update`

```python
sm3_update(ctx, data)
```

更新SM3哈希数据

### `sm3_finish`

```python
sm3_finish(ctx)
```

完成SM3哈希，返回32字节摘要

### `sm3_hmac_init`

```python
sm3_hmac_init(key)
```

初始化SM3 HMAC（key 支持 str（UTF-8）或 bytes-like，长度任意）

### `sm3_hmac_update`

```python
sm3_hmac_update(ctx, data)
```

更新SM3 HMAC数据

### `sm3_hmac_finish`

```python
sm3_hmac_finish(ctx)
```

完成SM3 HMAC，返回32字节MAC

### `sm3_kdf_init`

```python
sm3_kdf_init(outlen)
```

初始化SM3 KDF（outlen 必须为非负整数，单位为字节）

### `sm3_kdf_update`

```python
sm3_kdf_update(ctx, data)
```

更新SM3 KDF输入

### `sm3_kdf_finish`

```python
sm3_kdf_finish(ctx)
```

完成SM3 KDF，返回派生密钥

### `sm3_pbkdf2`

```python
sm3_pbkdf2(passwd, salt, iterator, keylen)
```

SM3 PBKDF2: 基于口令的密钥派生。
passwd 支持 str（UTF-8 编码）或 bytes-like；salt 支持 str（UTF-8 编码）
或 bytes-like，编码后长度必须为 1..64 字节；iterator 必须为
10000..16777215 的整数；keylen 必须为非负整数（允许为 0）。

### `sm3_digest_init`

```python
sm3_digest_init(key=None)
```

初始化SM3摘要上下文。
key 为 None 时初始化普通哈希模式；传入 key（str 按 UTF-8 编码或 bytes-like，
长度 12..64 字节）时初始化 HMAC 模式。

### `sm3_digest_update`

```python
sm3_digest_update(ctx, data)
```

更新SM3摘要数据（空数据为空操作；底层 C 接口会拒绝空输入）

### `sm3_digest_finish`

```python
sm3_digest_finish(ctx)
```

完成SM3摘要

### `sm3_hkdf_extract`

```python
sm3_hkdf_extract(salt, ikm)
```

HKDF-Extract：返回32字节 PRK（salt/ikm 支持 str 或 bytes-like）

### `sm3_hkdf_expand`

```python
sm3_hkdf_expand(prk, opt_info, outlen)
```

HKDF-Expand：从32字节 PRK 派生 outlen 字节密钥。
prk 必须为32字节；opt_info 支持 str（UTF-8）或 bytes-like；
outlen 必须为 0..8160 的整数。

## 类与结构体

### `SM3_CTX`

```python
class SM3_CTX
```

SM3 哈希上下文（与 GmSSL SM3_CTX 布局一致）

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `digest` | `c_ulong[8]` |
| `nblocks` | `c_ulonglong` |
| `block` | `c_ubyte[64]` |
| `num` | `c_ulonglong` |

### `Sm3`

```python
class Sm3()
```

SM3 哈希便捷类

#### `Sm3.reset`

```python
reset()
```

重置为初始哈希状态

#### `Sm3.update`

```python
update(data)
```

更新待哈希数据

#### `Sm3.digest`

```python
digest()
```

返回32字节 SM3 摘要（调用后上下文已 finalize，继续使用前需 reset）

#### `Sm3.copy`

```python
copy()
```

复制当前上下文状态

### `SM3_HMAC_CTX`

```python
class SM3_HMAC_CTX
```

SM3 HMAC 上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `sm3_ctx` | `SM3_CTX` |
| `key` | `c_ubyte[64]` |

### `Sm3Hmac`

```python
class Sm3Hmac(key)
```

SM3 HMAC 便捷类

#### `Sm3Hmac.reset`

```python
reset(key)
```

重置 HMAC 状态并重新设置密钥（key 支持 str（UTF-8）或 bytes-like）

#### `Sm3Hmac.update`

```python
update(data)
```

更新待认证数据

#### `Sm3Hmac.generate_mac`

```python
generate_mac()
```

返回32字节 HMAC 值（调用后上下文状态改变，继续使用前需 reset）

### `SM3_KDF_CTX`

```python
class SM3_KDF_CTX
```

SM3 KDF 上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `sm3_ctx` | `SM3_CTX` |
| `outlen` | `c_ulonglong` |

### `Sm3Kdf`

```python
class Sm3Kdf(outlen)
```

SM3 KDF 便捷类

#### `Sm3Kdf.update`

```python
update(data)
```

更新 KDF 输入数据

#### `Sm3Kdf.finish`

```python
finish()
```

完成 KDF 并返回 outlen 字节派生密钥

### `SM3_DIGEST_CTX`

```python
class SM3_DIGEST_CTX
```

SM3 DIGEST 上下文（兼容哈希与 HMAC 模式）

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `sm3_ctx` | `SM3_CTX` |
| `key` | `c_ubyte[64]` |
| `state` | `c_long` |
