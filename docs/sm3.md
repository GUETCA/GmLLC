# SM3 杂凑算法

`gmllc.sm3` 封装 GmSSL 3.2.0 的 SM3 哈希、HMAC、KDF、PBKDF2、DIGEST 通用摘要和 HKDF 接口。底层全部由官方动态库计算。

```python
from gmllc import sm3
```

## 常量

| 常量 | 值 | 说明 |
| --- | --- | --- |
| `SM3_DIGEST_SIZE` | 32 | 摘要字节数 |
| `SM3_BLOCK_SIZE` | 64 | 压缩块字节数 |
| `SM3_STATE_WORDS` | 8 | 状态字数 |
| `SM3_HMAC_SIZE` | 32 | HMAC 输出字节数 |
| `SM3_HKDF_MAX_INFO_SIZE` | 8160 | HKDF 最大输出字节数 |
| `SM3_PBKDF2_MIN_ITER` / `MAX_ITER` | 10000 / 16777215 | PBKDF2 迭代次数范围 |
| `SM3_PBKDF2_MAX_SALT_SIZE` | 64 | PBKDF2 salt 最大字节数 |

## 核心 API 速查

| 功能 | 接口 | 返回值 |
| --- | --- | --- |
| 流式哈希 | `sm3_init()`, `sm3_update(ctx, data)`, `sm3_finish(ctx)` | `sm3_finish` 返回 32 字节 `bytes` |
| 哈希便捷类 | `Sm3()`：`update(data)`, `digest()`, `reset()`, `copy()` | `digest` 返回 32 字节 |
| HMAC | `sm3_hmac_init(key)`, `sm3_hmac_update(ctx, data)`, `sm3_hmac_finish(ctx)` | 32 字节 MAC |
| HMAC 便捷类 | `Sm3Hmac(key)`：`update(data)`, `generate_mac()`, `reset(key)` | 32 字节 MAC |
| KDF | `sm3_kdf_init(outlen)`, `sm3_kdf_update(ctx, data)`, `sm3_kdf_finish(ctx)` | `outlen` 字节 |
| KDF 便捷类 | `Sm3Kdf(outlen)`：`update(data)`, `finish()` | `outlen` 字节 |
| PBKDF2 | `sm3_pbkdf2(passwd, salt, iterator, keylen)` | `keylen` 字节 |
| 通用摘要 | `sm3_digest_init(key=None)`, `sm3_digest_update(ctx, data)`, `sm3_digest_finish(ctx)` | 32 字节摘要/MAC |
| HKDF | `sm3_hkdf_extract(salt, ikm)` → 32 字节 PRK；`sm3_hkdf_expand(prk, opt_info, outlen)` → 输出密钥 | `bytes` |
| 块压缩 | `sm3_compress_blocks(digest, data, blocks)` | `list`/数组原地修改返回 `None`；`tuple` 返回新 tuple |

## 使用示例

### 普通哈希与流式哈希

```python
from gmllc import sm3

# 底层上下文接口
ctx = sm3.sm3_init()
sm3.sm3_update(ctx, b"abc")
dgst = sm3.sm3_finish(ctx)
assert dgst.hex() == "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"

# 分块更新
ctx = sm3.sm3_init()
sm3.sm3_update(ctx, b"Hello, ")
sm3.sm3_update(ctx, b"SM3!")
dgst = sm3.sm3_finish(ctx)

# 便捷类；digest() 后继续使用前需要 reset()
h = sm3.Sm3()
h.update(b"Hello, ")
state = h.copy()          # 复制当前中间状态
h.update(b"World!")
state.update(b"SM3!")
print(h.digest().hex(), state.digest().hex())

# 空消息
ctx = sm3.sm3_init()
assert len(sm3.sm3_finish(ctx)) == 32
```

### HMAC

```python
from gmllc import sm3

ctx = sm3.sm3_hmac_init("secret-key")     # 支持 str / bytes-like，长度任意
sm3.sm3_hmac_update(ctx, b"message")
mac1 = sm3.sm3_hmac_finish(ctx)

hmac_obj = sm3.Sm3Hmac(b"secret-key")
hmac_obj.update(b"message")
mac2 = hmac_obj.generate_mac()
assert mac1 == mac2 and len(mac1) == 32
```

### KDF 与 PBKDF2

```python
from gmllc import sm3

# KDF（注意：不是一次性函数，需 init → update → finish）
ctx = sm3.sm3_kdf_init(48)
sm3.sm3_kdf_update(ctx, b"shared-secret-material")
key48 = sm3.sm3_kdf_finish(ctx)
assert len(key48) == 48

kdf = sm3.Sm3Kdf(32)
kdf.update(b"shared-secret-material")
key32 = kdf.finish()

# PBKDF2
salt = b"12345678"    # 编码后长度 1..64
key = sm3.sm3_pbkdf2("password", salt, 10000, 32)
assert len(key) == 32
```

### DIGEST 通用接口

```python
from gmllc import sm3

# 普通摘要模式
ctx = sm3.sm3_digest_init()
sm3.sm3_digest_update(ctx, b"hello")
dgst = sm3.sm3_digest_finish(ctx)

# HMAC 模式：key 编码后长度需为 12..64 字节
ctx = sm3.sm3_digest_init(b"0123456789ab")
sm3.sm3_digest_update(ctx, b"hello")
mac = sm3.sm3_digest_finish(ctx)
```

### HKDF

```python
from gmllc import sm3

prk = sm3.sm3_hkdf_extract(b"0123456789abcdef", b"input-key-material")
okm = sm3.sm3_hkdf_expand(prk, b"context-info", 48)
assert len(prk) == 32 and len(okm) == 48
```

### 块压缩

```python
from gmllc import sm3

# digest 接受长度 8 的 list、tuple 或 (c_uint32 * 8) 数组
digest = [0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
          0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E]
sm3.sm3_compress_blocks(digest, bytes(64), 1)
```

## 注意事项

- `sm3_finish` / `sm3_hmac_finish` / `sm3_kdf_finish` / `sm3_digest_finish` 会完成并改变上下文状态，继续使用前请重新 `init` 或 `reset`。
- `sm3_digest_update` 对空数据为空操作（底层 C 接口会拒绝空输入）。
- `sm3_kdf_init(outlen)` 的 `outlen` 必须为非负整数；`sm3_pbkdf2` 的 `salt` 编码后长度须为 1..64 字节，`iterator` 须为 10000..16777215 的整数，`keylen` 须为非负整数。
- `sm3_hkdf_expand` 的 `outlen` 须为 0..8160 的整数；`prk` 为 32 字节。
- `sm3_hmac_init` 的 `key` 长度任意；但 `sm3_digest_init(key)` 的 key 长度须为 12..64 字节。

完整签名与逐函数说明见 [SM3 API 参考](api/sm3.md)；完整示例见 `examples/example_sm3.py`。
