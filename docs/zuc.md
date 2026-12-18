# ZUC 序列密码

`gmllc.zuc` 封装 ZUC-128 与 ZUC-256 的流密码、MAC、LTE EEA 加密和 EIA 完整性算法。

```python
from gmllc import zuc
```

## 常量

| 常量 | 值 | 说明 |
| --- | --- | --- |
| `ZUC_KEY_SIZE` / `ZUC_IV_SIZE` | 16 / 16 | ZUC-128 密钥/IV 字节数 |
| `ZUC_MAC_SIZE` | 4 | ZUC-128 MAC 字节数 |
| `ZUC256_KEY_SIZE` / `ZUC256_IV_SIZE` | 32 / 23 | ZUC-256 密钥/IV 字节数 |
| `ZUC256_MAC32_SIZE` / `MAC64_SIZE` / `MAC128_SIZE` | 4 / 8 / 16 | ZUC-256 MAC 输出字节数 |
| `ZUC256_MIN_MAC_SIZE` / `MAX_MAC_SIZE` | 4 / 16 | 输出范围 |

## 核心 API 速查

| 功能 | 接口 | 返回值 |
| --- | --- | --- |
| ZUC-128 初始化 | `zuc_init(state, key, iv)` | `None`（原地初始化 `ZUC_STATE`） |
| ZUC-128 密钥流 | `zuc_generate_keystream(state, nwords)` | `nwords * 4` 字节（大端输出） |
| ZUC-128 单字 | `zuc_generate_keyword(state)` | 32 位整数 |
| ZUC-128 加解密 | `zuc_encrypt(state, data)` | 与 `data` 等长字节串 |
| ZUC-128 流式类 | `Zuc(key, iv)`：`update(data)`, `finish()` | 可拼接的字节串 |
| ZUC-128 MAC | `zuc_mac_init(ctx, key, iv)`, `zuc_mac_update(ctx, data)`, `zuc_mac_finish(ctx, data, nbits)` | 4 字节 MAC |
| ZUC-128 MAC 类 | `ZucMac(key, iv)`：`update(data)`, `finish(data, nbits)` | 4 字节 MAC |
| LTE EEA 加密 | `zuc_eea_encrypt(input_words, nbits, key, count, bearer, direction)` | 输出 32 位字列表 |
| LTE EIA MAC | `zuc_eia_generate_mac(data_words, nbits, key, count, bearer, direction)` | 32 位整数 MAC |
| ZUC-256 初始化 | `zuc256_init(state, key, iv)` | `None` |
| ZUC-256 密钥流 | `zuc256_generate_keystream(state, nwords)` / `zuc256_generate_keyword(state)` | 字节串 / 32 位整数 |
| ZUC-256 MAC | `zuc256_mac_init(ctx, key, iv, macbits)`, `zuc256_mac_update(ctx, data)`, `zuc256_mac_finish(ctx, data, nbits, mac_size=None)` | 4/8/16 字节 MAC |
| ZUC-256 MAC 类 | `Zuc256Mac(key, iv, macbits=32)`：`update(data)`, `finish(data, nbits, mac_size=None)` | 对应长度 MAC |

## 使用示例

### ZUC-128 流密码

```python
from gmllc import zuc

key = bytes(range(16))
iv = bytes(range(16, 32))
msg = b"Hello, ZUC-128 stream cipher!"

# 底层状态接口
state = zuc.ZUC_STATE()
zuc.zuc_init(state, key, iv)
ct = zuc.zuc_encrypt(state, msg)

state2 = zuc.ZUC_STATE()
zuc.zuc_init(state2, key, iv)
assert zuc.zuc_encrypt(state2, ct) == msg

# 生成密钥流（大端逐字输出）
state3 = zuc.ZUC_STATE()
zuc.zuc_init(state3, key, iv)
keystream = zuc.zuc_generate_keystream(state3, 10)   # 40 字节
kw = zuc.zuc_generate_keyword(state3)                 # 32 位整数

# 流式便捷类
enc = zuc.Zuc(key, iv)
ct = enc.update(msg[:10]) + enc.update(msg[10:]) + enc.finish()
dec = zuc.Zuc(key, iv)
assert dec.update(ct) + dec.finish() == msg
```

### ZUC-128 MAC 与 LTE EEA/EIA

```python
from gmllc import zuc

key = bytes(range(16))
iv = bytes(range(16, 32))
msg = b"Message for ZUC MAC"

# 流式 MAC，消息已全部 update 后 finish 传 b"", 0
ctx = zuc.ZUC_MAC_CTX()
zuc.zuc_mac_init(ctx, key, iv)
zuc.zuc_mac_update(ctx, msg)
mac = zuc.zuc_mac_finish(ctx, b"", 0)
assert len(mac) == 4

mac_obj = zuc.ZucMac(key, iv)
mac_obj.update(msg)
assert mac_obj.finish(b"", 0) == mac

# LTE EEA（input_words 为 32 位字列表，个数 = ceil(nbits/32)）
words = [0x01234567, 0x89ABCDEF, 0x01234567, 0x89ABCDEF]
nbits = 128
out = zuc.zuc_eea_encrypt(words, nbits, key, 0x12345678, 5, 0)
back = zuc.zuc_eea_encrypt(out, nbits, key, 0x12345678, 5, 0)
assert back == words

# LTE EIA（返回 32 位整数 MAC）
mac32 = zuc.zuc_eia_generate_mac(words, nbits, key, 0x12345678, 5, 0)
```

### ZUC-256 流密码与 MAC

```python
from gmllc import zuc

key = bytes(range(32))
iv = bytes(range(23))
state = zuc.ZUC_STATE()
zuc.zuc256_init(state, key, iv)
ks = zuc.zuc256_generate_keystream(state, 8)
assert len(ks) == 32

# macbits 只接受整数 32 / 64 / 128
for macbits, size in ((32, 4), (64, 8), (128, 16)):
    ctx = zuc.ZUC256_MAC_CTX()
    zuc.zuc256_mac_init(ctx, key, iv, macbits)
    zuc.zuc256_mac_update(ctx, b"ZUC-256 message")
    mac = zuc.zuc256_mac_finish(ctx, b"", 0, size)
    assert len(mac) == size
```

## 注意事项

- 密钥流按大端序逐字输出，与 `zuc_encrypt` 及单字接口一致。
- EEA/EIA 的 `input_words`/`data_words` 个数必须等于 `ceil(nbits / 32)`，否则抛出 `ValueError`；`count` 为 0..0xFFFFFFFF 的整数，`bearer` 为 0..31，`direction` 为 0 或 1。
- `zuc_mac_finish(ctx, data, nbits)` / `zuc256_mac_finish(...)` 的 `data` 是最后一段数据；如果消息已全部通过 `update` 送入，传 `b"", 0`。
- `zuc256_mac_init` 的 `macbits` 只接受整数 32/64/128（拒绝 `32.0`、`True` 等）；`mac_size` 若指定必须不小于实际输出长度。
- `*_init`/`*_update`/`*_finish` 直接操作传入的 ctypes 上下文对象，无需实例化类也可以使用。

完整签名见 [ZUC API 参考](api/zuc.md)；完整示例见 `examples/example_zuc.py`。
