# SM4 分组密码

`gmllc.sm4` 封装 GmSSL 3.2.0 的 SM4 分组密码、各工作模式、GF128/GHASH 以及 CBC-MAC、CBC/CTR-SM3-HMAC 组合模式。

```python
from gmllc import sm4
```

## 常量

| 常量 | 值 | 说明 |
| --- | --- | --- |
| `SM4_KEY_SIZE` | 16 | 原始密钥字节数 |
| `SM4_BLOCK_SIZE` | 16 | 分组字节数 |
| `SM4_NUM_ROUNDS` | 32 | 轮数 |
| `SM4_GCM_MIN_IV_SIZE` / `MAX_IV_SIZE` / `DEFAULT_IV_SIZE` | 1 / 64 / 12 | GCM IV 范围与默认长度 |
| `SM4_GCM_MIN_TAG_SIZE` / `MAX_TAG_SIZE` / `DEFAULT_TAG_SIZE` | 12 / 16 / 16 | GCM 标签长度 |
| `SM4_CBC_MAC_SIZE` | 16 | CBC-MAC 输出字节数 |
| `SM4_CBC_SM3_HMAC_KEY_SIZE` / `IV_SIZE` | 48 / 16 | CBC-SM3-HMAC 参数 |
| `SM4_CTR_SM3_HMAC_KEY_SIZE` / `IV_SIZE` | 48 / 16 | CTR-SM3-HMAC 参数 |

## 密钥对象与模式规则

底层一次性接口接收的 `SM4_KEY` 是已经展开的轮密钥，需先通过以下接口设置：

```python
from gmllc import sm4

raw_key = bytes(range(16))
enc_key = sm4.sm4_set_encrypt_key(raw_key)   # 加密轮密钥
dec_key = sm4.sm4_set_decrypt_key(raw_key)   # 解密轮密钥
```

| 模式 | 加密使用 | 解密使用 |
| --- | --- | --- |
| ECB / CBC（含 Padding / 流式） | `enc_key` | `dec_key` |
| CTR / CTR32 / OFB / CFB / GCM / CCM | `enc_key` | `enc_key`（对称加解密） |
| XTS 一次性 | `key1=enc_key`, `key2=enc_key` | `key1=dec_key`, `key2=enc_key` |
| CBC-MAC / CBC-SM3-HMAC / CTR-SM3-HMAC | 直接传 16/48 字节原始 key | 解密接口直接传原始 key |

便捷类 `Sm4Ecb`、`Sm4Cbc`、`Sm4Ctr`、`Sm4Gcm` 会接收原始密钥并自动处理轮密钥和上下文。

## 核心 API 速查

| 功能 | 接口 | 返回值 |
| --- | --- | --- |
| 单块 ECB | `sm4_encrypt(key, block)` | 16 字节 |
| 批量 ECB | `sm4_encrypt_blocks(key, data)` | 与输入等长字节串（长度须为 16 倍数） |
| CBC PKCS#7 | `sm4_cbc_padding_encrypt(key, iv, data)` / `sm4_cbc_padding_decrypt(key, iv, data)` | 密文 / 明文 |
| CBC 流式 | `sm4_cbc_encrypt_init(key, iv)`、`..._update`、`..._finish`；解密同理 | 拼接各段输出 |
| CTR / CTR32 | `sm4_ctr_encrypt(key, ctr, data)` / `sm4_ctr32_encrypt(...)` | `(更新后的ctr, 输出)` |
| GCM 一次性 | `sm4_gcm_encrypt(key, iv, aad, plaintext, taglen=16)` / `sm4_gcm_decrypt(key, iv, aad, ciphertext, tag)` | `(密文, tag)` / 明文 |
| GCM 流式 | `sm4_gcm_encrypt_init(key, keylen, iv, aad, taglen=16)` 等 | 加密 `finish` 末尾含 tag；解密输入末尾需含 tag |
| OFB | `sm4_ofb_encrypt(key, iv, data)` | `(更新后的iv, 输出)` |
| CFB | `sm4_cfb_encrypt(key, sbytes, iv, data)` / `sm4_cfb_decrypt(...)` | `(更新后的iv, 输出)` |
| CCM | `sm4_ccm_encrypt(key, iv, aad, plaintext, taglen=16)` / `sm4_ccm_decrypt(...)` | `(密文, tag)` / 明文 |
| XTS 一次性 | `sm4_xts_encrypt(key1, key2, tweak, data)` / `sm4_xts_decrypt(...)` | 密文 / 明文 |
| XTS 流式 | `sm4_xts_encrypt_init(key32, iv, data_unit_size=512)` 等 | 输出字节串；`finish` 释放内部缓冲区 |
| CBC-MAC | `sm4_cbc_mac_init(key)`、`update`、`finish` | 16 字节 MAC |
| CBC-SM3-HMAC | `sm4_cbc_sm3_hmac_encrypt_init(key, iv, aad=b"")` 等 | 加密输出密文+32字节标签；解密校验并返回明文 |
| CTR-SM3-HMAC | `sm4_ctr_sm3_hmac_encrypt_init(key, iv, aad=b"")` 等 | 同上（无填充） |
| GF128/GHASH | `gf128_from_bytes`、`gf128_add/mul`、`ghash(h, aad, ct)` 等 | 对应元素 / 16 字节 |

## 使用示例

### ECB 与 CBC

```python
import gmllc
from gmllc import sm4

raw_key = gmllc.rand_bytes(sm4.SM4_KEY_SIZE)
enc_key = sm4.sm4_set_encrypt_key(raw_key)
dec_key = sm4.sm4_set_decrypt_key(raw_key)

# 单块
block = b"0123456789abcdef"
ct = sm4.sm4_encrypt(enc_key, block)
assert sm4.sm4_encrypt(dec_key, ct) == block

# CBC + PKCS#7
iv = gmllc.rand_bytes(sm4.SM4_BLOCK_SIZE)
msg = b"SM4 CBC test message"
ct = sm4.sm4_cbc_padding_encrypt(enc_key, iv, msg)
assert sm4.sm4_cbc_padding_decrypt(dec_key, iv, ct) == msg

# CBC 流式便捷类
enc = sm4.Sm4Cbc(raw_key, iv, encrypt=True)
ct2 = enc.update(msg[:7]) + enc.update(msg[7:]) + enc.finish()
assert ct2 == ct

dec = sm4.Sm4Cbc(raw_key, iv, encrypt=False)
pt2 = dec.update(ct2[:-16]) + dec.update(ct2[-16:]) + dec.finish()
assert pt2 == msg
```

### GCM 与 CCM

```python
import gmllc
from gmllc import sm4

raw_key = gmllc.rand_bytes(16)
enc_key = sm4.sm4_set_encrypt_key(raw_key)
msg = b"Authenticated SM4 message"

# GCM 一次性（IV 1..64 字节，taglen 12..16）
iv = gmllc.rand_bytes(12)
ct, tag = sm4.sm4_gcm_encrypt(enc_key, iv, b"aad", msg, 16)
assert sm4.sm4_gcm_decrypt(enc_key, iv, b"aad", ct, tag) == msg

# GCM 流式：加密 finish 输出含 tag；解密时把 tag 一并送入 update/流末尾
enc_ctx = sm4.sm4_gcm_encrypt_init(raw_key, 16, iv, b"aad", 16)
stream = (sm4.sm4_gcm_encrypt_update(enc_ctx, msg[:5])
          + sm4.sm4_gcm_encrypt_update(enc_ctx, msg[5:])
          + sm4.sm4_gcm_encrypt_finish(enc_ctx))
dec_ctx = sm4.sm4_gcm_decrypt_init(raw_key, 16, iv, b"aad", 16)
# 可全量或分段送入（含末尾 tag），finish 验证标签并返回剩余明文
pt = sm4.sm4_gcm_decrypt_update(dec_ctx, stream) + sm4.sm4_gcm_decrypt_finish(dec_ctx)
assert pt == msg

# CCM（IV 7..13 字节，taglen 4..16 偶整数）
iv_ccm = bytes(range(12))
ct, tag = sm4.sm4_ccm_encrypt(enc_key, iv_ccm, b"aad", msg, 16)
assert sm4.sm4_ccm_decrypt(enc_key, iv_ccm, b"aad", ct, tag) == msg
```

### CTR / OFB / CFB

```python
import gmllc
from gmllc import sm4

raw_key = gmllc.rand_bytes(16)
enc_key = sm4.sm4_set_encrypt_key(raw_key)
msg = b"SM4 stream modes work on any length"
iv = bytes(16)

# CTR：一次性返回更新后的计数器及输出
ctr_after, ct = sm4.sm4_ctr_encrypt(enc_key, iv, msg)
ctr_after2, pt = sm4.sm4_ctr_encrypt(enc_key, iv, ct)
assert pt == msg

# OFB 与 CFB
_, ofb_ct = sm4.sm4_ofb_encrypt(enc_key, iv, msg)
_, ofb_pt = sm4.sm4_ofb_encrypt(enc_key, iv, ofb_ct)
assert ofb_pt == msg

_, cfb_ct = sm4.sm4_cfb_encrypt(enc_key, 16, iv, msg)
_, cfb_pt = sm4.sm4_cfb_decrypt(enc_key, 16, iv, cfb_ct)
assert cfb_pt == msg
```

### XTS

```python
import gmllc
from gmllc import sm4

key32 = gmllc.rand_bytes(32)
k1e = sm4.sm4_set_encrypt_key(key32[:16])
k1d = sm4.sm4_set_decrypt_key(key32[:16])
k2e = sm4.sm4_set_encrypt_key(key32[16:])
tweak = bytes(range(16))
data = bytes(range(64))

# 一次性（data 长度 >= 16，允许非 16 倍数）
ct = sm4.sm4_xts_encrypt(k1e, k2e, tweak, data)
assert sm4.sm4_xts_decrypt(k1d, k2e, tweak, ct) == data

# 流式（key32 = key1||key2，输入总长度须为 data_unit_size 的整数倍）
ctx = sm4.sm4_xts_encrypt_init(key32, tweak, 64)
ct_stream = sm4.sm4_xts_encrypt_update(ctx, data) + sm4.sm4_xts_encrypt_finish(ctx)
ctx = sm4.sm4_xts_decrypt_init(key32, tweak, 64)
pt_stream = sm4.sm4_xts_decrypt_update(ctx, ct_stream) + sm4.sm4_xts_decrypt_finish(ctx)
assert pt_stream == data
```

### CBC-MAC 与 SM4-CBC/CTR-SM3-HMAC

```python
import gmllc
from gmllc import sm4

# CBC-MAC：16 字节密钥，初始 IV 为全零
key = gmllc.rand_bytes(16)
ctx = sm4.sm4_cbc_mac_init(key)
sm4.sm4_cbc_mac_update(ctx, b"SM4 CBC-MAC ")
sm4.sm4_cbc_mac_update(ctx, b"streaming")
mac = sm4.sm4_cbc_mac_finish(ctx)
assert len(mac) == 16

# SM4-CBC-SM3-HMAC / CTR-SM3-HMAC：48 字节组合密钥、16 字节 IV
combined_key = gmllc.rand_bytes(48)
iv = gmllc.rand_bytes(16)
aad = b"associated data"
msg = b"combined mode message"
for prefix in ("cbc", "ctr"):
    init_e = getattr(sm4, f"sm4_{prefix}_sm3_hmac_encrypt_init")
    upd_e = getattr(sm4, f"sm4_{prefix}_sm3_hmac_encrypt_update")
    fin_e = getattr(sm4, f"sm4_{prefix}_sm3_hmac_encrypt_finish")
    init_d = getattr(sm4, f"sm4_{prefix}_sm3_hmac_decrypt_init")
    upd_d = getattr(sm4, f"sm4_{prefix}_sm3_hmac_decrypt_update")
    fin_d = getattr(sm4, f"sm4_{prefix}_sm3_hmac_decrypt_finish")

    enc_ctx = init_e(combined_key, iv, aad)
    combined = upd_e(enc_ctx, msg) + fin_e(enc_ctx)   # 密文 + 32 字节标签
    dec_ctx = init_d(combined_key, iv, aad)
    recovered = upd_d(dec_ctx, combined) + fin_d(dec_ctx)
    assert recovered == msg
```

## 注意事项

- 一次性 CBC/ECB 解密使用 `dec_key`；GCM/CCM/CTR 等对称流模式加解密都使用 `enc_key`；XTS 解密使用 `key1=dec_key`、`key2=enc_key`。
- GCM IV 长度 1..64 字节、`taglen` 为 12..16 整数；CCM IV 长度 7..13 字节、`taglen` 为 4..16 偶整数，且消息长度受 IV 长度限制；CFB `sbytes` 为 1..16。
- GCM 流式解密和 CBC/CTR-SM3-HMAC 解密需要从输入流末尾解析认证标签；请确保标签完整传入（可单独分段传入）。
- XTS 流式数据总长度须为 `data_unit_size` 的整数倍，`data_unit_size` 须为 ≥16 的整数；`finish` 会释放内部缓冲区，也可主动调用 `ctx.close()`。
- GCM/CCM 认证失败、组合模式 HMAC 校验失败、PKCS#7 填充错误等都会抛出 `NativeError`，不会返回错误明文。
- 空明文在 GCM/CCM 中可用；`sm4_cbc_mac_update` 空数据为空操作。

完整签名见 [SM4 API 参考](api/sm4.md)；完整示例见 `examples/example_sm4.py`。
