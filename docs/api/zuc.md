# ZUC 序列密码 API 参考

> 对应模块：`GmLLC.zuc`  
> 模块手册：[../zuc.md](../zuc.md)  
> 本文由 `tools/generate_api_docs.py` 根据公开签名与文档字符串自动生成。

ZUC-128/256 流密码、MAC、EEA/EIA。

## 常量

| 常量 | 值 |
| --- | --- |
| `ZUC256_IV_SIZE` | `23` |
| `ZUC256_KEY_SIZE` | `32` |
| `ZUC256_MAC128_SIZE` | `16` |
| `ZUC256_MAC32_SIZE` | `4` |
| `ZUC256_MAC64_SIZE` | `8` |
| `ZUC256_MAX_MAC_SIZE` | `16` |
| `ZUC256_MIN_MAC_SIZE` | `4` |
| `ZUC_IV_SIZE` | `16` |
| `ZUC_KEY_SIZE` | `16` |
| `ZUC_MAC_SIZE` | `4` |

## 函数

### `zuc_init`

```python
zuc_init(state, key, iv)
```

初始化ZUC-128状态

### `zuc_generate_keystream`

```python
zuc_generate_keystream(state, nwords)
```

生成ZUC-128密钥流（nwords个32位字，返回 nwords*4 字节，按大端序输出）

### `zuc_generate_keyword`

```python
zuc_generate_keyword(state)
```

生成单个ZUC-128密钥字

### `zuc_encrypt`

```python
zuc_encrypt(state, data)
```

ZUC-128直接加密（原地修改状态）

### `zuc_mac_init`

```python
zuc_mac_init(ctx, key, iv)
```

初始化ZUC-128 MAC

### `zuc_mac_update`

```python
zuc_mac_update(ctx, data)
```

更新ZUC-128 MAC

### `zuc_mac_finish`

```python
zuc_mac_finish(ctx, data, nbits)
```

完成ZUC-128 MAC计算，返回4字节MAC

### `zuc_eea_encrypt`

```python
zuc_eea_encrypt(input_words, nbits, key, count, bearer, direction)
```

ZUC-128 EEA加密: LTE加密算法（input_words 个数须等于 ceil(nbits/32)；
count 为32位无符号整数，bearer 为0..31，direction 为0或1）

### `zuc_eia_generate_mac`

```python
zuc_eia_generate_mac(data_words, nbits, key, count, bearer, direction)
```

ZUC-128 EIA: 生成MAC（LTE完整性算法；data_words 个数须等于 ceil(nbits/32)；
count 为32位无符号整数，bearer 为0..31，direction 为0或1）

### `zuc_encrypt_init`

```python
zuc_encrypt_init(ctx, key, iv)
```

初始化ZUC加密上下文

### `zuc_encrypt_update`

```python
zuc_encrypt_update(ctx, data)
```

更新ZUC加密

### `zuc_encrypt_finish`

```python
zuc_encrypt_finish(ctx)
```

完成ZUC加密

### `zuc256_init`

```python
zuc256_init(state, key, iv)
```

初始化ZUC-256状态

### `zuc256_generate_keystream`

```python
zuc256_generate_keystream(state, nwords)
```

生成ZUC-256密钥流（nwords个32位字，返回 nwords*4 字节，按大端序输出）

### `zuc256_generate_keyword`

```python
zuc256_generate_keyword(state)
```

生成单个ZUC-256密钥字

### `zuc256_mac_init`

```python
zuc256_mac_init(ctx, key, iv, macbits)
```

初始化ZUC-256 MAC (macbits 必须为整数 32/64/128)

### `zuc256_mac_update`

```python
zuc256_mac_update(ctx, data)
```

更新ZUC-256 MAC

### `zuc256_mac_finish`

```python
zuc256_mac_finish(ctx, data, nbits, mac_size=None)
```

完成ZUC-256 MAC计算。
实际输出长度由 ctx.macbits 决定（4/8/16字节）；mac_size 可省略，
若显式指定则必须为不小于实际输出长度的整数，否则抛 ValueError。

## 类与结构体

### `ZUC_STATE`

```python
class ZUC_STATE
```

ZUC-128/256 内部状态

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `LFSR` | `c_ulong[16]` |
| `R1` | `c_ulong` |
| `R2` | `c_ulong` |

### `ZUC_CTX`

```python
class ZUC_CTX
```

ZUC流密码加密上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `zuc_state` | `ZUC_STATE` |
| `block` | `c_ubyte[4]` |
| `block_nbytes` | `c_ulonglong` |

### `ZUC_MAC_CTX`

```python
class ZUC_MAC_CTX
```

ZUC-128 MAC上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `LFSR` | `c_ulong[16]` |
| `R1` | `c_ulong` |
| `R2` | `c_ulong` |
| `T` | `c_ulong` |
| `K0` | `c_ulong` |
| `buf` | `c_ubyte[4]` |
| `buflen` | `c_ulonglong` |

### `ZUC256_MAC_CTX`

```python
class ZUC256_MAC_CTX
```

ZUC-256 MAC上下文

**字段：**

| 字段 | ctypes 类型 |
| --- | --- |
| `LFSR` | `c_ulong[16]` |
| `R1` | `c_ulong` |
| `R2` | `c_ulong` |
| `T` | `c_ulong[4]` |
| `K0` | `c_ulong[4]` |
| `buf` | `c_ubyte[4]` |
| `buflen` | `c_ulonglong` |
| `macbits` | `c_long` |

### `Zuc`

```python
class Zuc(key, iv)
```

ZUC-128 流密码加密/解密类

#### `Zuc.update`

```python
update(data)
```

处理一段数据并返回对应输出

#### `Zuc.finish`

```python
finish()
```

刷新剩余输出

### `ZucMac`

```python
class ZucMac(key, iv)
```

ZUC-128 MAC 计算类

#### `ZucMac.update`

```python
update(data)
```

更新 MAC 数据

#### `ZucMac.finish`

```python
finish(data, nbits)
```

追加最后一段数据并返回4字节 MAC；若消息已全部通过 update 送入，传 b"", 0

### `Zuc256Mac`

```python
class Zuc256Mac(key, iv, macbits=32)
```

ZUC-256 MAC 计算类

#### `Zuc256Mac.update`

```python
update(data)
```

更新 MAC 数据

#### `Zuc256Mac.finish`

```python
finish(data, nbits, mac_size=None)
```

追加最后一段数据并返回对应长度 MAC；若消息已全部通过 update 送入，传 b"", 0
