# 核心与异常 API 参考

> 对应模块：`GmLLC`  
> 模块手册：[../core.md](../core.md)  
> 本文由 `tools/generate_api_docs.py` 根据公开签名与文档字符串自动生成。

包入口、随机数与异常类型。

## 异常 `GmLLCError`

```python
class GmLLCError(Exception)
```

GmLLC 库基础异常

## 异常 `NativeError`

```python
class NativeError(GmLLCError)
```

动态库函数返回非 1 时抛出的底层错误

## 异常 `StateError`

```python
class StateError(GmLLCError)
```

密码学状态错误（如未初始化、状态不匹配）

## 常量

| 常量 | 值 |
| --- | --- |
| `GMLLC_VERSION` | `'1.1.0'` |

## 函数

### `version_num`

```python
version_num()
```

获取GmSSL库版本号

### `version_str`

```python
version_str()
```

获取GmSSL库版本字符串

### `rand_bytes`

```python
rand_bytes(size)
```

生成随机字节（size 必须为非负整数；size=0 返回空字节串）
