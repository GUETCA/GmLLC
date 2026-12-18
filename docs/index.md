# GmLLC 文档

GmLLC 是 **GmSSL 3.2.0 动态库的低层 Python 绑定**：通过 `ctypes` 直接调用官方动态库导出函数，Python 层只负责参数校验、类型转换、结果拷贝与编解码，不实现任何密码或数学计算。

- 包名：`gmllc`（源码目录名为 `GmLLC` 时以 `import GmLLC` 导入，安装 wheel 后以 `import gmllc` 导入）
- 支持平台：Windows x64、Linux x86_64（glibc ≥ 2.34）
- Python 版本：3.11+（Windows x64 与 Linux x86_64 已验证）
- 运行依赖：无第三方 Python 依赖；wheel 内置目标平台对应的官方 GmSSL 3.2.0 动态库
- 许可证：Apache License 2.0（见仓库根目录 `LICENSE`；内置 GmSSL 动态库许可证见 `LICENSE.GmSSL`）

## 文档导航

| 文档 | 内容 |
| --- | --- |
| [快速上手](quickstart.md) | SM2/SM3/SM4/SM9/ZUC 常用任务示例 |
| [使用约定与注意事项](conventions.md) | 输入输出类型、错误处理、生命周期、边界限制、官方库行为说明 |
| [核心与异常](core.md) | 动态库加载、版本信息、随机数、异常体系与打包安装 |
| [SM3 模块手册](sm3.md) | 哈希、HMAC、KDF、PBKDF2、DIGEST、HKDF |
| [SM4 模块手册](sm4.md) | ECB/CBC/CTR/GCM/OFB/CFB/CCM/XTS 及 CBC-MAC、组合认证模式 |
| [SM2 模块手册](sm2.md) | 密钥、签名验签、加解密、ECDH、DER/PEM 导入导出 |
| [SM9 模块手册](sm9.md) | 标识密码签名、加解密、KEM、密钥交换、DER/PEM 导入导出 |
| [ZUC 模块手册](zuc.md) | ZUC-128/256 流密码、MAC、EEA/EIA |
| [SM2 Z256 手册](sm2_z256.md) | SM2 大整数、模运算、椭圆曲线点运算与编码 |
| [SM9 Z256 手册](sm9_z256.md) | SM9 扩域、G1/G2 点群、配对与线函数 |

每个模块手册都包含**核心 API 速查、可运行示例和注意事项**；需要查所有函数签名与返回说明时，进入对应模块的完整 API 参考：

- [核心 API](api/core.md)
- [SM2 API](api/sm2.md) ｜ [SM2 Z256 API](api/sm2_z256.md)
- [SM3 API](api/sm3.md) ｜ [SM4 API](api/sm4.md)
- [SM9 API](api/sm9.md) ｜ [SM9 Z256 API](api/sm9_z256.md)
- [ZUC API](api/zuc.md)

## 安装

### 从 PyPI 安装

```bash
python -m pip install gmllc
```

### 本地安装或构建 wheel

```bash
# 直接安装本项目
python -m pip install .

# 构建目标平台 wheel
python -m pip wheel . --no-build-isolation --no-deps -w dist
```

Windows x64 生成 `gmllc-*-py3-none-win_amd64.whl`；Linux x86_64 且 glibc ≥ 2.34 时生成 `gmllc-*-py3-none-manylinux_2_34_x86_64.whl`。wheel 已内置目标平台官方动态库，安装后无需再安装 GmSSL。

### 直接从源码使用

仓库目录名为 `GmLLC`（大小写敏感文件系统上不能直接 `import gmllc`）：

```python
import sys
sys.path.insert(0, "/path/to/parent")  # 仓库根目录的父目录
import GmLLC as gmllc
```

## 最小示例

```python
import gmllc
from gmllc import sm3, sm4

# SM3 哈希
ctx = sm3.sm3_init()
sm3.sm3_update(ctx, b"abc")
print(sm3.sm3_finish(ctx).hex())

# SM4-GCM 认证加密
raw_key = gmllc.rand_bytes(16)
enc_key = sm4.sm4_set_encrypt_key(raw_key)
iv = gmllc.rand_bytes(12)
ciphertext, tag = sm4.sm4_gcm_encrypt(enc_key, iv, b"aad", b"hello", 16)
assert sm4.sm4_gcm_decrypt(enc_key, iv, b"aad", ciphertext, tag) == b"hello"
```

> 源码目录直接运行时，把上面的 `import gmllc` / `from gmllc` 换成 `import GmLLC` / `from GmLLC` 即可。

## 阅读顺序

1. 先读 [快速上手](quickstart.md)，了解常见调用方式；
2. 使用具体模块前，查看对应模块手册的 API 速查和注意事项；
3. 遇到参数范围、跨平台、官方库行为问题时查阅 [使用约定与注意事项](conventions.md)；
4. 查具体函数、类或字段时进入对应的 `api/*.md` 页面。

## 项目原则

- 封装官方动态库实际导出的符号，不为未导出符号提供 Python 替代实现；兼容别名仅转调官方等价接口（如 `sm2_z256_point_get_affine` → `sm2_z256_point_get_xy`）；
- **不在 Python 侧重新实现密码或数学计算**，所有运算结果都来自官方 GmSSL 动态库；
- 对官方库的已知特殊行为原样返回并在文档中明确说明，不做静默改写；
- 参数校验在调用动态库前完成，错误尽早以 `ValueError`/`TypeError` 暴露，底层失败抛出 `NativeError`。
