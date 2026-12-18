# GmLLC

基于 GmSSL 3.2.0 动态库的国密算法低层 Python 接口库，通过 `ctypes` 直接封装动态库导出函数，适用于密码学分析、CTF 解题、接口验证和需要直接调用 GmSSL 底层能力的 Python 脚本与工具。

支持 Windows x64 和 Linux x86_64，随包提供对应平台的官方动态库；也可以通过 `GMSSL_LIBRARY` 指定外部 GmSSL 动态库。

官方仓库：<https://github.com/GUETCA/GmLLC>

PyPI：<https://pypi.org/project/gmllc/>

文档：[docs/index.md](docs/index.md)

## 适用场景

- **密码学分析与 CTF**：直接使用 SM2、SM9 的 Z256 低层接口和 SM3、SM4、ZUC，适合写验证脚本、分析工具和解题代码。
- **对照 GmSSL C 接口**：模块划分、函数名和调用顺序贴近 GmSSL 官方库，方便对照头文件、源码和标准测试向量。
- **工具与原型开发**：纯 `ctypes` 封装，没有第三方运行依赖，高层流程与底层接口位于同一包中。

## 设计原则

1. 直接封装动态库导出函数，不做高层抽象。
2. 按模块划分：`sm2`、`sm2_z256`、`sm3`、`sm4`、`sm9`、`sm9_z256`、`zuc`。
3. 低级接口直接暴露，允许调用者自由组合。
4. 所有密码学和数学计算由 GmSSL 3.2.0 动态库完成；Python 层只负责参数校验、ctypes 类型转换、结果拷贝和编解码。
5. 只封装官方动态库实际导出的符号，未导出的符号不提供 Python 实现替代；官方库的特殊行为原样保留，并在文档中说明。

## 安装

```bash
python -m pip install gmllc
```

从源码构建并安装目标平台的 wheel：

```bash
python -m pip wheel . --no-build-isolation --no-deps -w dist
python -m pip install dist/gmllc-*.whl
```

## 快速开始

```python
from gmllc import sm2, sm3, sm4, rand_bytes, version_str

print(version_str())          # GmSSL 3.2.0

# SM3 哈希
ctx = sm3.sm3_init()
sm3.sm3_update(ctx, b"abc")
print(sm3.sm3_finish(ctx).hex())

# SM4-GCM 认证加密
key = sm4.sm4_set_encrypt_key(rand_bytes(16))
iv = rand_bytes(12)
ciphertext, tag = sm4.sm4_gcm_encrypt(key, iv, b"aad", b"hello", 16)
assert sm4.sm4_gcm_decrypt(key, iv, b"aad", ciphertext, tag) == b"hello"

# SM2 流式签名与验签
kp = sm2.sm2_key_generate()
sctx = sm2.sm2_sign_init(kp)
sm2.sm2_sign_update(sctx, b"message")
sig = sm2.sm2_sign_finish(sctx)

vctx = sm2.sm2_verify_init(kp)
sm2.sm2_verify_update(vctx, b"message")
assert sm2.sm2_verify_finish(vctx, sig)
```

更多示例见 [快速上手](docs/quickstart.md)。

## 模块

| 模块 | 功能 |
| --- | --- |
| `sm2` | 密钥生成与导入导出、签名验签（常规/流式/定长/快速）、加解密（常规/流式/定长/预计算）、ECDH、KDF |
| `sm2_z256` | 大整数运算、Fp/Fn 模运算、SM2 椭圆曲线点运算、点表预计算、点编解码 |
| `sm3` | 哈希、HMAC、KDF、PBKDF2、HKDF、块压缩 |
| `sm4` | ECB/CBC/CTR/CTR32/GCM/OFB/CFB/CCM/XTS、CBC-MAC、CBC/CTR-SM3-HMAC、GF128/GHASH |
| `sm9` | 签名验签、加解密、KEM、密钥交换、OID 与算法标识、密钥和密文 DER/PEM/bytes 编解码 |
| `sm9_z256` | 大整数运算、Fp/Fp2/Fp4/Fp12 扩域、G1/G2 点群、配对与线函数、hex/octets 编解码 |
| `zuc` | ZUC-128/256 流密码、MAC、LTE EEA/EIA |

已封装 521 个动态库导出函数，包括官方库额外导出但头文件未声明的可用接口。

## 使用说明

- 参数长度、格式或范围错误抛出 `ValueError`，类型错误抛出 `TypeError`；动态库函数返回失败抛出 `NativeError`；上下文状态错误抛出 `StateError`；动态库加载失败抛出 `RuntimeError`。
- 文本参数（如 SM9 的 `identity`/`passwd`、SM2 的 `signer_id`）支持 `str` 和 bytes-like 对象，其余二进制数据使用 `bytes`。
- 流式接口按 `init` / `update` / `finish` 调用；`finish` 后上下文通常失效，需要重新 `init` 或调用对应的 `reset`。
- 十六进制字符串和 DER/bytes 解析为严格校验，输入末尾有多余字节时抛出 `ValueError`；结构体布局与 GmSSL 3.2.0 头文件保持一致。

各模块的参数边界和 GmSSL 3.2.0 的特殊行为见 [使用约定与注意事项](docs/conventions.md)。

## 动态库加载

安装 wheel 后默认加载包内的官方动态库：Windows x64 为 `gmssl.dll`，Linux x86_64 为 `libgmssl.so.3.2`。

如果需要使用外部动态库，可以设置环境变量 `GMSSL_LIBRARY` 为动态库文件的完整路径；未设置时会继续尝试系统动态库搜索路径。加载失败会抛出带原始异常的 `RuntimeError`。

仓库目录名为 `GmLLC`，Linux 大小写敏感，直接从源码目录导入时使用 `import GmLLC`；安装 wheel 后统一使用 `import gmllc`。

## 平台

| 项目 | 支持情况 |
| --- | --- |
| Windows x64 | 支持，内置 `gmssl.dll` |
| Linux x86_64 | 支持，要求 glibc ≥ 2.34，内置 `libgmssl.so.3.2` |
| macOS | 不支持，不提供预编译库和 wheel |
| Python | 3.11+，无第三方运行依赖 |
| GmSSL | 对齐 GmSSL 3.2.0；其他版本需至少导出所需符号且结构体布局兼容 |

## 文档

- [文档首页](docs/index.md)
- [快速上手](docs/quickstart.md)
- [使用约定与注意事项](docs/conventions.md)
- 模块手册：[SM2](docs/sm2.md) ｜ [SM2 Z256](docs/sm2_z256.md) ｜ [SM3](docs/sm3.md) ｜ [SM4](docs/sm4.md) ｜ [SM9](docs/sm9.md) ｜ [SM9 Z256](docs/sm9_z256.md) ｜ [ZUC](docs/zuc.md) ｜ [核心与异常](docs/core.md)
- API 参考：[SM2](docs/api/sm2.md) ｜ [SM2 Z256](docs/api/sm2_z256.md) ｜ [SM3](docs/api/sm3.md) ｜ [SM4](docs/api/sm4.md) ｜ [SM9](docs/api/sm9.md) ｜ [SM9 Z256](docs/api/sm9_z256.md) ｜ [ZUC](docs/api/zuc.md) ｜ [核心与异常](docs/api/core.md)

## 示例与测试

`examples/` 目录提供各模块的完整示例：

- `examples/example_sm2.py`：SM2 密钥、签名验签、加解密、ECDH、低层数学接口
- `examples/example_sm3.py`：SM3 哈希、HMAC、KDF、PBKDF2、HKDF
- `examples/example_sm4.py`：SM4 各分组模式、流式接口、组合模式
- `examples/example_sm9.py`：SM9 签名验签、加解密、KEM、密钥交换、低层数学接口
- `examples/example_zuc.py`：ZUC-128/256 流密码、MAC、EEA/EIA

```bash
python examples/example_sm4.py   # 运行单个示例
python test_all.py               # 运行全部测试
```

`test_all.py` 包含 170 项测试，覆盖核心功能、流式分块、编解码往返、边界回归、标准与互操作测试向量、固定种子随机化属性测试，以及在运行时检查全部 521 个已声明动态库函数是否被实际调用。测试在 Windows x64 与 Linux x86_64 上通过。

CI 在 Windows 与 Ubuntu 的 Python 3.11/3.12/3.13 上运行测试、构建 wheel 和 sdist、执行 `twine check`、在干净环境安装 wheel 做冒烟，并从 sdist 重新构建 wheel。

## 许可证

GmLLC 采用 Apache License 2.0，版权归 The GmLLC Project 所有，许可证全文见根目录 `LICENSE`。

随包的 `gmssl.dll` 与 `libgmssl.so.3.2` 来自 GmSSL 3.2.0 官方发布包，遵循 GmSSL 项目的 Apache License 2.0，许可证全文见 `LICENSE.GmSSL`。安全问题报告方式与动态库校验值见 `SECURITY.md`。
