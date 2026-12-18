# Changelog

本项目的版本变更记录。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [1.1.0] - 2026-12-17

### 新增

- 增加 Linux x86_64 平台支持（glibc ≥ 2.34），随仓库附带官方预编译 `libgmssl.so.3.2`。
- 支持构建平台专用 wheel：Windows 为 `py3-none-win_amd64`（内置 `gmssl.dll`），Linux 为 `py3-none-manylinux_2_34_x86_64`（内置 `libgmssl.so.3.2`）；通过 `GMSSL_LIBRARY` 环境变量可覆盖动态库路径。
- 将动态库 ctypes 声明集中到 `_ctypes_decls.py`（521 个函数的 `argtypes` / `restype`），加载动态库后统一应用。
- 补齐动态库导出接口，包括：
  - SM2 的 DER / PEM / print 扩展接口、定长签名与加密辅助；
  - SM3 的 HKDF 扩展接口；
  - SM4 的 ECB/OFB/CFB/CCM/XTS/CBC-MAC 流式与一次性接口、GF128/GHASH，以及 CBC/CTR-SM3-HMAC 组合模式；
  - SM9 的 DER / PEM / bytes / OID / print 扩展接口与密钥交换 `klen` 参数；
  - SM2 Z256 / SM9 Z256 的补充导出符号封装。
- 新增 `docs/` 文档体系（快速上手、使用约定、各模块手册与自动生成的 `docs/api/` 完整 API 参考）及 `tools/generate_api_docs.py`。
- 新增 `CHANGELOG.md`、项目级 `LICENSE`（Apache License 2.0）、`SECURITY.md`（漏洞披露方式、随包动态库来源与 SHA256）和 GitHub Actions CI 工作流。
- 测试扩展到 170 项：新增官方 / 互操作标准向量（SM2 OpenSSL、SM9 GM/T、SM3/SM4/ZUC）、固定种子随机化属性测试、集中式 ctypes 声明检查、边界回归测试，并覆盖全部底层导出接口；测试运行时校验 `_ctypes_decls.DECLS` 中全部 521 个动态库函数均被触达。
- 构建元数据升级：采用 PEP 639 的 `license = "Apache-2.0"` 与 `license-files`，移除弃用的许可证 classifier；`setup.py` 改用 `setuptools.command.bdist_wheel`；版本号统一由 `_version.py` 单源提供；构建 system 要求 `setuptools>=77`。
- CI 增强：测试后构建 wheel 与 sdist、执行 `twine check`、在干净环境安装 wheel 做导入与基础功能冒烟，并从 sdist 重建 wheel 验证分布完整性；sdist 不再包含 `*.egg-info` 残留。

### 变更

- 项目许可证改为 Apache License 2.0，与随包 GmSSL 3.2.0 的许可证保持一致；`pyproject.toml` 与 wheel 元数据同步更新。
- 打包元数据与构建配置完善：`pyproject.toml`、`setup.py`、`MANIFEST.in`、平台 wheel 标签、源码包内容与文档 URL。
- `error.ValueError` 调整为内置 `ValueError` 的别名，使参数校验异常可直接按标准 `ValueError` 捕获。
- `zuc256_mac_finish` 返回实际 MAC 长度（由 `ctx.macbits` 决定），`mac_size` 改为可选参数；若传入则必须不小于实际长度。
- 兼容 1.0.0 公开接口：
  - 恢复 `sm2_z256_point_get_affine` 兼容别名，转调官方 `sm2_z256_point_get_xy`；
  - `sm9_z256.z256_copy_conditional` 同时支持 `(a, move)` 两参数形式与 `(r, a, move)` 原地形式；
  - `sm9_z256.z256_eval_g_line` 的 `pre` 参数改为可选，三参数调用时转调官方 `z256_eval_g_line_no_pre`；
  - `sm3_digest_init`、`sm9_exch_step_1B`、`sm9_exch_step_2A`、`zuc256_mac_finish` 的新增参数均带默认值，保持旧调用可用。

### 修复

- 修复 `z256_eval_g_line` 三参数调用时传入全零预计算表导致结果不正确的问题（省略 `pre` 时改用官方 no-pre 实现）。
- 完善动态库加载失败时的根因保留、十六进制/DER 严格校验、流式上下文边界与缓冲区大小校验等回归测试覆盖。

### 兼容性说明

- 支持平台：Windows x64、Linux x86_64（glibc ≥ 2.34）；macOS 不提供预编译库与 wheel。
- 动态库对齐 GmSSL 3.2.0；其他版本需至少导出所需符号且结构体布局兼容。
- 1.0.0 的公开函数调用方式保持兼容；仍存在的官方库限制（如 `sm9_exch_step_2B` 为占位声明、未导出符号不提供 Python 回退、`modp_neg(0)` 原样返回等）继续按文档说明保留。

## [1.0.0] - 2026-08-15

- 首个公开发布版本：基于 GmSSL 3.2.0 `gmssl.dll` 的 Windows x64 Python ctypes 低层接口封装，覆盖 SM2、SM2 Z256、SM3、SM4、SM9、SM9 Z256、ZUC。
