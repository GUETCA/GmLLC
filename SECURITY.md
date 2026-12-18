# 安全策略

## 支持的版本

| 版本 | 是否接收安全更新 |
| --- | --- |
| 1.1.x | 是 |
| 1.0.x | 否，请升级到 1.1.x |

## 报告漏洞

GmLLC 是 GmSSL 3.2.0 官方动态库的 Python ctypes 封装，本身不实现密码学算法。请按问题归属选择报告渠道：

- **GmLLC 封装层、打包或兼容层问题**（如参数校验、ctypes 声明、临时文件处理、动态库加载或 wheel 打包）：请通过 GitHub 仓库 `https://github.com/GUETCA/GmLLC` 的 **Security → Report a vulnerability** 私下报告；若该入口暂不可用，请先开一个不含漏洞细节和利用代码的 issue，请维护者提供私下沟通渠道。
- **GmSSL 3.2.0 密码实现本身的问题**：请向 GmSSL 上游项目 `https://github.com/guanzhi/GmSSL` 报告，并同时告知 GmLLC 项目，以便评估是否需要升级随包动态库或发布安全公告。

请在报告中尽量提供：受影响的版本、平台（Windows x64 / Linux x86_64）、最小复现步骤或概念验证、影响评估。请勿在公开 issue 中直接张贴可利用细节。

## 随包动态库来源与校验值

GmLLC 1.1.0 不修改所携带的官方 GmSSL 3.2.0 动态库，所有密码与数学计算均由这些动态库完成：

| 平台 | 动态库文件名 | 来源 | SHA-256 |
| --- | --- | --- | --- |
| Windows x64 | `gmssl.dll` | GmSSL 3.2.0 官方 Windows x64 动态库 | `9DA9CC70507CE7A124B67CFC10C32A6C8C14F08CAA6F50A19ECFA21C8F75DEB0` |
| Linux x86_64 | `libgmssl.so.3.2` | GmSSL 3.2.0 官方 Linux x86_64 动态库 | `7134DA933073C25727F0195735267C9AA1277CA089E9248A6196CF88752BC078` |

平台要求：

- Windows x64；
- Linux x86_64，glibc ≥ 2.34（`libgmssl.so.3.2` 最高需要 `GLIBC_2.34` 符号版本，与 `manylinux_2_34_x86_64` 标签一致）。

动态库与 Python 包许可证均为 Apache License 2.0，详见仓库根目录的 `LICENSE` 与 `LICENSE.GmSSL`。
