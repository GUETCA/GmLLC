# 核心与异常

本页说明包入口、动态库加载、版本与随机数、异常类型，以及安装后的包名差异。完整签名见 [API 参考](api/core.md)。

## 导入与包名

| 使用方式 | 导入方式 | 说明 |
| --- | --- | --- |
| 安装 wheel / pip 安装 | `import gmllc` | 包目录名为 `gmllc`，推荐方式 |
| 直接使用仓库源码 | `import GmLLC` | 仓库目录名为 `GmLLC`；Linux 大小写敏感，不能写成小写 |

各算法模块均为子模块，例如：

```python
import gmllc
from gmllc import sm2, sm2_z256, sm3, sm4, sm9, sm9_z256, zuc
```

## 动态库加载

`gmllc.__init__` 导入时会自动加载 GmSSL 动态库，查找顺序如下：

1. `GMSSL_LIBRARY` 环境变量指定的完整动态库路径（最高优先级）；
2. 包目录下目标平台的候选文件名：
   - Windows：`gmssl.dll`
   - Linux：`libgmssl.so.3.2`、`libgmssl.so`、`libgmssl.so.3`、`libgmssl.so.3.2.0`
   - macOS：`libgmssl.dylib`（不提供预编译库与 wheel，不属于支持平台）
3. 系统动态库搜索路径（`ctypes.util.find_library("gmssl")`）。

加载失败时抛出带平台提示的 `RuntimeError`，并通过 `__cause__` 保留底层 `OSError` 根因。若包目录里的库存在但无法加载（如架构不符、依赖缺失、文件损坏），不会静默回退。

覆盖使用外部动态库示例：

```bash
# Linux
export GMSSL_LIBRARY=/usr/local/lib/libgmssl.so.3.2
# Windows PowerShell
$env:GMSSL_LIBRARY = "C:\path\to\gmssl.dll"
```

## 版本与随机数

```python
import gmllc

print(gmllc.__version__)      # GmLLC 包版本
print(gmllc.version_num())    # GmSSL 动态库版本号整数
print(gmllc.version_str())    # GmSSL 动态库版本字符串，例如 "GmSSL 3.2.0"

data = gmllc.rand_bytes(16)   # 16 字节密码学安全随机数
assert len(data) == 16
```

`rand_bytes(size)` 的 `size` 必须为非负整数；`size=0` 返回 `b""`。

## 异常体系

所有异常定义在 `gmllc.error` 中：

| 异常 | 基类 | 触发场景 |
| --- | --- | --- |
| `GmLLCError` | `Exception` | 本库所有自定义异常的基础类 |
| `NativeError` | `GmLLCError` | 官方动态库函数返回非 1（失败、验签失败、标签校验失败等） |
| `StateError` | `GmLLCError` | 密码学上下文状态非法（未初始化、状态不匹配等） |

此外，参数长度、范围、格式问题通常抛出内置 `ValueError`；参数类型错误（例如要求 ctypes 结构却传入其他对象、文本参数传入非 str/bytes-like）通常抛出 `TypeError`。推荐统一捕获方式：

```python
from gmllc.error import GmLLCError, NativeError, StateError

try:
    ...
except NativeError as e:
    print("动态库调用失败:", e)
except (GmLLCError, ValueError, TypeError) as e:
    print("参数或状态错误:", e)
```

## 平台与打包

| 项目 | 支持情况 |
| --- | --- |
| Windows x64 | 支持；wheel 标签 `win_amd64`，打包 `gmssl.dll` |
| Linux x86_64 | 支持；要求 glibc ≥ 2.34，wheel 标签 `manylinux_2_34_x86_64`，打包 `libgmssl.so.3.2` |
| macOS | 不属于支持平台，不构建预编译库与 wheel |
| Python | 3.11+（纯 ctypes，无第三方运行依赖） |

源码与打包说明见仓库根目录 `README.md`；完整函数/常量列表见 [核心 API 参考](api/core.md)。
