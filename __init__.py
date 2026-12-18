# -*- coding: utf-8 -*-
# Copyright 2024-2026 The GmLLC Project.
# Licensed under the Apache License, Version 2.0 (see LICENSE).
#
# GmLLC - 基于 GmSSL 动态库的低层 Python 接口库
# 通过 ctypes 封装经测试的 GmSSL 导出函数，用于密码学分析、实验与竞赛等场景
#
# 设计原则：
#   1. 直接封装 GmSSL 动态库（Windows DLL / Linux .so / macOS .dylib）导出函数，不做高层抽象
#   2. 按模块分类：sm2, sm2_z256, sm3, sm4, sm9, sm9_z256, zuc
#   3. 低级接口直接暴露，允许调用者自由组合

from ctypes import *
from ctypes.util import find_library
import sys
import os

# === 动态库加载 ===
_DLL_NAME = "gmssl"
_PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))

def _candidate_lib_names():
    """按运行平台返回动态库候选文件名列表（包目录内查找用）"""
    if sys.platform == 'win32':
        return ["gmssl.dll"]
    if sys.platform == 'darwin':
        return ["libgmssl.dylib"]
    # Linux 及其他类 Unix：优先匹配官方 3.2.0 预编译包内的实际文件名
    return ["libgmssl.so.3.2", "libgmssl.so", "libgmssl.so.3", "libgmssl.so.3.2.0"]

def _load_dll():
    """加载GmSSL动态库（跨平台）"""
    # 1) 显式环境变量指定（最高优先级，便于指向任意自定义安装路径）
    env_path = os.environ.get("GMSSL_LIBRARY")
    if env_path:
        try:
            return cdll.LoadLibrary(env_path)
        except OSError as e:
            raise RuntimeError(
                f"无法加载 GMSSL_LIBRARY 环境变量指定的动态库: {env_path}（{e}）"
            ) from e

    # 2) 在包目录下按平台候选名查找（gmssl.dll / libgmssl.so.3.2 / libgmssl.so / libgmssl.dylib）
    failed = []
    for name in _candidate_lib_names():
        dll_path = os.path.join(_PACKAGE_DIR, name)
        if os.path.exists(dll_path):
            try:
                return cdll.LoadLibrary(dll_path)
            except OSError as e:
                failed.append((dll_path, e))
    if failed:
        details = "；".join(f"{path}: {err}" for path, err in failed)
        raise RuntimeError(
            "找到 GmSSL 动态库但加载失败（可能是位数不匹配、缺少运行库或文件损坏）："
            + details
        ) from failed[-1][1]

    # 3) 回退到系统库搜索路径（find_library）
    lib_path = find_library(_DLL_NAME)
    if lib_path is None:
        if sys.platform == 'win32':
            hint = "请将 gmssl.dll 放在包目录下，或通过 GMSSL_LIBRARY 环境变量指定其完整路径。"
        elif sys.platform == 'darwin':
            hint = "请将 libgmssl.dylib 放在包目录下，或安装 GmSSL 后通过 GMSSL_LIBRARY 环境变量指定其完整路径。"
        else:
            hint = ("请确认包目录下存在随包附带的 libgmssl.so.3.2（或 libgmssl.so），"
                    "也可从 GmSSL 官方 Release 获取 Linux 预编译包，或通过 GMSSL_LIBRARY "
                    "环境变量指定动态库完整路径。")
        raise RuntimeError(
            "无法找到 GmSSL 动态库。\n" + hint +
            "\nGmSSL 官方仓库: https://github.com/guanzhi/GmSSL"
        )
    try:
        return cdll.LoadLibrary(lib_path)
    except OSError as e:
        raise RuntimeError(f"无法加载系统 GmSSL 动态库: {lib_path}（{e}）") from e

gmssl = _load_dll()
from . import _ctypes_decls
_ctypes_decls.apply_declarations(gmssl)

# === libc（memcpy/free 等平台 C 运行时，跨平台） ===
if sys.platform == 'win32':
    libc = cdll.LoadLibrary(find_library('msvcrt') or 'msvcrt')
else:
    try:
        libc = cdll.LoadLibrary(find_library('c') or 'libc.so.6')
    except OSError:
        # 兜底：从当前进程符号表解析 libc 函数
        libc = CDLL(None)

# 显式声明 memcpy/free 签名（cdll 默认 restype=int 会截断 64 位指针，
# 未声明 argtypes 时参数宽度依赖默认转换，跨平台下存在隐患）
try:
    libc.memcpy.restype = c_void_p
    libc.memcpy.argtypes = [c_void_p, c_void_p, c_size_t]
except AttributeError:
    pass
try:
    libc.free.restype = None
    libc.free.argtypes = [c_void_p]
except AttributeError:
    pass

# === 版本信息 ===
from ._version import __version__
GMLLC_VERSION = __version__

def version_num():
    """获取GmSSL库版本号"""
    return gmssl.gmssl_version_num()

def version_str():
    """获取GmSSL库版本字符串"""
    return gmssl.gmssl_version_str().decode('ascii')

# === 常量 ===
DO_ENCRYPT = True
DO_DECRYPT = False
DO_SIGN = True
DO_VERIFY = False

# === 工具函数 ===
def rand_bytes(size):
    """生成随机字节（size 必须为非负整数；size=0 返回空字节串）"""
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise ValueError("size必须为非负整数")
    if size == 0:
        # Linux 版 GmSSL 的 rand_bytes(buf, 0) 会返回失败，空长度直接返回
        return b""
    buf = create_string_buffer(size)
    ret = gmssl.rand_bytes(buf, c_size_t(size))
    _check(ret, "rand_bytes失败")
    return buf.raw

def _check(ret, msg="动态库调用失败"):
    """检查动态库函数返回值，非 1 时抛出 NativeError"""
    if ret != 1:
        from .error import NativeError
        raise NativeError(msg)

def _check_consumed(inlen, what):
    """确认 DER/bytes 解析器已消费全部输入，尾随多余字节时抛出 ValueError"""
    if inlen.value != 0:
        raise ValueError(f"{what}失败：输入末尾存在{inlen.value}字节多余数据")

# === C FILE* 辅助（用于 PEM 与 print 类接口） ===
# Windows 下使用 ucrtbase 与 GmSSL DLL 共享同一个 UCRT 堆；
# 直接使用 legacy msvcrt 的 FILE* 可能与 UCRT 不兼容。
_crt = None

def _get_crt():
    """返回提供 FILE* 接口的 C 运行时（Windows 下优先 ucrtbase）"""
    global _crt
    if _crt is None:
        if sys.platform == 'win32':
            try:
                _crt = CDLL('ucrtbase')
            except OSError:
                _crt = libc
        else:
            _crt = libc
        _crt.fopen.restype = c_void_p
        _crt.fopen.argtypes = [c_char_p, c_char_p]
        _crt.fclose.restype = c_int
        _crt.fclose.argtypes = [c_void_p]
        _crt.free.restype = None
        _crt.free.argtypes = [c_void_p]
        if sys.platform == 'win32':
            try:
                _crt._wfopen.restype = c_void_p
                _crt._wfopen.argtypes = [c_wchar_p, c_wchar_p]
            except AttributeError:
                pass
    return _crt

def _open_crt_file(path, mode):
    """使用 CRT 打开临时文件；Windows 下优先 _wfopen 以支持 Unicode 路径"""
    crt = _get_crt()
    if isinstance(mode, (bytes, bytearray)):
        mode_bytes = bytes(mode)
        mode_str = mode_bytes.decode("ascii")
    else:
        mode_str = str(mode)
        mode_bytes = mode_str.encode("ascii")
    if sys.platform == 'win32' and hasattr(crt, '_wfopen'):
        return crt._wfopen(os.fsdecode(path), mode_str)
    return crt.fopen(os.fsencode(path), mode_bytes)

def _pem_export(func, *args):
    """调用 fp 为最后一个参数的 C 导出函数，返回生成的 PEM 字节串"""
    import tempfile
    crt = _get_crt()
    fd, path = tempfile.mkstemp(suffix=".pem")
    os.close(fd)
    try:
        fp = _open_crt_file(path, b"wb")
        if not fp:
            raise OSError("无法创建临时文件")
        try:
            ret = func(*(args + (c_void_p(fp),)))
        finally:
            crt.fclose(c_void_p(fp))
        _check(ret, "PEM导出失败")
        with open(path, "rb") as f:
            return f.read()
    finally:
        try:
            os.remove(path)
        except OSError:
            pass

def _pem_import(func, data, *args):
    """把 PEM 字节串写入临时文件后调用 fp 为最后一个参数的 C 导入函数，返回 C 返回值"""
    import tempfile
    crt = _get_crt()
    fd, path = tempfile.mkstemp(suffix=".pem")
    os.close(fd)
    try:
        with open(path, "wb") as f:
            f.write(data)
        fp = _open_crt_file(path, b"rb")
        if not fp:
            raise OSError("无法打开临时文件")
        try:
            return func(*(args + (c_void_p(fp),)))
        finally:
            crt.fclose(c_void_p(fp))
    finally:
        try:
            os.remove(path)
        except OSError:
            pass

def _print_via_tmpfile(func, *args):
    """调用 FILE* 为第一个参数的 C print 函数并返回输出文本"""
    import tempfile
    crt = _get_crt()
    fd, path = tempfile.mkstemp(suffix=".txt")
    os.close(fd)
    try:
        fp = _open_crt_file(path, b"wb+")
        if not fp:
            raise OSError("无法创建临时文件")
        try:
            ret = func(c_void_p(fp), *args)
        finally:
            crt.fclose(c_void_p(fp))
        _check(ret, "print函数调用失败")
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    finally:
        try:
            os.remove(path)
        except OSError:
            pass

__all__ = [
    'gmssl', 'libc', '__version__', 'GMLLC_VERSION',
    'version_num', 'version_str', 'rand_bytes',
    'DO_ENCRYPT', 'DO_DECRYPT', 'DO_SIGN', 'DO_VERIFY',
]
