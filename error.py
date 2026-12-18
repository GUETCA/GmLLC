# -*- coding: utf-8 -*-
# Copyright 2024-2026 The GmLLC Project.
# Licensed under the Apache License, Version 2.0 (see LICENSE).
#
# GmLLC - 基于 GmSSL 动态库的低层 Python 接口库
# 定义库内统一异常类型

import builtins as _builtins

class GmLLCError(Exception):
    """GmLLC 库基础异常"""
    pass

class NativeError(GmLLCError):
    """动态库函数返回非 1 时抛出的底层错误"""
    pass

class StateError(GmLLCError):
    """密码学状态错误（如未初始化、状态不匹配）"""
    pass

# 各模块的参数校验直接抛出标准 ValueError；
# 这里导出同名别名，保证 except GmLLC.error.ValueError 能正常捕获。
ValueError = _builtins.ValueError
