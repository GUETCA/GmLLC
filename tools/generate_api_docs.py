# -*- coding: utf-8 -*-
# Copyright 2024-2026 The GmLLC Project.
# Licensed under the Apache License, Version 2.0 (see LICENSE).
"""根据公开函数/类/常量的签名与文档字符串生成 docs/api/*.md。

在仓库根目录执行：
    python tools/generate_api_docs.py

生成文件仅供文档查阅；修改函数文档字符串后重新运行即可刷新。
"""

import ctypes
import importlib
import inspect
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent))

import GmLLC  # noqa: E402

MODULES = [
    ("core", "核心与异常", "GmLLC", "包入口、随机数与异常类型"),
    ("sm2", "SM2 公钥密码", "GmLLC.sm2", "SM2 签名、加解密、ECDH、DER/PEM 编解码"),
    ("sm2_z256", "SM2 Z256 低层数学", "GmLLC.sm2_z256", "SM2 大整数、模运算与椭圆曲线点运算"),
    ("sm3", "SM3 杂凑算法", "GmLLC.sm3", "SM3 哈希、HMAC、KDF、PBKDF2、DIGEST、HKDF"),
    ("sm4", "SM4 分组密码", "GmLLC.sm4", "SM4 各工作模式、GF128/GHASH 与组合模式"),
    ("sm9", "SM9 标识密码", "GmLLC.sm9", "SM9 签名、加解密、KEM、密钥交换与编解码"),
    ("sm9_z256", "SM9 Z256 低层数学", "GmLLC.sm9_z256", "SM9 扩域、点群、配对与线函数"),
    ("zuc", "ZUC 序列密码", "GmLLC.zuc", "ZUC-128/256 流密码、MAC、EEA/EIA"),
]

EXCLUDED_CONSTANTS = {
    "RTLD_LOCAL", "RTLD_GLOBAL", "SIZEOF_TIME_T", "DEFAULT_MODE",
    "DO_ENCRYPT", "DO_DECRYPT", "DO_SIGN", "DO_VERIFY",
}


def ctype_name(tp):
    if isinstance(tp, type) and issubclass(tp, ctypes.Array):
        base = ctype_name(tp._type_)
        return f"{base}[{tp._length_}]"
    if isinstance(tp, type):
        mod = getattr(tp, "__module__", "")
        name = getattr(tp, "__name__", str(tp))
        if mod == "ctypes":
            return name
        return name
    return str(tp).replace("<class 'ctypes.", "").replace("'>", "")


def source_order(obj):
    try:
        return inspect.getsourcelines(obj)[1]
    except (OSError, TypeError):
        return 10 ** 9


def format_doc(obj):
    doc = inspect.getdoc(obj)
    if not doc:
        return "*暂无文档字符串，可参考对应模块手册与源码。*\n"
    return doc.strip() + "\n"


def collect_constants(mod):
    result = []
    for name, value in vars(mod).items():
        if not name.isupper() or name.startswith("_") or name in EXCLUDED_CONSTANTS:
            continue
        if isinstance(value, (int, float, str, bytes, tuple)):
            result.append((name, repr(value)))
    return sorted(result)


def collect_functions(mod):
    items = []
    for name, obj in vars(mod).items():
        if name.startswith("_") or not inspect.isfunction(obj):
            continue
        if getattr(obj, "__module__", None) != mod.__name__:
            continue
        items.append((source_order(obj), name, obj))
    return [(name, obj) for _, name, obj in sorted(items)]


def collect_classes(mod):
    items = []
    for name, obj in vars(mod).items():
        if name.startswith("_") or not inspect.isclass(obj):
            continue
        if getattr(obj, "__module__", None) != mod.__name__:
            continue
        items.append((source_order(obj), name, obj))
    return [(name, obj) for _, name, obj in sorted(items)]


def render_module(key, title, module_path, subtitle):
    mod = importlib.import_module(module_path) if module_path != "GmLLC" else GmLLC
    lines = [
        f"# {title} API 参考",
        "",
        f"> 对应模块：`{module_path}`  ",
        f"> 模块手册：[../{key}.md](../{key}.md)  ",
        "> 本文由 `tools/generate_api_docs.py` 根据公开签名与文档字符串自动生成。",
        "",
        f"{subtitle}。",
        "",
    ]

    constants = collect_constants(mod)
    if key == "core":
        # 补充异常模块中的公开异常类型
        error_mod = importlib.import_module("GmLLC.error")
        for name in ("GmLLCError", "NativeError", "StateError"):
            exc = getattr(error_mod, name)
            lines.extend([
                f"## 异常 `{name}`",
                "",
                "```python",
                f"class {name}({', '.join(b.__name__ for b in exc.__bases__)})",
                "```",
                "",
                format_doc(exc),
            ])

    if constants:
        lines.extend(["## 常量", "", "| 常量 | 值 |", "| --- | --- |"])
        for name, value in constants:
            shown = value if len(value) <= 120 else value[:117] + "..."
            shown = shown.replace("|", "\\|")
            lines.append(f"| `{name}` | `{shown}` |")
        lines.append("")

    functions = collect_functions(mod)
    if functions:
        lines.extend(["## 函数", ""])
        for name, obj in functions:
            try:
                sig = f"{name}{inspect.signature(obj)}"
            except (TypeError, ValueError):
                sig = f"{name}(...)"
            lines.extend([
                f"### `{name}`",
                "",
                "```python",
                sig,
                "```",
                "",
                format_doc(obj),
            ])

    classes = collect_classes(mod)
    if classes:
        lines.extend(["## 类与结构体", ""])
        for name, cls in classes:
            try:
                sig = f"class {name}{inspect.signature(cls)}"
            except (TypeError, ValueError):
                sig = f"class {name}"
            lines.extend([
                f"### `{name}`",
                "",
                "```python",
                sig,
                "```",
                "",
                format_doc(cls),
            ])
            if isinstance(cls, type) and issubclass(cls, ctypes.Structure) and cls._fields_:
                lines.extend([
                    "**字段：**",
                    "",
                    "| 字段 | ctypes 类型 |",
                    "| --- | --- |",
                ])
                for field_name, field_type in cls._fields_:
                    lines.append(f"| `{field_name}` | `{ctype_name(field_type)}` |")
                lines.append("")
            methods = []
            for mname, mobj in vars(cls).items():
                if mname.startswith("_"):
                    continue
                if isinstance(mobj, (staticmethod, classmethod)):
                    func = mobj.__func__
                elif inspect.isfunction(mobj):
                    func = mobj
                else:
                    continue
                methods.append((source_order(func), mname, func))
            if methods:
                for _, mname, func in sorted(methods):
                    try:
                        msig = f"{mname}{inspect.signature(func)}"
                    except (TypeError, ValueError):
                        msig = f"{mname}(...)"
                    msig = msig.replace("(self, ", "(").replace("(self)", "()")
                    lines.extend([
                        f"#### `{name}.{mname}`",
                        "",
                        "```python",
                        msig,
                        "```",
                        "",
                        format_doc(func),
                    ])
    return "\n".join(lines).rstrip() + "\n"


def main():
    out_dir = ROOT / "docs" / "api"
    out_dir.mkdir(parents=True, exist_ok=True)
    for key, title, module_path, subtitle in MODULES:
        text = render_module(key, title, module_path, subtitle)
        (out_dir / f"{key}.md").write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote docs/api/{key}.md")


if __name__ == "__main__":
    main()
