# -*- coding: utf-8 -*-
# Copyright 2024-2026 The GmLLC Project.
# Licensed under the Apache License, Version 2.0 (see LICENSE).
"""构建脚本：为 Windows x64 / Linux x86_64 生成携带官方 GmSSL 动态库的平台专用 wheel。

所有包元数据集中在 pyproject.toml；本文件仅实现平台相关的构建逻辑：
  - build_py：仅复制目标平台的官方动态库，并排除测试与构建脚本；
  - bdist_wheel：设置 root_is_pure=False，使用 py3-none-<平台标签> 命名 wheel。
"""

import os
import platform
import sys

from setuptools import Distribution, setup
from setuptools.command.build_py import build_py as _build_py
from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
from setuptools.command.sdist import sdist as _sdist


SUPPORTED_LIBRARIES = {
    "win32": "gmssl.dll",
    "linux": "libgmssl.so.3.2",
}
EXCLUDED_MODULES = {"setup.py", "test_all.py"}
LICENSE_FILES = ("LICENSE", "LICENSE.GmSSL")


def _platform_library_name():
    """返回目标平台应打包的官方 GmSSL 动态库文件名。"""
    if sys.platform == "win32":
        if platform.machine().lower() not in ("amd64", "x86_64"):
            raise RuntimeError("GmLLC 仅支持 Windows x64")
        return SUPPORTED_LIBRARIES["win32"]
    if sys.platform.startswith("linux"):
        if platform.machine().lower() not in ("x86_64", "amd64"):
            raise RuntimeError("GmLLC 仅支持 Linux x86_64")
        return SUPPORTED_LIBRARIES["linux"]
    raise RuntimeError(
        "GmLLC 仅支持 Windows x64 与 Linux x86_64，运行平台为 %s" % sys.platform)


def _linux_glibc_version():
    """获取构建机 glibc 版本，用于确认满足随包动态库的 GLIBC_2.34 要求。"""
    version = platform.libc_ver()[1]
    if not version:
        conf = os.confstr("CS_GNU_LIBC_VERSION") if hasattr(os, "confstr") else None
        if conf:
            version = conf.split()[-1]
    parts = []
    for item in version.split("."):
        try:
            parts.append(int(item))
        except ValueError:
            break
    return tuple(parts)


def _wheel_platform_tag():
    """返回与随包官方动态库兼容的 wheel 平台标签。"""
    if sys.platform == "win32":
        if platform.machine().lower() not in ("amd64", "x86_64"):
            raise RuntimeError("GmLLC 仅支持 Windows x64")
        return "win_amd64"
    if sys.platform.startswith("linux"):
        if platform.machine().lower() not in ("x86_64", "amd64"):
            raise RuntimeError("GmLLC 仅支持 Linux x86_64")
        glibc = _linux_glibc_version()
        if glibc < (2, 34):
            raise RuntimeError(
                "随包 libgmssl.so.3.2 要求 glibc >= 2.34，当前为 %s" %
                (".".join(str(x) for x in glibc) or "未知"))
        # 随包官方 Linux 动态库最高需要 GLIBC_2.34，因此使用 PEP 600 标签。
        return "manylinux_2_34_x86_64"
    raise RuntimeError(
        "GmLLC 仅支持 Windows x64 与 Linux x86_64，运行平台为 %s" % sys.platform)


class BinaryDistribution(Distribution):
    """标记为平台相关发行包，使 wheel 安装到 platlib。"""

    def has_ext_modules(self):
        return True


class PlatformBuildPy(_build_py):
    """复制 Python 模块及目标平台的官方动态库与许可证。"""

    def find_package_modules(self, package, package_dir):
        modules = super().find_package_modules(package, package_dir)
        return [
            item for item in modules
            if os.path.basename(item[2]) not in EXCLUDED_MODULES
        ]

    def run(self):
        super().run()
        root = os.path.dirname(os.path.abspath(__file__))
        target_dir = os.path.join(self.build_lib, "gmllc")
        self.mkpath(target_dir)

        lib_name = _platform_library_name()
        lib_src = os.path.join(root, lib_name)
        if not os.path.isfile(lib_src):
            raise RuntimeError("缺少目标平台的官方 GmSSL 动态库: %s" % lib_src)
        self.copy_file(lib_src, os.path.join(target_dir, lib_name))

        for license_name in LICENSE_FILES:
            license_src = os.path.join(root, license_name)
            if os.path.isfile(license_src):
                self.copy_file(license_src, os.path.join(target_dir, license_name))


class PlatformWheel(_bdist_wheel):
    """生成 py3-none-<平台标签> 的平台专用 wheel。"""

    def finalize_options(self):
        super().finalize_options()
        self.root_is_pure = False

    def get_tag(self):
        return "py3", "none", _wheel_platform_tag()


class PlatformSDist(_sdist):
    """生成 sdist，并剔除构建过程自动带入的 *.egg-info 残留。"""

    def make_release_tree(self, base_dir, files):
        filtered = [
            item for item in files
            if not any(part.endswith(".egg-info")
                       for part in item.replace("\\", "/").split("/"))
        ]
        super().make_release_tree(base_dir, filtered)


setup(
    distclass=BinaryDistribution,
    cmdclass={
        "build_py": PlatformBuildPy,
        "bdist_wheel": PlatformWheel,
        "sdist": PlatformSDist,
    },
)
