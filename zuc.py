# Copyright 2024-2026 The GmLLC Project.
# Licensed under the Apache License, Version 2.0 (see LICENSE).
#
# zuc.py - ZUC 祖冲之序列密码接口
# 封装 zuc.h 中 ZUC-128/256 相关函数
# 包括：ZUC-128 流密码、ZUC-128 MAC、128-EEA 加密、128-EIA 完整性、
#       ZUC-256 流密码、ZUC-256 MAC

from ctypes import *
from . import gmssl, _check
from .error import StateError

# === 类型定义 ===
ZUC_BIT = c_uint32
ZUC_UINT5 = c_uint32
ZUC_UINT6 = c_uint8
ZUC_UINT15 = c_uint32
ZUC_UINT31 = c_uint32
ZUC_UINT32 = c_uint32

# === 常量 ===
ZUC_KEY_SIZE = 16
ZUC_IV_SIZE = 16
ZUC_MAC_SIZE = 4

ZUC256_KEY_SIZE = 32
ZUC256_IV_SIZE = 23
ZUC256_MAC32_SIZE = 4
ZUC256_MAC64_SIZE = 8
ZUC256_MAC128_SIZE = 16
ZUC256_MIN_MAC_SIZE = ZUC256_MAC32_SIZE
ZUC256_MAX_MAC_SIZE = ZUC256_MAC128_SIZE

# ========== ZUC-128 流密码 ==========

class ZUC_STATE(Structure):
    """ZUC-128/256 内部状态"""
    _fields_ = [
        ("LFSR", ZUC_UINT31 * 16),
        ("R1", ZUC_UINT32),
        ("R2", ZUC_UINT32),
    ]

class ZUC_CTX(Structure):
    """ZUC流密码加密上下文"""
    _fields_ = [
        ("zuc_state", ZUC_STATE),
        ("block", c_uint8 * 4),
        ("block_nbytes", c_size_t),
    ]

class ZUC_MAC_CTX(Structure):
    """ZUC-128 MAC上下文"""
    _fields_ = [
        ("LFSR", ZUC_UINT31 * 16),
        ("R1", ZUC_UINT32),
        ("R2", ZUC_UINT32),
        ("T", ZUC_UINT32),
        ("K0", ZUC_UINT32),
        ("buf", c_uint8 * 4),
        ("buflen", c_size_t),
    ]

class ZUC256_MAC_CTX(Structure):
    """ZUC-256 MAC上下文"""
    _fields_ = [
        ("LFSR", ZUC_UINT31 * 16),
        ("R1", ZUC_UINT32),
        ("R2", ZUC_UINT32),
        ("T", ZUC_UINT32 * 4),
        ("K0", ZUC_UINT32 * 4),
        ("buf", c_uint8 * 4),
        ("buflen", c_size_t),
        ("macbits", c_int),
    ]

# -- ZUC-128 基础函数 --
def zuc_init(state, key, iv):
    """初始化ZUC-128状态"""
    if len(key) != ZUC_KEY_SIZE:
        raise ValueError(f"密钥长度必须为{ZUC_KEY_SIZE}字节")
    if len(iv) != ZUC_IV_SIZE:
        raise ValueError(f"IV长度必须为{ZUC_IV_SIZE}字节")
    gmssl.zuc_init(byref(state), (c_uint8 * ZUC_KEY_SIZE)(*key), (c_uint8 * ZUC_IV_SIZE)(*iv))

def _validate_nwords(nwords, what):
    """校验密钥流输出字数 nwords 为非负整数"""
    if not isinstance(nwords, int) or isinstance(nwords, bool) or nwords < 0:
        raise ValueError(f"{what}的nwords必须为非负整数")

def _words_to_bytes(words):
    """将 uint32 数组按大端序逐字拼接为字节串（与 ZUC 密钥流字节序一致）"""
    return b"".join(int(w).to_bytes(4, "big") for w in words)

def _validate_eea_eia_params(count, bearer, direction):
    """校验 EEA/EIA 的 count（32位无符号）、bearer（5位）与 direction（0/1）"""
    if (not isinstance(count, int) or isinstance(count, bool)
            or not (0 <= count <= 0xFFFFFFFF)):
        raise ValueError("count必须为0到0xFFFFFFFF之间的整数")
    if (not isinstance(bearer, int) or isinstance(bearer, bool)
            or not (0 <= bearer <= 0x1F)):
        raise ValueError("bearer必须为0到31之间的整数（ZUC_UINT5）")
    if (not isinstance(direction, int) or isinstance(direction, bool)
            or direction not in (0, 1)):
        raise ValueError("direction必须为0或1")

def _validate_input_words(words, nbits, what):
    """校验 EEA/EIA 输入字序列长度与 32 位无符号取值范围"""
    nwords = (nbits + 31) // 32
    try:
        got = len(words)
    except TypeError:
        raise TypeError(f"{what}的输入必须为可迭代的32位字序列")
    if got != nwords:
        raise ValueError(f"{what}需要{nwords}个32位字（nbits={nbits}），实际{got}个")
    values = []
    for w in words:
        if not isinstance(w, int) or isinstance(w, bool) or not (0 <= w <= 0xFFFFFFFF):
            raise ValueError(f"{what}的输入字必须为0到0xFFFFFFFF之间的整数")
        values.append(w)
    return values

def zuc_generate_keystream(state, nwords):
    """生成ZUC-128密钥流（nwords个32位字，返回 nwords*4 字节，按大端序输出）"""
    _validate_nwords(nwords, "zuc_generate_keystream")
    words = (ZUC_UINT32 * nwords)()
    gmssl.zuc_generate_keystream(byref(state), c_size_t(nwords), words)
    return _words_to_bytes(words)

def zuc_generate_keyword(state):
    """生成单个ZUC-128密钥字"""
    return gmssl.zuc_generate_keyword(byref(state))

def zuc_encrypt(state, data):
    """ZUC-128直接加密（原地修改状态）"""
    out = create_string_buffer(len(data))
    gmssl.zuc_encrypt(byref(state), data, c_size_t(len(data)), out)
    return out.raw

def _validate_nbits_buffer(data, nbits, what):
    """校验 nbits 非负且所需数据位数不超过 data 长度"""
    if not isinstance(nbits, int) or isinstance(nbits, bool) or nbits < 0:
        raise ValueError(f"{what}的nbits必须为非负整数")
    needed = (nbits + 7) // 8
    if needed > len(data):
        raise ValueError(f"{what}的nbits={nbits}需要{needed}字节数据，实际仅{len(data)}字节")

# -- ZUC-128 MAC --
def zuc_mac_init(ctx, key, iv):
    """初始化ZUC-128 MAC"""
    if len(key) != ZUC_KEY_SIZE:
        raise ValueError(f"密钥长度必须为{ZUC_KEY_SIZE}字节")
    if len(iv) != ZUC_IV_SIZE:
        raise ValueError(f"IV长度必须为{ZUC_IV_SIZE}字节")
    gmssl.zuc_mac_init(byref(ctx), (c_uint8 * ZUC_KEY_SIZE)(*key), (c_uint8 * ZUC_IV_SIZE)(*iv))

def zuc_mac_update(ctx, data):
    """更新ZUC-128 MAC"""
    gmssl.zuc_mac_update(byref(ctx), data, c_size_t(len(data)))

def zuc_mac_finish(ctx, data, nbits):
    """完成ZUC-128 MAC计算，返回4字节MAC"""
    _validate_nbits_buffer(data, nbits, "zuc_mac_finish")
    mac = (c_uint8 * ZUC_MAC_SIZE)()
    gmssl.zuc_mac_finish(byref(ctx), data, c_size_t(nbits), mac)
    return bytes(mac)

# -- ZUC-128 EEA (加密算法) --
def zuc_eea_encrypt(input_words, nbits, key, count, bearer, direction):
    """ZUC-128 EEA加密: LTE加密算法（input_words 个数须等于 ceil(nbits/32)；
    count 为32位无符号整数，bearer 为0..31，direction 为0或1）"""
    if not isinstance(nbits, int) or isinstance(nbits, bool) or nbits < 0:
        raise ValueError("nbits必须为非负整数")
    _validate_eea_eia_params(count, bearer, direction)
    if len(key) != ZUC_KEY_SIZE:
        raise ValueError(f"密钥长度必须为{ZUC_KEY_SIZE}字节")
    input_words = _validate_input_words(input_words, nbits, "zuc_eea_encrypt")
    nwords = (nbits + 31) // 32
    out_words = (ZUC_UINT32 * nwords)()
    in_arr = (ZUC_UINT32 * nwords)(*input_words)
    gmssl.zuc_eea_encrypt(
        in_arr, out_words, c_size_t(nbits),
        (c_uint8 * ZUC_KEY_SIZE)(*key),
        ZUC_UINT32(count), ZUC_UINT5(bearer), ZUC_BIT(direction))
    return list(out_words)

# -- ZUC-128 EIA (完整性算法) --
def zuc_eia_generate_mac(data_words, nbits, key, count, bearer, direction):
    """ZUC-128 EIA: 生成MAC（LTE完整性算法；data_words 个数须等于 ceil(nbits/32)；
    count 为32位无符号整数，bearer 为0..31，direction 为0或1）"""
    if not isinstance(nbits, int) or isinstance(nbits, bool) or nbits < 0:
        raise ValueError("nbits必须为非负整数")
    _validate_eea_eia_params(count, bearer, direction)
    if len(key) != ZUC_KEY_SIZE:
        raise ValueError(f"密钥长度必须为{ZUC_KEY_SIZE}字节")
    data_words = _validate_input_words(data_words, nbits, "zuc_eia_generate_mac")
    nwords = (nbits + 31) // 32
    in_arr = (ZUC_UINT32 * nwords)(*data_words)
    return gmssl.zuc_eia_generate_mac(
        in_arr, c_size_t(nbits),
        (c_uint8 * ZUC_KEY_SIZE)(*key),
        ZUC_UINT32(count), ZUC_UINT5(bearer), ZUC_BIT(direction))

# -- ZUC-128 流式加密接口 --
def zuc_encrypt_init(ctx, key, iv):
    """初始化ZUC加密上下文"""
    if len(key) != ZUC_KEY_SIZE:
        raise ValueError(f"密钥长度必须为{ZUC_KEY_SIZE}字节")
    if len(iv) != ZUC_IV_SIZE:
        raise ValueError(f"IV长度必须为{ZUC_IV_SIZE}字节")
    ret = gmssl.zuc_encrypt_init(byref(ctx), (c_uint8 * ZUC_KEY_SIZE)(*key), (c_uint8 * ZUC_IV_SIZE)(*iv))
    _check(ret, "zuc_encrypt_init失败")

def zuc_encrypt_update(ctx, data):
    """更新ZUC加密"""
    out = create_string_buffer(len(data) + 16)
    outlen = c_size_t()
    ret = gmssl.zuc_encrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "zuc_encrypt_update失败")
    return out[:outlen.value]

def zuc_encrypt_finish(ctx):
    """完成ZUC加密"""
    out = create_string_buffer(16)
    outlen = c_size_t()
    ret = gmssl.zuc_encrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "zuc_encrypt_finish失败")
    return out[:outlen.value]

# ========== ZUC-256 流密码 ==========

def zuc256_init(state, key, iv):
    """初始化ZUC-256状态"""
    if len(key) != ZUC256_KEY_SIZE:
        raise ValueError(f"密钥长度必须为{ZUC256_KEY_SIZE}字节")
    if len(iv) != ZUC256_IV_SIZE:
        raise ValueError(f"IV长度必须为{ZUC256_IV_SIZE}字节")
    gmssl.zuc256_init(byref(state), (c_uint8 * ZUC256_KEY_SIZE)(*key), (c_uint8 * ZUC256_IV_SIZE)(*iv))

def zuc256_generate_keystream(state, nwords):
    """生成ZUC-256密钥流（nwords个32位字，返回 nwords*4 字节，按大端序输出）"""
    _validate_nwords(nwords, "zuc256_generate_keystream")
    words = (ZUC_UINT32 * nwords)()
    gmssl.zuc256_generate_keystream(byref(state), c_size_t(nwords), words)
    return _words_to_bytes(words)

def zuc256_generate_keyword(state):
    """生成单个ZUC-256密钥字"""
    return gmssl.zuc256_generate_keyword(byref(state))

# -- ZUC-256 MAC --
def zuc256_mac_init(ctx, key, iv, macbits):
    """初始化ZUC-256 MAC (macbits 必须为整数 32/64/128)"""
    if (not isinstance(macbits, int) or isinstance(macbits, bool)
            or macbits not in (32, 64, 128)):
        raise ValueError("macbits必须为32、64或128")
    if len(key) != ZUC256_KEY_SIZE:
        raise ValueError(f"密钥长度必须为{ZUC256_KEY_SIZE}字节")
    if len(iv) != ZUC256_IV_SIZE:
        raise ValueError(f"IV长度必须为{ZUC256_IV_SIZE}字节")
    gmssl.zuc256_mac_init(
        byref(ctx), (c_uint8 * ZUC256_KEY_SIZE)(*key),
        (c_uint8 * ZUC256_IV_SIZE)(*iv), c_int(macbits))

def zuc256_mac_update(ctx, data):
    """更新ZUC-256 MAC"""
    gmssl.zuc256_mac_update(byref(ctx), data, c_size_t(len(data)))

def zuc256_mac_finish(ctx, data, nbits, mac_size=None):
    """完成ZUC-256 MAC计算。
    实际输出长度由 ctx.macbits 决定（4/8/16字节）；mac_size 可省略，
    若显式指定则必须为不小于实际输出长度的整数，否则抛 ValueError。"""
    if getattr(ctx, 'macbits', 0) not in (32, 64, 128):
        raise StateError("ZUC256_MAC_CTX 未初始化或 macbits 非法，请先调用 zuc256_mac_init")
    _validate_nbits_buffer(data, nbits, "zuc256_mac_finish")
    expected = max((ctx.macbits + 7) // 8, ZUC256_MAC32_SIZE)
    if mac_size is None:
        mac_size = expected
    elif (not isinstance(mac_size, int) or isinstance(mac_size, bool)
          or mac_size < expected):
        raise ValueError(
            f"mac_size 须为不小于 {expected} 字节（ctx.macbits={ctx.macbits}）的整数，实际为 {mac_size!r}")
    mac = create_string_buffer(expected)
    gmssl.zuc256_mac_finish(byref(ctx), data, c_size_t(nbits), mac)
    return mac.raw[:expected]


# ========== 便捷封装类 ==========

class Zuc:
    """ZUC-128 流密码加密/解密类"""
    def __init__(self, key, iv):
        """初始化 ZUC-128 流密码状态"""
        self.ctx = ZUC_CTX()
        zuc_encrypt_init(self.ctx, key, iv)

    def update(self, data):
        """处理一段数据并返回对应输出"""
        return zuc_encrypt_update(self.ctx, data)

    def finish(self):
        """刷新剩余输出"""
        return zuc_encrypt_finish(self.ctx)


class ZucMac:
    """ZUC-128 MAC 计算类"""
    def __init__(self, key, iv):
        """初始化 ZUC-128 MAC 状态"""
        self.ctx = ZUC_MAC_CTX()
        zuc_mac_init(self.ctx, key, iv)

    def update(self, data):
        """更新 MAC 数据"""
        zuc_mac_update(self.ctx, data)

    def finish(self, data, nbits):
        """追加最后一段数据并返回4字节 MAC；若消息已全部通过 update 送入，传 b\"\", 0"""
        return zuc_mac_finish(self.ctx, data, nbits)


class Zuc256Mac:
    """ZUC-256 MAC 计算类"""
    def __init__(self, key, iv, macbits=32):
        """初始化 ZUC-256 MAC（macbits=32/64/128）"""
        self.ctx = ZUC256_MAC_CTX()
        zuc256_mac_init(self.ctx, key, iv, macbits)

    def update(self, data):
        """更新 MAC 数据"""
        zuc256_mac_update(self.ctx, data)

    def finish(self, data, nbits, mac_size=None):
        """追加最后一段数据并返回对应长度 MAC；若消息已全部通过 update 送入，传 b\"\", 0"""
        expected = max((self.ctx.macbits + 7) // 8, ZUC256_MAC32_SIZE)
        if mac_size is None:
            mac_size = expected
        return zuc256_mac_finish(self.ctx, data, nbits, mac_size)
