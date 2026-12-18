# Copyright 2024-2026 The GmLLC Project.
# Licensed under the Apache License, Version 2.0 (see LICENSE).
#
# sm3.py - SM3 密码杂凑算法接口
# 封装 sm3.h 中的核心函数（哈希、HMAC、KDF、PBKDF2、通用 DIGEST 接口、HKDF）

from ctypes import *
from . import gmssl, _check

# === 常量 ===
SM3_DIGEST_SIZE = 32
SM3_BLOCK_SIZE = 64
SM3_STATE_WORDS = 8
SM3_HMAC_SIZE = 32
SM3_PBKDF2_MIN_ITER = 10000
SM3_PBKDF2_MAX_ITER = 16777216 - 1
SM3_PBKDF2_MAX_SALT_SIZE = 64
SM3_PBKDF2_DEFAULT_SALT_SIZE = 8


def _encode_text_arg(value, what):
    """将 str（UTF-8）或 bytes-like 统一转为 bytes；非法类型抛 TypeError"""
    if isinstance(value, str):
        return value.encode('utf-8')
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{what}必须为str或bytes-like类型")

# === SM3 上下文 ===

class SM3_CTX(Structure):
    """SM3 哈希上下文（与 GmSSL SM3_CTX 布局一致）"""
    _fields_ = [
        ("digest", c_uint32 * SM3_STATE_WORDS),
        ("nblocks", c_uint64),
        ("block", c_uint8 * SM3_BLOCK_SIZE),
        ("num", c_size_t),
    ]

def sm3_compress_blocks(digest, data, blocks):
    """SM3块压缩: 直接压缩指定数量的块，结果会写回digest。
    支持 list（原地修改，返回None）、tuple（返回新的tuple）、(c_uint32 * 8)
    类型的数组（如 SM3_CTX.digest，原地修改，返回None）；其他类型抛出 TypeError。
    注意: data 至少需要 blocks * 64 字节。
    """
    if not isinstance(blocks, int) or isinstance(blocks, bool) or blocks < 0:
        raise ValueError("blocks必须为非负整数")
    if len(data) < blocks * SM3_BLOCK_SIZE:
        raise ValueError(
            f"data长度至少需要{blocks * SM3_BLOCK_SIZE}字节，实际{len(data)}字节")
    if isinstance(digest, (list, tuple)):
        if len(digest) != SM3_STATE_WORDS:
            raise ValueError(f"digest长度必须为{SM3_STATE_WORDS}")
        dgst_arr = (c_uint32 * SM3_STATE_WORDS)(*digest)
        gmssl.sm3_compress_blocks(dgst_arr, data, c_size_t(blocks))
        if isinstance(digest, tuple):
            return tuple(dgst_arr)
        for i in range(SM3_STATE_WORDS):
            digest[i] = dgst_arr[i]
        return None
    elif isinstance(digest, c_uint32 * SM3_STATE_WORDS):
        gmssl.sm3_compress_blocks(digest, data, c_size_t(blocks))
        return None
    else:
        raise TypeError(
            "digest必须为长度为8的list/tuple，或(c_uint32 * 8)类型的数组（如SM3_CTX.digest）")

def sm3_init():
    """初始化SM3上下文"""
    ctx = SM3_CTX()
    gmssl.sm3_init(byref(ctx))
    return ctx

def sm3_update(ctx, data):
    """更新SM3哈希数据"""
    gmssl.sm3_update(byref(ctx), data, c_size_t(len(data)))

def sm3_finish(ctx):
    """完成SM3哈希，返回32字节摘要"""
    dgst = (c_uint8 * SM3_DIGEST_SIZE)()
    gmssl.sm3_finish(byref(ctx), dgst)
    return bytes(dgst)


class Sm3:
    """SM3 哈希便捷类"""
    def __init__(self):
        """初始化 SM3 哈希对象"""
        self.ctx = sm3_init()

    def reset(self):
        """重置为初始哈希状态"""
        gmssl.sm3_init(byref(self.ctx))

    def update(self, data):
        """更新待哈希数据"""
        sm3_update(self.ctx, data)

    def digest(self):
        """返回32字节 SM3 摘要（调用后上下文已 finalize，继续使用前需 reset）"""
        return sm3_finish(self.ctx)

    def copy(self):
        """复制当前上下文状态"""
        new = Sm3.__new__(Sm3)
        new.ctx = SM3_CTX()
        from . import libc
        libc.memcpy(byref(new.ctx), byref(self.ctx), sizeof(SM3_CTX))
        return new


# === SM3 HMAC ===

class SM3_HMAC_CTX(Structure):
    """SM3 HMAC 上下文"""
    _fields_ = [
        ("sm3_ctx", SM3_CTX),
        ("key", c_uint8 * SM3_BLOCK_SIZE),
    ]

def sm3_hmac_init(key):
    """初始化SM3 HMAC（key 支持 str（UTF-8）或 bytes-like，长度任意）"""
    key = _encode_text_arg(key, "HMAC密钥")
    ctx = SM3_HMAC_CTX()
    gmssl.sm3_hmac_init(byref(ctx), key, c_size_t(len(key)))
    return ctx

def sm3_hmac_update(ctx, data):
    """更新SM3 HMAC数据"""
    gmssl.sm3_hmac_update(byref(ctx), data, c_size_t(len(data)))

def sm3_hmac_finish(ctx):
    """完成SM3 HMAC，返回32字节MAC"""
    mac = (c_uint8 * SM3_HMAC_SIZE)()
    gmssl.sm3_hmac_finish(byref(ctx), mac)
    return bytes(mac)


class Sm3Hmac:
    """SM3 HMAC 便捷类"""
    def __init__(self, key):
        """初始化 SM3 HMAC 对象"""
        self.ctx = sm3_hmac_init(key)

    def reset(self, key):
        """重置 HMAC 状态并重新设置密钥（key 支持 str（UTF-8）或 bytes-like）"""
        key = _encode_text_arg(key, "HMAC密钥")
        gmssl.sm3_hmac_init(byref(self.ctx), key, c_size_t(len(key)))

    def update(self, data):
        """更新待认证数据"""
        sm3_hmac_update(self.ctx, data)

    def generate_mac(self):
        """返回32字节 HMAC 值（调用后上下文状态改变，继续使用前需 reset）"""
        return sm3_hmac_finish(self.ctx)


# === SM3 KDF (密钥派生) ===

class SM3_KDF_CTX(Structure):
    """SM3 KDF 上下文"""
    _fields_ = [
        ("sm3_ctx", SM3_CTX),
        ("outlen", c_size_t),
    ]

def sm3_kdf_init(outlen):
    """初始化SM3 KDF（outlen 必须为非负整数，单位为字节）"""
    if not isinstance(outlen, int) or isinstance(outlen, bool) or outlen < 0:
        raise ValueError("outlen必须为非负整数")
    ctx = SM3_KDF_CTX()
    gmssl.sm3_kdf_init(byref(ctx), c_size_t(outlen))
    return ctx

def sm3_kdf_update(ctx, data):
    """更新SM3 KDF输入"""
    gmssl.sm3_kdf_update(byref(ctx), data, c_size_t(len(data)))

def sm3_kdf_finish(ctx):
    """完成SM3 KDF，返回派生密钥"""
    out = create_string_buffer(ctx.outlen)
    gmssl.sm3_kdf_finish(byref(ctx), out)
    return out.raw


class Sm3Kdf:
    """SM3 KDF 便捷类"""
    def __init__(self, outlen):
        """初始化 SM3 KDF（outlen 为派生字节数）"""
        self.ctx = sm3_kdf_init(outlen)

    def update(self, data):
        """更新 KDF 输入数据"""
        sm3_kdf_update(self.ctx, data)

    def finish(self):
        """完成 KDF 并返回 outlen 字节派生密钥"""
        return sm3_kdf_finish(self.ctx)


# === SM3 PBKDF2 ===

def sm3_pbkdf2(passwd, salt, iterator, keylen):
    """SM3 PBKDF2: 基于口令的密钥派生。
    passwd 支持 str（UTF-8 编码）或 bytes-like；salt 支持 str（UTF-8 编码）
    或 bytes-like，编码后长度必须为 1..64 字节；iterator 必须为
    10000..16777215 的整数；keylen 必须为非负整数（允许为 0）。"""
    if (not isinstance(iterator, int) or isinstance(iterator, bool)
            or iterator < SM3_PBKDF2_MIN_ITER or iterator > SM3_PBKDF2_MAX_ITER):
        raise ValueError(f"迭代次数必须为{SM3_PBKDF2_MIN_ITER}到{SM3_PBKDF2_MAX_ITER}之间的整数")
    if not isinstance(keylen, int) or isinstance(keylen, bool) or keylen < 0:
        raise ValueError("keylen必须为非负整数")
    passwd = _encode_text_arg(passwd, "passwd")
    salt = _encode_text_arg(salt, "salt")
    if len(salt) == 0:
        raise ValueError("salt不能为空")
    if len(salt) > SM3_PBKDF2_MAX_SALT_SIZE:
        raise ValueError(f"salt长度不能超过{SM3_PBKDF2_MAX_SALT_SIZE}字节")
    key = create_string_buffer(keylen)
    ret = gmssl.sm3_pbkdf2(
        c_char_p(passwd), c_size_t(len(passwd)),
        salt, c_size_t(len(salt)), c_size_t(iterator),
        c_size_t(keylen), key)
    _check(ret, "sm3_pbkdf2失败")
    return key.raw


# === SM3 DIGEST (通用摘要接口，支持带密钥) ===

class SM3_DIGEST_CTX(Structure):
    """SM3 DIGEST 上下文（兼容哈希与 HMAC 模式）"""
    # GmSSL 3.x 的 SM3_DIGEST_CTX 为匿名联合 union { SM3_CTX; SM3_HMAC_CTX; } + state，
    # 总尺寸 = max(112, 176) + 4 = 180，按 8 字节对齐后为 184 字节；必须补齐 HMAC key 区域。
    _fields_ = [
        ("sm3_ctx", SM3_CTX),
        ("key", c_uint8 * SM3_BLOCK_SIZE),
        ("state", c_int),
    ]

def sm3_digest_init(key=None):
    """初始化SM3摘要上下文。
    key 为 None 时初始化普通哈希模式；传入 key（str 按 UTF-8 编码或 bytes-like，
    长度 12..64 字节）时初始化 HMAC 模式。"""
    ctx = SM3_DIGEST_CTX()
    if key is None:
        ret = gmssl.sm3_digest_init(byref(ctx), c_char_p(0), c_size_t(0))
    else:
        key = _encode_text_arg(key, "SM3 DIGEST密钥")
        if len(key) < 12 or len(key) > 64:
            raise ValueError("SM3 DIGEST 密钥长度必须为12到64字节")
        ret = gmssl.sm3_digest_init(byref(ctx), key, c_size_t(len(key)))
    _check(ret, "sm3_digest_init失败")
    return ctx

def sm3_digest_update(ctx, data):
    """更新SM3摘要数据（空数据为空操作；底层 C 接口会拒绝空输入）"""
    if len(data) == 0:
        return
    ret = gmssl.sm3_digest_update(byref(ctx), data, c_size_t(len(data)))
    _check(ret, "sm3_digest_update失败")

def sm3_digest_finish(ctx):
    """完成SM3摘要"""
    dgst = (c_uint8 * SM3_DIGEST_SIZE)()
    ret = gmssl.sm3_digest_finish(byref(ctx), dgst)
    _check(ret, "sm3_digest_finish失败")
    return bytes(dgst)

# === SM3 HKDF (RFC 5869 风格) ===

SM3_HKDF_MAX_INFO_SIZE = 255 * SM3_DIGEST_SIZE

def sm3_hkdf_extract(salt, ikm):
    """HKDF-Extract：返回32字节 PRK（salt/ikm 支持 str 或 bytes-like）"""
    salt = _encode_text_arg(salt, "salt")
    ikm = _encode_text_arg(ikm, "ikm")
    prk = (c_uint8 * SM3_DIGEST_SIZE)()
    ret = gmssl.sm3_hkdf_extract(
        salt, c_size_t(len(salt)), ikm, c_size_t(len(ikm)), prk)
    _check(ret, "sm3_hkdf_extract失败")
    return bytes(prk)

def sm3_hkdf_expand(prk, opt_info, outlen):
    """HKDF-Expand：从32字节 PRK 派生 outlen 字节密钥。
    prk 必须为32字节；opt_info 支持 str（UTF-8）或 bytes-like；
    outlen 必须为 0..8160 的整数。"""
    if len(prk) != SM3_DIGEST_SIZE:
        raise ValueError(f"PRK必须为{SM3_DIGEST_SIZE}字节")
    if (not isinstance(outlen, int) or isinstance(outlen, bool)
            or outlen < 0 or outlen > SM3_HKDF_MAX_INFO_SIZE):
        raise ValueError(f"输出长度必须为0到{SM3_HKDF_MAX_INFO_SIZE}之间的整数")
    opt_info = _encode_text_arg(opt_info, "opt_info")
    out = (c_uint8 * max(outlen, 1))()
    ret = gmssl.sm3_hkdf_expand(
        (c_uint8 * SM3_DIGEST_SIZE)(*prk), opt_info, c_size_t(len(opt_info)),
        c_size_t(outlen), out)
    _check(ret, "sm3_hkdf_expand失败")
    return bytes(out[:outlen])
