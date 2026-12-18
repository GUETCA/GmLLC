# Copyright 2024-2026 The GmLLC Project.
# Licensed under the Apache License, Version 2.0 (see LICENSE).
#
# sm4.py - SM4 分组密码接口
# 封装 sm4.h 中的核心函数（ECB、CBC、CTR、CTR32、GCM、OFB、CFB、CCM、XTS
# 以及 GF128/GHASH 工具）、sm4_cbc_mac.h 与 sm4_*_sm3_hmac.h 组合模式

from ctypes import *
from . import gmssl, _check
from .sm3 import SM3_HMAC_CTX, SM3_HMAC_SIZE

# === 常量 ===
SM4_KEY_SIZE = 16
SM4_BLOCK_SIZE = 16
SM4_NUM_ROUNDS = 32

# GCM 常量
SM4_GCM_MIN_IV_SIZE = 1
SM4_GCM_MAX_IV_SIZE = 64
SM4_GCM_DEFAULT_IV_SIZE = 12
SM4_GCM_MAX_TAG_SIZE = 16
SM4_GCM_MIN_TAG_SIZE = 12
SM4_GCM_DEFAULT_TAG_SIZE = 16


def _validate_gcm_params(iv_len, taglen):
    """校验 GCM 的 IV 长度（1..64）与 tag 长度（严格整数 12..16）"""
    if not (SM4_GCM_MIN_IV_SIZE <= iv_len <= SM4_GCM_MAX_IV_SIZE):
        raise ValueError(
            f"GCM IV长度必须在{SM4_GCM_MIN_IV_SIZE}到{SM4_GCM_MAX_IV_SIZE}字节之间")
    if (not isinstance(taglen, int) or isinstance(taglen, bool)
            or not (SM4_GCM_MIN_TAG_SIZE <= taglen <= SM4_GCM_MAX_TAG_SIZE)):
        raise ValueError(
            f"GCM tag长度必须为{SM4_GCM_MIN_TAG_SIZE}到{SM4_GCM_MAX_TAG_SIZE}之间的整数")

def _check_int_range(value, lo, hi, name):
    """校验参数是否为严格整数（拒绝 bool/float）且在 [lo, hi] 内"""
    if (not isinstance(value, int) or isinstance(value, bool)
            or value < lo or (hi is not None and value > hi)):
        if hi is None:
            raise ValueError(f"{name}必须为大于等于{lo}的整数")
        raise ValueError(f"{name}必须为{lo}到{hi}之间的整数")

def _check_exact_len(value, expected, name):
    """校验定长参数，避免 ctypes 短数组被静默补零或过长报 IndexError"""
    if len(value) != expected:
        raise ValueError(f"{name}长度必须为{expected}字节，实际{len(value)}字节")

def _check_ccm_data_len(iv_len, data_len, what):
    """校验 CCM 消息长度不超过 IV 长度对应的 L 字段上限"""
    inlen_size = 15 - iv_len
    if inlen_size < 8:
        limit = 1 << (inlen_size * 8)
        if data_len >= limit:
            raise ValueError(
                f"CCM {what}长度必须小于{limit}字节（IV长度{iv_len}）")


def _check_block_aligned(data):
    """批量块接口要求数据长度为16字节整数倍，避免静默截断"""
    if len(data) % SM4_BLOCK_SIZE != 0:
        raise ValueError(
            f"数据长度必须为{SM4_BLOCK_SIZE}的整数倍，实际{len(data)}字节")


# === GHASH 内部结构 ===
class gf128_t(Structure):
    """GF(2^128) 元素（hi/lo 两个 64 位字）"""
    _fields_ = [
        ("hi", c_uint64),
        ("lo", c_uint64),
    ]

class GHASH_CTX(Structure):
    """GHASH 流式上下文"""
    _fields_ = [
        ("H", gf128_t),
        ("X", gf128_t),
        ("aadlen", c_size_t),
        ("clen", c_size_t),
        ("block", c_uint8 * 16),
        ("num", c_size_t),
    ]

# === SM4 密钥 ===

class SM4_KEY(Structure):
    """SM4 轮密钥结构（rk 数组）"""
    _fields_ = [
        ("rk", c_uint32 * SM4_NUM_ROUNDS),
    ]

def sm4_set_encrypt_key(raw_key):
    """设置SM4加密轮密钥（raw_key 为16字节原始密钥）"""
    if len(raw_key) != SM4_KEY_SIZE:
        raise ValueError(f"密钥长度必须为{SM4_KEY_SIZE}字节")
    key = SM4_KEY()
    gmssl.sm4_set_encrypt_key(byref(key), (c_uint8 * SM4_KEY_SIZE)(*raw_key))
    return key

def sm4_set_decrypt_key(raw_key):
    """设置SM4解密轮密钥（raw_key 为16字节原始密钥）"""
    if len(raw_key) != SM4_KEY_SIZE:
        raise ValueError(f"密钥长度必须为{SM4_KEY_SIZE}字节")
    key = SM4_KEY()
    gmssl.sm4_set_decrypt_key(byref(key), (c_uint8 * SM4_KEY_SIZE)(*raw_key))
    return key

def sm4_encrypt(key, block):
    """SM4单块运算（加密须由 sm4_set_encrypt_key 设置 key；解密须由 sm4_set_decrypt_key 设置 key）"""
    if len(block) != SM4_BLOCK_SIZE:
        raise ValueError(f"块长度必须为{SM4_BLOCK_SIZE}字节")
    out = (c_uint8 * SM4_BLOCK_SIZE)()
    gmssl.sm4_encrypt(byref(key), (c_uint8 * SM4_BLOCK_SIZE)(*block), out)
    return bytes(out)

# -- 批量块加密 --
def sm4_encrypt_blocks(key, data):
    """SM4 ECB批量运算（加密用 sm4_set_encrypt_key 设置的 key，解密用 sm4_set_decrypt_key 设置的 key）"""
    _check_block_aligned(data)
    nblocks = len(data) // SM4_BLOCK_SIZE
    out = create_string_buffer(nblocks * SM4_BLOCK_SIZE)
    gmssl.sm4_encrypt_blocks(byref(key), data, c_size_t(nblocks), out)
    return out.raw

def sm4_cbc_encrypt_blocks(key, iv, data):
    """SM4 CBC批量加密块（key 须由 sm4_set_encrypt_key 设置）"""
    _check_block_aligned(data)
    _check_exact_len(iv, SM4_BLOCK_SIZE, "IV")
    nblocks = len(data) // SM4_BLOCK_SIZE
    iv_arr = (c_uint8 * SM4_BLOCK_SIZE)(*iv)
    out = create_string_buffer(nblocks * SM4_BLOCK_SIZE)
    gmssl.sm4_cbc_encrypt_blocks(byref(key), iv_arr, data, c_size_t(nblocks), out)
    return bytes(iv_arr), out.raw

def sm4_cbc_decrypt_blocks(key, iv, data):
    """SM4 CBC批量解密块（key 须由 sm4_set_decrypt_key 设置）"""
    _check_block_aligned(data)
    _check_exact_len(iv, SM4_BLOCK_SIZE, "IV")
    nblocks = len(data) // SM4_BLOCK_SIZE
    iv_arr = (c_uint8 * SM4_BLOCK_SIZE)(*iv)
    out = create_string_buffer(nblocks * SM4_BLOCK_SIZE)
    gmssl.sm4_cbc_decrypt_blocks(byref(key), iv_arr, data, c_size_t(nblocks), out)
    return bytes(iv_arr), out.raw

def sm4_ctr_encrypt_blocks(key, ctr, data):
    """SM4 CTR批量加密块（key 须由 sm4_set_encrypt_key 设置）"""
    _check_block_aligned(data)
    _check_exact_len(ctr, SM4_BLOCK_SIZE, "CTR")
    nblocks = len(data) // SM4_BLOCK_SIZE
    ctr_arr = (c_uint8 * 16)(*ctr)
    out = create_string_buffer(nblocks * SM4_BLOCK_SIZE)
    gmssl.sm4_ctr_encrypt_blocks(byref(key), ctr_arr, data, c_size_t(nblocks), out)
    return bytes(ctr_arr), out.raw

def sm4_ctr32_encrypt_blocks(key, ctr, data):
    """SM4 CTR32批量加密块（key 须由 sm4_set_encrypt_key 设置）"""
    _check_block_aligned(data)
    _check_exact_len(ctr, SM4_BLOCK_SIZE, "CTR")
    nblocks = len(data) // SM4_BLOCK_SIZE
    ctr_arr = (c_uint8 * 16)(*ctr)
    out = create_string_buffer(nblocks * SM4_BLOCK_SIZE)
    gmssl.sm4_ctr32_encrypt_blocks(byref(key), ctr_arr, data, c_size_t(nblocks), out)
    return bytes(ctr_arr), out.raw

# -- CBC Padding 模式 --
def sm4_cbc_padding_encrypt(key, iv, data):
    """SM4 CBC PKCS#7 Padding加密（key 须由 sm4_set_encrypt_key 设置）"""
    _check_exact_len(iv, SM4_BLOCK_SIZE, "IV")
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_cbc_padding_encrypt(
        byref(key), (c_uint8 * SM4_BLOCK_SIZE)(*iv),
        data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_cbc_padding_encrypt失败")
    return out[:outlen.value]

def sm4_cbc_padding_decrypt(key, iv, data):
    """SM4 CBC PKCS#7 Padding解密（key 须由 sm4_set_decrypt_key 设置）"""
    _check_exact_len(iv, SM4_BLOCK_SIZE, "IV")
    out = create_string_buffer(len(data))
    outlen = c_size_t()
    ret = gmssl.sm4_cbc_padding_decrypt(
        byref(key), (c_uint8 * SM4_BLOCK_SIZE)(*iv),
        data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_cbc_padding_decrypt失败")
    return out[:outlen.value]

def sm4_ctr_encrypt(key, ctr, data):
    """SM4 CTR一次性加密/解密（key 须由 sm4_set_encrypt_key 设置；返回更新后的 CTR 与输出）"""
    _check_exact_len(ctr, SM4_BLOCK_SIZE, "CTR")
    ctr_arr = (c_uint8 * 16)(*ctr)
    out = create_string_buffer(len(data))
    gmssl.sm4_ctr_encrypt(byref(key), ctr_arr, data, c_size_t(len(data)), out)
    return bytes(ctr_arr), out.raw

def sm4_ctr32_encrypt(key, ctr, data):
    """SM4 CTR32一次性加密/解密（key 须由 sm4_set_encrypt_key 设置；返回更新后的 CTR 与输出）"""
    _check_exact_len(ctr, SM4_BLOCK_SIZE, "CTR")
    ctr_arr = (c_uint8 * 16)(*ctr)
    out = create_string_buffer(len(data))
    gmssl.sm4_ctr32_encrypt(byref(key), ctr_arr, data, c_size_t(len(data)), out)
    return bytes(ctr_arr), out.raw

# === CBC 流式上下文 ===

class SM4_CBC_CTX(Structure):
    """SM4 CBC 流式上下文"""
    _fields_ = [
        ("sm4_key", SM4_KEY),
        ("iv", c_uint8 * SM4_BLOCK_SIZE),
        ("block", c_uint8 * SM4_BLOCK_SIZE),
        ("block_nbytes", c_size_t),
    ]

def sm4_cbc_encrypt_init(key, iv):
    """初始化SM4 CBC加密上下文（key 为16字节原始密钥，iv 为16字节）"""
    _check_exact_len(key, SM4_KEY_SIZE, "密钥")
    _check_exact_len(iv, SM4_BLOCK_SIZE, "IV")
    ctx = SM4_CBC_CTX()
    ret = gmssl.sm4_cbc_encrypt_init(
        byref(ctx), (c_uint8 * SM4_KEY_SIZE)(*key), (c_uint8 * SM4_BLOCK_SIZE)(*iv))
    _check(ret, "sm4_cbc_encrypt_init失败")
    return ctx

def sm4_cbc_encrypt_update(ctx, data):
    """更新SM4 CBC加密数据"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_cbc_encrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_cbc_encrypt_update失败")
    return out[:outlen.value]

def sm4_cbc_encrypt_finish(ctx):
    """完成SM4 CBC加密"""
    out = create_string_buffer(SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_cbc_encrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_cbc_encrypt_finish失败")
    return out[:outlen.value]

def sm4_cbc_decrypt_init(key, iv):
    """初始化SM4 CBC解密上下文（key 为16字节原始密钥，iv 为16字节）"""
    _check_exact_len(key, SM4_KEY_SIZE, "密钥")
    _check_exact_len(iv, SM4_BLOCK_SIZE, "IV")
    ctx = SM4_CBC_CTX()
    ret = gmssl.sm4_cbc_decrypt_init(
        byref(ctx), (c_uint8 * SM4_KEY_SIZE)(*key), (c_uint8 * SM4_BLOCK_SIZE)(*iv))
    _check(ret, "sm4_cbc_decrypt_init失败")
    return ctx

def sm4_cbc_decrypt_update(ctx, data):
    """更新SM4 CBC解密数据"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_cbc_decrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_cbc_decrypt_update失败")
    return out[:outlen.value]

def sm4_cbc_decrypt_finish(ctx):
    """完成SM4 CBC解密"""
    out = create_string_buffer(SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_cbc_decrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_cbc_decrypt_finish失败")
    return out[:outlen.value]

# === CTR 流式上下文 ===

class SM4_CTR_CTX(Structure):
    """SM4 CTR 流式上下文"""
    _fields_ = [
        ("sm4_key", SM4_KEY),
        ("ctr", c_uint8 * SM4_BLOCK_SIZE),
        ("block", c_uint8 * SM4_BLOCK_SIZE),
        ("block_nbytes", c_size_t),
    ]

def sm4_ctr_encrypt_init(key, ctr):
    """初始化SM4 CTR加密上下文（key 为16字节原始密钥，ctr 为16字节）"""
    _check_exact_len(key, SM4_KEY_SIZE, "密钥")
    _check_exact_len(ctr, SM4_BLOCK_SIZE, "CTR")
    ctx = SM4_CTR_CTX()
    ret = gmssl.sm4_ctr_encrypt_init(
        byref(ctx), (c_uint8 * SM4_KEY_SIZE)(*key), (c_uint8 * SM4_BLOCK_SIZE)(*ctr))
    _check(ret, "sm4_ctr_encrypt_init失败")
    return ctx

def sm4_ctr_encrypt_update(ctx, data):
    """更新SM4 CTR加密数据"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ctr_encrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_ctr_encrypt_update失败")
    return out[:outlen.value]

def sm4_ctr_encrypt_finish(ctx):
    """完成SM4 CTR加密"""
    out = create_string_buffer(SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ctr_encrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_ctr_encrypt_finish失败")
    return out[:outlen.value]

def sm4_ctr32_encrypt_init(key, ctr):
    """初始化SM4 CTR32加密上下文（key 为16字节原始密钥，ctr 为16字节初始计数器）"""
    _check_exact_len(key, SM4_KEY_SIZE, "密钥")
    _check_exact_len(ctr, SM4_BLOCK_SIZE, "CTR")
    ctx = SM4_CTR_CTX()
    ret = gmssl.sm4_ctr32_encrypt_init(
        byref(ctx), (c_uint8 * SM4_KEY_SIZE)(*key), (c_uint8 * SM4_BLOCK_SIZE)(*ctr))
    _check(ret, "sm4_ctr32_encrypt_init失败")
    return ctx

def sm4_ctr32_encrypt_update(ctx, data):
    """更新SM4 CTR32加密数据"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ctr32_encrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_ctr32_encrypt_update失败")
    return out[:outlen.value]

def sm4_ctr32_encrypt_finish(ctx):
    """完成SM4 CTR32加密"""
    out = create_string_buffer(SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ctr32_encrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_ctr32_encrypt_finish失败")
    return out[:outlen.value]

# === GCM 模式 ===

class SM4_GCM_CTX(Structure):
    """SM4 GCM 流式上下文"""
    _fields_ = [
        ("enc_ctx", SM4_CTR_CTX),
        ("mac_ctx", GHASH_CTX),
        ("Y", c_uint8 * 16),
        ("taglen", c_size_t),
        ("mac", c_uint8 * 16),
        ("maclen", c_size_t),
        ("encedlen", c_uint64),
    ]

def sm4_gcm_encrypt(key, iv, aad, plaintext, taglen=SM4_GCM_DEFAULT_TAG_SIZE):
    """SM4 GCM加密: 一次性接口（key 须由 sm4_set_encrypt_key 设置；IV 1..64 字节，taglen 12..16）"""
    _validate_gcm_params(len(iv), taglen)
    out = create_string_buffer(len(plaintext))
    tag = create_string_buffer(taglen)
    ret = gmssl.sm4_gcm_encrypt(
        byref(key), iv, c_size_t(len(iv)), aad, c_size_t(len(aad)),
        plaintext, c_size_t(len(plaintext)), out, c_size_t(taglen), tag)
    _check(ret, "sm4_gcm_encrypt失败")
    return out.raw, tag.raw

def sm4_gcm_decrypt(key, iv, aad, ciphertext, tag):
    """SM4 GCM解密: 一次性接口（key 须由 sm4_set_encrypt_key 设置；IV 1..64 字节，tag 12..16 字节）"""
    _validate_gcm_params(len(iv), len(tag))
    out = create_string_buffer(len(ciphertext))
    ret = gmssl.sm4_gcm_decrypt(
        byref(key), iv, c_size_t(len(iv)), aad, c_size_t(len(aad)),
        ciphertext, c_size_t(len(ciphertext)), tag, c_size_t(len(tag)), out)
    _check(ret, "sm4_gcm_decrypt失败")
    return out.raw

def sm4_gcm_encrypt_init(key, keylen, iv, aad, taglen=SM4_GCM_DEFAULT_TAG_SIZE):
    """初始化SM4 GCM加密上下文（key 为 keylen 字节原始密钥；keylen 仅支持整数16）"""
    if not isinstance(keylen, int) or isinstance(keylen, bool) or keylen != SM4_KEY_SIZE:
        raise ValueError(f"GCM密钥长度必须为{SM4_KEY_SIZE}")
    _check_exact_len(key, keylen, "密钥")
    _validate_gcm_params(len(iv), taglen)
    ctx = SM4_GCM_CTX()
    ret = gmssl.sm4_gcm_encrypt_init(
        byref(ctx), key, c_size_t(keylen), iv, c_size_t(len(iv)),
        aad, c_size_t(len(aad)), c_size_t(taglen))
    _check(ret, "sm4_gcm_encrypt_init失败")
    return ctx

def sm4_gcm_encrypt_update(ctx, data):
    """更新SM4 GCM加密数据"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_gcm_encrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_gcm_encrypt_update失败")
    return out[:outlen.value]

def sm4_gcm_encrypt_finish(ctx):
    """完成SM4 GCM加密，返回剩余密文并追加 taglen 字节认证标签"""
    out = create_string_buffer(SM4_BLOCK_SIZE + SM4_GCM_MAX_TAG_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_gcm_encrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_gcm_encrypt_finish失败")
    return out[:outlen.value]

def sm4_gcm_decrypt_init(key, keylen, iv, aad, taglen=SM4_GCM_DEFAULT_TAG_SIZE):
    """初始化SM4 GCM解密上下文（key 为 keylen 字节原始密钥；keylen 仅支持整数16）"""
    if not isinstance(keylen, int) or isinstance(keylen, bool) or keylen != SM4_KEY_SIZE:
        raise ValueError(f"GCM密钥长度必须为{SM4_KEY_SIZE}")
    _check_exact_len(key, keylen, "密钥")
    _validate_gcm_params(len(iv), taglen)
    ctx = SM4_GCM_CTX()
    ret = gmssl.sm4_gcm_decrypt_init(
        byref(ctx), key, c_size_t(keylen), iv, c_size_t(len(iv)),
        aad, c_size_t(len(aad)), c_size_t(taglen))
    _check(ret, "sm4_gcm_decrypt_init失败")
    return ctx

def sm4_gcm_decrypt_update(ctx, data):
    """更新SM4 GCM解密数据（流式输入为密文后接 taglen 字节标签，按字节流处理；
    标签可与其他密文一起或分段传入，finish 时验证）"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_gcm_decrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_gcm_decrypt_update失败")
    return out[:outlen.value]

def sm4_gcm_decrypt_finish(ctx):
    """完成SM4 GCM解密"""
    out = create_string_buffer(SM4_BLOCK_SIZE + SM4_GCM_MAX_TAG_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_gcm_decrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_gcm_decrypt_finish失败")
    return out[:outlen.value]


# === 便捷封装类 ===

class Sm4Ecb:
    """SM4 ECB 模式"""
    def __init__(self, key, encrypt=True):
        """初始化 ECB 模式（key 为16字节原始密钥；encrypt=False 时使用解密轮密钥）"""
        if encrypt:
            self.key = sm4_set_encrypt_key(key)
        else:
            self.key = sm4_set_decrypt_key(key)

    def encrypt(self, block):
        """加密/解密单个 16 字节分组"""
        return sm4_encrypt(self.key, block)


class Sm4Cbc:
    """SM4 CBC 模式"""
    def __init__(self, key, iv, encrypt=True):
        """初始化 CBC 加/解密上下文（key 为16字节原始密钥，iv 为16字节；encrypt 指定方向）"""
        self._encrypt = encrypt
        if encrypt:
            self.ctx = sm4_cbc_encrypt_init(key, iv)
        else:
            self.ctx = sm4_cbc_decrypt_init(key, iv)

    def update(self, data):
        """更新 CBC 数据并返回当前输出"""
        if self._encrypt:
            return sm4_cbc_encrypt_update(self.ctx, data)
        else:
            return sm4_cbc_decrypt_update(self.ctx, data)

    def finish(self):
        """完成 CBC 并返回最终输出"""
        if self._encrypt:
            return sm4_cbc_encrypt_finish(self.ctx)
        else:
            return sm4_cbc_decrypt_finish(self.ctx)


class Sm4Ctr:
    """SM4 CTR 模式"""
    def __init__(self, key, ctr):
        """初始化 CTR 上下文（key 与 ctr 均为16字节）"""
        self.ctx = sm4_ctr_encrypt_init(key, ctr)

    def update(self, data):
        """更新 CTR 数据并返回当前输出"""
        return sm4_ctr_encrypt_update(self.ctx, data)

    def finish(self):
        """完成 CTR 并返回最终输出"""
        return sm4_ctr_encrypt_finish(self.ctx)


class Sm4Gcm:
    """SM4 GCM 模式"""
    def __init__(self, key, iv, aad, taglen=SM4_GCM_DEFAULT_TAG_SIZE, encrypt=True):
        """初始化 GCM 加/解密上下文（key 为16字节原始密钥，encrypt 指定方向；
        解密时流式输入末尾须包含 taglen 字节标签）"""
        self._encrypt = encrypt
        if encrypt:
            self.ctx = sm4_gcm_encrypt_init(key, SM4_KEY_SIZE, iv, aad, taglen)
        else:
            self.ctx = sm4_gcm_decrypt_init(key, SM4_KEY_SIZE, iv, aad, taglen)

    def update(self, data):
        """更新 GCM 数据并返回当前输出"""
        if self._encrypt:
            return sm4_gcm_encrypt_update(self.ctx, data)
        else:
            return sm4_gcm_decrypt_update(self.ctx, data)

    def finish(self):
        """完成 GCM 并返回最终输出"""
        if self._encrypt:
            return sm4_gcm_encrypt_finish(self.ctx)
        else:
            return sm4_gcm_decrypt_finish(self.ctx)


# === GF(2^128) 运算 ===

def gf128_set_zero():
    """返回 GF(2^128) 零元"""
    r = gf128_t()
    gmssl.gf128_set_zero(byref(r))
    return r

def gf128_set_one():
    """返回 GF(2^128) 单位元"""
    r = gf128_t()
    gmssl.gf128_set_one(byref(r))
    return r

def gf128_add(a, b):
    """GF(2^128) 加法（异或）"""
    r = gf128_t()
    gmssl.gf128_add(byref(r), byref(a), byref(b))
    return r

def gf128_mul(a, b):
    """GF(2^128) 乘法"""
    r = gf128_t()
    gmssl.gf128_mul(byref(r), byref(a), byref(b))
    return r

def gf128_mul_by_2(a):
    """GF(2^128) 乘 x"""
    r = gf128_t()
    gmssl.gf128_mul_by_2(byref(r), byref(a))
    return r

def gf128_from_bytes(data):
    """从16字节转换为 gf128_t"""
    _check_exact_len(data, 16, "gf128数据")
    r = gf128_t()
    gmssl.gf128_from_bytes(byref(r), (c_uint8 * 16)(*data))
    return r

def gf128_to_bytes(a):
    """将 gf128_t 转换为16字节"""
    out = (c_uint8 * 16)()
    gmssl.gf128_to_bytes(byref(a), out)
    return bytes(out)

_HEX_CHARS = set("0123456789abcdefABCDEF")

def gf128_from_hex(hex_str):
    """从32字符十六进制串解析 gf128_t"""
    if not isinstance(hex_str, str) or len(hex_str) != 32:
        raise ValueError("gf128十六进制串必须为32个字符")
    if any(ch not in _HEX_CHARS for ch in hex_str):
        raise ValueError("gf128十六进制串包含非法字符")
    r = gf128_t()
    ret = gmssl.gf128_from_hex(byref(r), hex_str.encode('ascii'))
    _check(ret, "gf128_from_hex失败")
    return r

def gf128_equ_hex(a, hex_str):
    """判断 gf128_t 是否等于给定十六进制串；非法格式返回False"""
    if not isinstance(hex_str, str) or len(hex_str) != 32:
        return False
    if any(ch not in _HEX_CHARS for ch in hex_str):
        return False
    return gmssl.gf128_equ_hex(byref(a), hex_str.encode('ascii')) == 1

def gf128_print(a, fmt=16, ind=0, label="a"):
    """返回 gf128_t 的可读文本"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(gmssl.gf128_print, c_int(fmt), c_int(ind),
                              label.encode('utf-8'), byref(a))

# === GHASH ===

def ghash(h, aad, ciphertext):
    """GHASH 一次性计算，h/aad/ciphertext 为字节串，返回16字节"""
    _check_exact_len(h, 16, "H")
    out = (c_uint8 * 16)()
    gmssl.ghash((c_uint8 * 16)(*h), aad, c_size_t(len(aad)),
                ciphertext, c_size_t(len(ciphertext)), out)
    return bytes(out)

def ghash_init(h, aad):
    """初始化 GHASH 上下文（void）"""
    _check_exact_len(h, 16, "H")
    ctx = GHASH_CTX()
    gmssl.ghash_init(byref(ctx), (c_uint8 * 16)(*h),
                     aad, c_size_t(len(aad)))
    return ctx

def ghash_update(ctx, ciphertext):
    """更新 GHASH 数据（void）"""
    gmssl.ghash_update(byref(ctx), ciphertext, c_size_t(len(ciphertext)))

def ghash_finish(ctx):
    """完成 GHASH，返回16字节"""
    out = (c_uint8 * 16)()
    gmssl.ghash_finish(byref(ctx), out)
    return bytes(out)

# === ECB 流式模式 ===

class SM4_ECB_CTX(Structure):
    """SM4 ECB 流式上下文"""
    _fields_ = [
        ("sm4_key", SM4_KEY),
        ("block", c_uint8 * SM4_BLOCK_SIZE),
        ("block_nbytes", c_size_t),
    ]

def sm4_ecb_encrypt_init(key):
    """初始化SM4 ECB加密上下文（key 为16字节原始密钥）"""
    _check_exact_len(key, SM4_KEY_SIZE, "密钥")
    ctx = SM4_ECB_CTX()
    ret = gmssl.sm4_ecb_encrypt_init(byref(ctx), (c_uint8 * SM4_KEY_SIZE)(*key))
    _check(ret, "sm4_ecb_encrypt_init失败")
    return ctx

def sm4_ecb_encrypt_update(ctx, data):
    """更新SM4 ECB加密数据"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ecb_encrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_ecb_encrypt_update失败")
    return out[:outlen.value]

def sm4_ecb_encrypt_finish(ctx):
    """完成SM4 ECB加密"""
    out = create_string_buffer(SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ecb_encrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_ecb_encrypt_finish失败")
    return out[:outlen.value]

def sm4_ecb_decrypt_init(key):
    """初始化SM4 ECB解密上下文（key 为16字节原始密钥）"""
    _check_exact_len(key, SM4_KEY_SIZE, "密钥")
    ctx = SM4_ECB_CTX()
    ret = gmssl.sm4_ecb_decrypt_init(byref(ctx), (c_uint8 * SM4_KEY_SIZE)(*key))
    _check(ret, "sm4_ecb_decrypt_init失败")
    return ctx

def sm4_ecb_decrypt_update(ctx, data):
    """更新SM4 ECB解密数据"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ecb_decrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_ecb_decrypt_update失败")
    return out[:outlen.value]

def sm4_ecb_decrypt_finish(ctx):
    """完成SM4 ECB解密"""
    out = create_string_buffer(SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ecb_decrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_ecb_decrypt_finish失败")
    return out[:outlen.value]

# === OFB 模式 ===

class SM4_OFB_CTX(Structure):
    """SM4 OFB 流式上下文"""
    _fields_ = [
        ("sm4_key", SM4_KEY),
        ("iv", c_uint8 * SM4_BLOCK_SIZE),
        ("block", c_uint8 * SM4_BLOCK_SIZE),
        ("block_nbytes", c_size_t),
    ]

def sm4_ofb_encrypt(key, iv, data):
    """SM4 OFB 一次性加密/解密（key 须由 sm4_set_encrypt_key 设置；返回更新后的 IV 与输出）"""
    _check_exact_len(iv, SM4_BLOCK_SIZE, "IV")
    iv_arr = (c_uint8 * SM4_BLOCK_SIZE)(*iv)
    out = create_string_buffer(len(data))
    gmssl.sm4_ofb_encrypt(byref(key), iv_arr, data, c_size_t(len(data)), out)
    return bytes(iv_arr), out.raw

def sm4_ofb_encrypt_init(key, iv):
    """初始化SM4 OFB上下文（key 为16字节原始密钥，iv 为16字节）"""
    _check_exact_len(key, SM4_KEY_SIZE, "密钥")
    _check_exact_len(iv, SM4_BLOCK_SIZE, "IV")
    ctx = SM4_OFB_CTX()
    ret = gmssl.sm4_ofb_encrypt_init(
        byref(ctx), (c_uint8 * SM4_KEY_SIZE)(*key), (c_uint8 * SM4_BLOCK_SIZE)(*iv))
    _check(ret, "sm4_ofb_encrypt_init失败")
    return ctx

def sm4_ofb_encrypt_update(ctx, data):
    """更新SM4 OFB数据"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ofb_encrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_ofb_encrypt_update失败")
    return out[:outlen.value]

def sm4_ofb_encrypt_finish(ctx):
    """完成SM4 OFB"""
    out = create_string_buffer(SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ofb_encrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_ofb_encrypt_finish失败")
    return out[:outlen.value]

# === CFB 模式 ===

class SM4_CFB_CTX(Structure):
    """SM4 CFB 流式上下文"""
    _fields_ = [
        ("sm4_key", SM4_KEY),
        ("iv", c_uint8 * SM4_BLOCK_SIZE),
        ("block", c_uint8 * SM4_BLOCK_SIZE),
        ("block_nbytes", c_size_t),
        ("sbytes", c_size_t),
    ]

def _check_cfb_sbytes(sbytes):
    """校验 CFB 的 sbytes 是否为 1..16 的严格整数"""
    _check_int_range(sbytes, 1, 16, "CFB sbytes")

def sm4_cfb_encrypt(key, sbytes, iv, data):
    """SM4 CFB 一次性加密（key 须由 sm4_set_encrypt_key 设置；返回更新后的 IV 与输出）"""
    _check_cfb_sbytes(sbytes)
    _check_exact_len(iv, SM4_BLOCK_SIZE, "IV")
    iv_arr = (c_uint8 * SM4_BLOCK_SIZE)(*iv)
    out = create_string_buffer(len(data))
    gmssl.sm4_cfb_encrypt(byref(key), c_size_t(sbytes), iv_arr,
                          data, c_size_t(len(data)), out)
    return bytes(iv_arr), out.raw

def sm4_cfb_decrypt(key, sbytes, iv, data):
    """SM4 CFB 一次性解密（key 须由 sm4_set_encrypt_key 设置；返回更新后的 IV 与输出）"""
    _check_cfb_sbytes(sbytes)
    _check_exact_len(iv, SM4_BLOCK_SIZE, "IV")
    iv_arr = (c_uint8 * SM4_BLOCK_SIZE)(*iv)
    out = create_string_buffer(len(data))
    gmssl.sm4_cfb_decrypt(byref(key), c_size_t(sbytes), iv_arr,
                          data, c_size_t(len(data)), out)
    return bytes(iv_arr), out.raw

def sm4_cfb_encrypt_init(key, iv, sbytes=16):
    """初始化SM4 CFB加密上下文（key 为16字节原始密钥，iv 为16字节，sbytes 为1..16）"""
    _check_cfb_sbytes(sbytes)
    _check_exact_len(key, SM4_KEY_SIZE, "密钥")
    _check_exact_len(iv, SM4_BLOCK_SIZE, "IV")
    ctx = SM4_CFB_CTX()
    ret = gmssl.sm4_cfb_encrypt_init(
        byref(ctx), c_size_t(sbytes),
        (c_uint8 * SM4_KEY_SIZE)(*key), (c_uint8 * SM4_BLOCK_SIZE)(*iv))
    _check(ret, "sm4_cfb_encrypt_init失败")
    return ctx

def sm4_cfb_encrypt_update(ctx, data):
    """更新SM4 CFB加密数据"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_cfb_encrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_cfb_encrypt_update失败")
    return out[:outlen.value]

def sm4_cfb_encrypt_finish(ctx):
    """完成SM4 CFB加密"""
    out = create_string_buffer(SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_cfb_encrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_cfb_encrypt_finish失败")
    return out[:outlen.value]

def sm4_cfb_decrypt_init(key, iv, sbytes=16):
    """初始化SM4 CFB解密上下文（key 为16字节原始密钥，iv 为16字节，sbytes 为1..16）"""
    _check_cfb_sbytes(sbytes)
    _check_exact_len(key, SM4_KEY_SIZE, "密钥")
    _check_exact_len(iv, SM4_BLOCK_SIZE, "IV")
    ctx = SM4_CFB_CTX()
    ret = gmssl.sm4_cfb_decrypt_init(
        byref(ctx), c_size_t(sbytes),
        (c_uint8 * SM4_KEY_SIZE)(*key), (c_uint8 * SM4_BLOCK_SIZE)(*iv))
    _check(ret, "sm4_cfb_decrypt_init失败")
    return ctx

def sm4_cfb_decrypt_update(ctx, data):
    """更新SM4 CFB解密数据"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_cfb_decrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_cfb_decrypt_update失败")
    return out[:outlen.value]

def sm4_cfb_decrypt_finish(ctx):
    """完成SM4 CFB解密"""
    out = create_string_buffer(SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_cfb_decrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_cfb_decrypt_finish失败")
    return out[:outlen.value]

# === CCM 模式 ===

def sm4_ccm_encrypt(key, iv, aad, plaintext, taglen=16):
    """SM4 CCM 加密（key 须由 sm4_set_encrypt_key 设置），返回 (密文, tag)。
    IV 长度 7..13 字节；taglen 为 4..16 的偶整数；
    明文长度须小于 2^(8*(15-len(iv))) 字节（IV 长度 8..13 时有此上限）。"""
    if len(iv) < 7 or len(iv) > 13:
        raise ValueError("CCM IV 长度必须在 7 到 13 之间")
    if (not isinstance(taglen, int) or isinstance(taglen, bool)
            or taglen < 4 or taglen > 16 or (taglen & 1)):
        raise ValueError("CCM tag 长度必须为 4 到 16 之间的偶整数")
    _check_ccm_data_len(len(iv), len(plaintext), "明文")
    out = create_string_buffer(len(plaintext))
    tag = create_string_buffer(taglen)
    ret = gmssl.sm4_ccm_encrypt(
        byref(key), iv, c_size_t(len(iv)), aad, c_size_t(len(aad)),
        plaintext, c_size_t(len(plaintext)), out, c_size_t(taglen), tag)
    _check(ret, "sm4_ccm_encrypt失败")
    return out.raw, tag.raw

def sm4_ccm_decrypt(key, iv, aad, ciphertext, tag):
    """SM4 CCM 解密（key 须由 sm4_set_encrypt_key 设置），验证 tag 并返回明文。
    IV 长度 7..13 字节；tag 长度 4..16 且为偶数；
    密文长度须小于 2^(8*(15-len(iv))) 字节（IV 长度 8..13 时有此上限）。"""
    if len(iv) < 7 or len(iv) > 13:
        raise ValueError("CCM IV 长度必须在 7 到 13 之间")
    if len(tag) < 4 or len(tag) > 16 or (len(tag) & 1):
        raise ValueError("CCM tag 长度必须为 4 到 16 之间的偶数")
    _check_ccm_data_len(len(iv), len(ciphertext), "密文")
    out = create_string_buffer(len(ciphertext))
    ret = gmssl.sm4_ccm_decrypt(
        byref(key), iv, c_size_t(len(iv)), aad, c_size_t(len(aad)),
        ciphertext, c_size_t(len(ciphertext)), tag, c_size_t(len(tag)), out)
    _check(ret, "sm4_ccm_decrypt失败")
    return out.raw

# === XTS 模式 ===

class SM4_XTS_CTX(Structure):
    """SM4 XTS 流式上下文（finish 或对象回收时释放内部缓冲区）"""
    _fields_ = [
        ("key1", SM4_KEY),
        ("key2", SM4_KEY),
        ("tweak", c_uint8 * 16),
        ("data_unit_size", c_size_t),
        ("block", c_void_p),
        ("block_nbytes", c_size_t),
    ]

    def close(self):
        """释放流式 XTS 内部 C 缓冲区（幂等；已调用 finish 后为空操作）"""
        if self.block:
            from . import _get_crt
            _get_crt().free(c_void_p(self.block))
            self.block = None

    def __del__(self):
        """对象回收时释放未 finish 的内部缓冲区，避免内存泄漏"""
        try:
            self.close()
        except Exception:
            pass

def sm4_xts_encrypt(key1, key2, tweak, data):
    """SM4 XTS 加密（key1/key2 均须由 sm4_set_encrypt_key 设置，data 长度>=16）"""
    _check_exact_len(tweak, 16, "tweak")
    if len(data) < 16:
        raise ValueError("XTS 数据长度必须>=16字节")
    out = create_string_buffer(len(data))
    ret = gmssl.sm4_xts_encrypt(byref(key1), byref(key2),
                                (c_uint8 * 16)(*tweak),
                                data, c_size_t(len(data)), out)
    _check(ret, "sm4_xts_encrypt失败")
    return out.raw

def sm4_xts_decrypt(key1, key2, tweak, data):
    """SM4 XTS 解密（key1 须由 sm4_set_decrypt_key 设置，key2 由 sm4_set_encrypt_key 设置）"""
    _check_exact_len(tweak, 16, "tweak")
    if len(data) < 16:
        raise ValueError("XTS 数据长度必须>=16字节")
    out = create_string_buffer(len(data))
    ret = gmssl.sm4_xts_decrypt(byref(key1), byref(key2),
                                (c_uint8 * 16)(*tweak),
                                data, c_size_t(len(data)), out)
    _check(ret, "sm4_xts_decrypt失败")
    return out.raw

def sm4_xts_encrypt_init(key32, iv, data_unit_size=512):
    """初始化 SM4 XTS 加密上下文。
    key32 为 32 字节 key1||key2，data_unit_size 为 >=16 的整数；
    流式输入总长度需为 data_unit_size 的整数倍。"""
    _check_exact_len(key32, 32, "XTS密钥")
    _check_exact_len(iv, 16, "IV")
    _check_int_range(data_unit_size, 16, None, "data_unit_size")
    ctx = SM4_XTS_CTX()
    ret = gmssl.sm4_xts_encrypt_init(
        byref(ctx), (c_uint8 * 32)(*key32),
        (c_uint8 * 16)(*iv), c_size_t(data_unit_size))
    _check(ret, "sm4_xts_encrypt_init失败")
    return ctx

def sm4_xts_encrypt_update(ctx, data):
    """更新 SM4 XTS 加密数据（输出缓冲区含 data_unit_size+16 余量）"""
    out = create_string_buffer(len(data) + ctx.data_unit_size + 16)
    outlen = c_size_t()
    ret = gmssl.sm4_xts_encrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_xts_encrypt_update失败")
    return out[:outlen.value]

def sm4_xts_encrypt_finish(ctx):
    """完成 SM4 XTS 加密（释放内部缓冲区）"""
    out = create_string_buffer(ctx.data_unit_size + 16)
    outlen = c_size_t()
    ret = gmssl.sm4_xts_encrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_xts_encrypt_finish失败")
    return out[:outlen.value]

def sm4_xts_decrypt_init(key32, iv, data_unit_size=512):
    """初始化 SM4 XTS 解密上下文。
    key32 为 32 字节 key1||key2，data_unit_size 为 >=16 的整数；
    流式输入总长度需为 data_unit_size 的整数倍。"""
    _check_exact_len(key32, 32, "XTS密钥")
    _check_exact_len(iv, 16, "IV")
    _check_int_range(data_unit_size, 16, None, "data_unit_size")
    ctx = SM4_XTS_CTX()
    ret = gmssl.sm4_xts_decrypt_init(
        byref(ctx), (c_uint8 * 32)(*key32),
        (c_uint8 * 16)(*iv), c_size_t(data_unit_size))
    _check(ret, "sm4_xts_decrypt_init失败")
    return ctx

def sm4_xts_decrypt_update(ctx, data):
    """更新 SM4 XTS 解密数据（输出缓冲区含 data_unit_size+16 余量）"""
    out = create_string_buffer(len(data) + ctx.data_unit_size + 16)
    outlen = c_size_t()
    ret = gmssl.sm4_xts_decrypt_update(byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_xts_decrypt_update失败")
    return out[:outlen.value]

def sm4_xts_decrypt_finish(ctx):
    """完成 SM4 XTS 解密（释放内部缓冲区）"""
    out = create_string_buffer(ctx.data_unit_size + 16)
    outlen = c_size_t()
    ret = gmssl.sm4_xts_decrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_xts_decrypt_finish失败")
    return out[:outlen.value]


# ============================================================
# SM4-CBC-MAC（sm4_cbc_mac.h）
# ============================================================
SM4_CBC_MAC_SIZE = SM4_BLOCK_SIZE

class SM4_CBC_MAC_CTX(Structure):
    """SM4-CBC-MAC 流式上下文"""
    _fields_ = [
        ("key", SM4_KEY),
        ("iv", c_uint8 * SM4_BLOCK_SIZE),
        ("ivlen", c_size_t),
    ]

def sm4_cbc_mac_init(key):
    """初始化 SM4-CBC-MAC，key 为 16 字节密钥，初始 IV 为全零"""
    _check_exact_len(key, SM4_KEY_SIZE, "密钥")
    ctx = SM4_CBC_MAC_CTX()
    ret = gmssl.sm4_cbc_mac_init(byref(ctx), (c_uint8 * SM4_KEY_SIZE)(*key))
    _check(ret, "sm4_cbc_mac_init失败")
    return ctx

def sm4_cbc_mac_update(ctx, data):
    """更新 SM4-CBC-MAC 数据（空数据为空操作）"""
    ret = gmssl.sm4_cbc_mac_update(byref(ctx), data, c_size_t(len(data)))
    _check(ret, "sm4_cbc_mac_update失败")

def sm4_cbc_mac_finish(ctx):
    """完成 SM4-CBC-MAC 并返回 16 字节 MAC；末尾不足一块时按零填充后加密"""
    mac = create_string_buffer(SM4_CBC_MAC_SIZE)
    ret = gmssl.sm4_cbc_mac_finish(byref(ctx), mac)
    _check(ret, "sm4_cbc_mac_finish失败")
    return mac.raw


# ============================================================
# SM4-CBC-SM3-HMAC（sm4_cbc_sm3_hmac.h）
# ============================================================
SM4_CBC_SM3_HMAC_KEY_SIZE = 48
SM4_CBC_SM3_HMAC_IV_SIZE = 16

class SM4_CBC_SM3_HMAC_CTX(Structure):
    """SM4-CBC-SM3-HMAC 组合模式上下文（key 前16字节用于 SM4，后32字节用于 HMAC）"""
    _fields_ = [
        ("enc_ctx", SM4_CBC_CTX),
        ("mac_ctx", SM3_HMAC_CTX),
        ("mac", c_uint8 * SM3_HMAC_SIZE),
        ("maclen", c_size_t),
    ]

def sm4_cbc_sm3_hmac_encrypt_init(key, iv, aad=b""):
    """初始化 SM4-CBC-SM3-HMAC 加密上下文（key 48 字节，iv 16 字节）"""
    _check_exact_len(key, SM4_CBC_SM3_HMAC_KEY_SIZE, "组合模式密钥")
    _check_exact_len(iv, SM4_CBC_SM3_HMAC_IV_SIZE, "IV")
    ctx = SM4_CBC_SM3_HMAC_CTX()
    ret = gmssl.sm4_cbc_sm3_hmac_encrypt_init(
        byref(ctx), (c_uint8 * SM4_CBC_SM3_HMAC_KEY_SIZE)(*key),
        (c_uint8 * SM4_CBC_SM3_HMAC_IV_SIZE)(*iv), aad, c_size_t(len(aad)))
    _check(ret, "sm4_cbc_sm3_hmac_encrypt_init失败")
    return ctx

def sm4_cbc_sm3_hmac_encrypt_update(ctx, data):
    """更新 SM4-CBC-SM3-HMAC 加密数据（输出缓冲区额外预留一块）"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_cbc_sm3_hmac_encrypt_update(
        byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_cbc_sm3_hmac_encrypt_update失败")
    return out[:outlen.value]

def sm4_cbc_sm3_hmac_encrypt_finish(ctx):
    """完成加密，返回 PKCS#7 填充后的末尾密文及 32 字节 HMAC 标签"""
    out = create_string_buffer(SM4_BLOCK_SIZE + SM3_HMAC_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_cbc_sm3_hmac_encrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_cbc_sm3_hmac_encrypt_finish失败")
    return out[:outlen.value]

def sm4_cbc_sm3_hmac_decrypt_init(key, iv, aad=b""):
    """初始化 SM4-CBC-SM3-HMAC 解密上下文（key 48 字节，iv 16 字节）"""
    _check_exact_len(key, SM4_CBC_SM3_HMAC_KEY_SIZE, "组合模式密钥")
    _check_exact_len(iv, SM4_CBC_SM3_HMAC_IV_SIZE, "IV")
    ctx = SM4_CBC_SM3_HMAC_CTX()
    ret = gmssl.sm4_cbc_sm3_hmac_decrypt_init(
        byref(ctx), (c_uint8 * SM4_CBC_SM3_HMAC_KEY_SIZE)(*key),
        (c_uint8 * SM4_CBC_SM3_HMAC_IV_SIZE)(*iv), aad, c_size_t(len(aad)))
    _check(ret, "sm4_cbc_sm3_hmac_decrypt_init失败")
    return ctx

def sm4_cbc_sm3_hmac_decrypt_update(ctx, data):
    """更新 SM4-CBC-SM3-HMAC 解密数据（输入流末尾保留32字节HMAC标签，可分段传入）"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_cbc_sm3_hmac_decrypt_update(
        byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_cbc_sm3_hmac_decrypt_update失败")
    return out[:outlen.value]

def sm4_cbc_sm3_hmac_decrypt_finish(ctx):
    """完成解密并校验 HMAC 标签、去除 PKCS#7 填充；标签不匹配抛出 NativeError"""
    out = create_string_buffer(SM4_BLOCK_SIZE + SM3_HMAC_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_cbc_sm3_hmac_decrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_cbc_sm3_hmac_decrypt_finish失败")
    return out[:outlen.value]


# ============================================================
# SM4-CTR-SM3-HMAC（sm4_ctr_sm3_hmac.h）
# ============================================================
SM4_CTR_SM3_HMAC_KEY_SIZE = 48
SM4_CTR_SM3_HMAC_IV_SIZE = 16

class SM4_CTR_SM3_HMAC_CTX(Structure):
    """SM4-CTR-SM3-HMAC 组合模式上下文（key 前16字节用于 SM4，后32字节用于 HMAC）"""
    _fields_ = [
        ("enc_ctx", SM4_CTR_CTX),
        ("mac_ctx", SM3_HMAC_CTX),
        ("mac", c_uint8 * SM3_HMAC_SIZE),
        ("maclen", c_size_t),
    ]

def sm4_ctr_sm3_hmac_encrypt_init(key, iv, aad=b""):
    """初始化 SM4-CTR-SM3-HMAC 加密上下文（key 48 字节，iv 16 字节）"""
    _check_exact_len(key, SM4_CTR_SM3_HMAC_KEY_SIZE, "组合模式密钥")
    _check_exact_len(iv, SM4_CTR_SM3_HMAC_IV_SIZE, "IV")
    ctx = SM4_CTR_SM3_HMAC_CTX()
    ret = gmssl.sm4_ctr_sm3_hmac_encrypt_init(
        byref(ctx), (c_uint8 * SM4_CTR_SM3_HMAC_KEY_SIZE)(*key),
        (c_uint8 * SM4_CTR_SM3_HMAC_IV_SIZE)(*iv), aad, c_size_t(len(aad)))
    _check(ret, "sm4_ctr_sm3_hmac_encrypt_init失败")
    return ctx

def sm4_ctr_sm3_hmac_encrypt_update(ctx, data):
    """更新 SM4-CTR-SM3-HMAC 加密数据"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ctr_sm3_hmac_encrypt_update(
        byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_ctr_sm3_hmac_encrypt_update失败")
    return out[:outlen.value]

def sm4_ctr_sm3_hmac_encrypt_finish(ctx):
    """完成加密，返回末尾密文（CTR 无填充）及 32 字节 HMAC 标签"""
    out = create_string_buffer(SM4_BLOCK_SIZE + SM3_HMAC_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ctr_sm3_hmac_encrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_ctr_sm3_hmac_encrypt_finish失败")
    return out[:outlen.value]

def sm4_ctr_sm3_hmac_decrypt_init(key, iv, aad=b""):
    """初始化 SM4-CTR-SM3-HMAC 解密上下文（key 48 字节，iv 16 字节）"""
    _check_exact_len(key, SM4_CTR_SM3_HMAC_KEY_SIZE, "组合模式密钥")
    _check_exact_len(iv, SM4_CTR_SM3_HMAC_IV_SIZE, "IV")
    ctx = SM4_CTR_SM3_HMAC_CTX()
    ret = gmssl.sm4_ctr_sm3_hmac_decrypt_init(
        byref(ctx), (c_uint8 * SM4_CTR_SM3_HMAC_KEY_SIZE)(*key),
        (c_uint8 * SM4_CTR_SM3_HMAC_IV_SIZE)(*iv), aad, c_size_t(len(aad)))
    _check(ret, "sm4_ctr_sm3_hmac_decrypt_init失败")
    return ctx

def sm4_ctr_sm3_hmac_decrypt_update(ctx, data):
    """更新 SM4-CTR-SM3-HMAC 解密数据（输入流末尾保留32字节HMAC标签，可分段传入）"""
    out = create_string_buffer(len(data) + SM4_BLOCK_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ctr_sm3_hmac_decrypt_update(
        byref(ctx), data, c_size_t(len(data)), out, byref(outlen))
    _check(ret, "sm4_ctr_sm3_hmac_decrypt_update失败")
    return out[:outlen.value]

def sm4_ctr_sm3_hmac_decrypt_finish(ctx):
    """完成解密并校验 HMAC 标签（CTR 无填充）；标签不匹配抛出 NativeError"""
    out = create_string_buffer(SM4_BLOCK_SIZE + SM3_HMAC_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm4_ctr_sm3_hmac_decrypt_finish(byref(ctx), out, byref(outlen))
    _check(ret, "sm4_ctr_sm3_hmac_decrypt_finish失败")
    return out[:outlen.value]
