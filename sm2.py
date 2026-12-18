# Copyright 2024-2026 The GmLLC Project.
# Licensed under the Apache License, Version 2.0 (see LICENSE).
#
# sm2.py - SM2 椭圆曲线公钥密码接口
# 封装 sm2.h 中的算法与编码接口（密钥生成、签名/验签、加密/解密、ECDH、
# DER/PEM/print 等）

from ctypes import *
from . import gmssl, _check, _check_consumed
from .sm2_z256 import SM2_Z256_POINT

# === SM3 CTX ===
SM3_DIGEST_SIZE = 32
SM3_BLOCK_SIZE = 64
SM3_STATE_WORDS = 8

class SM3_CTX(Structure):
    """SM3 上下文（内部使用，布局与 GmSSL 一致）"""
    _fields_ = [
        ("digest", c_uint32 * SM3_STATE_WORDS),
        ("nblocks", c_uint64),
        ("block", c_uint8 * SM3_BLOCK_SIZE),
        ("num", c_size_t),
    ]

# === 常量 ===
SM2_DEFAULT_ID = "1234567812345678"
SM2_DEFAULT_ID_LENGTH = 16
SM2_MAX_ID_BITS = 65535
SM2_MAX_ID_LENGTH = SM2_MAX_ID_BITS // 8  # 与 GmSSL 头文件一致：8191 字节
SM2_MAX_SIGNATURE_SIZE = 72
SM2_MIN_SIGNATURE_SIZE = 8
SM2_MIN_PLAINTEXT_SIZE = 1
SM2_MAX_PLAINTEXT_SIZE = 255
SM2_MIN_CIPHERTEXT_SIZE = 45
SM2_MAX_CIPHERTEXT_SIZE = 366
SM2_PUBLIC_KEY_SIZE = 64
SM2_PRIVATE_KEY_SIZE = 96
SM2_PRIVATE_KEY_DEFAULT_SIZE = 120
SM2_PRIVATE_KEY_BUF_SIZE = 512
SM2_SIGN_PRE_COMP_COUNT = 32
SM2_ENC_PRE_COMP_NUM = 8
SM2_FIXLEN_SIGNATURE_SIZES = (70, 71, 72)
SM2_FIXLEN_CIPHERTEXT_POINT_SIZES = (68, 69, 70)
SM2_POINT_TABLE_SIZE = 16

def _validate_fixlen_siglen(siglen):
    """校验 SM2 固定长度签名只接受 70/71/72 字节"""
    if (not isinstance(siglen, int) or isinstance(siglen, bool)
            or siglen not in SM2_FIXLEN_SIGNATURE_SIZES):
        raise ValueError("siglen必须为70、71或72")

def _validate_fixlen_point_size(point_size):
    """校验 SM2 定长密文点编码长度只接受 68/69/70 字节"""
    if (not isinstance(point_size, int) or isinstance(point_size, bool)
            or point_size not in SM2_FIXLEN_CIPHERTEXT_POINT_SIZES):
        raise ValueError("point_size必须为68、69或70")

def _validate_plaintext(plaintext, what="SM2明文"):
    """校验 SM2 明文长度在 1..255 字节之间（C 层同样拒绝空明文与超长明文）"""
    if len(plaintext) < SM2_MIN_PLAINTEXT_SIZE:
        raise ValueError(f"{what}不能为空")
    if len(plaintext) > SM2_MAX_PLAINTEXT_SIZE:
        raise ValueError(f"{what}不能超过{SM2_MAX_PLAINTEXT_SIZE}字节")

def _check_array_len(table, expected, what):
    """校验 ctypes 数组/预计算表长度，避免底层越界读取"""
    try:
        actual = len(table)
    except TypeError:
        raise TypeError(f"{what}必须为长度为{expected}的ctypes数组")
    if actual != expected:
        raise ValueError(f"{what}必须包含{expected}项，实际{actual}项")

def _encode_signer_id(signer_id):
    """将 signer_id 转为 bytes，并校验长度 1..SM2_MAX_ID_LENGTH 字节"""
    if isinstance(signer_id, str):
        data = signer_id.encode('utf-8')
    elif isinstance(signer_id, (bytes, bytearray, memoryview)):
        data = bytes(signer_id)
    else:
        raise TypeError("signer_id必须为 str 或 bytes-like")
    if len(data) == 0:
        raise ValueError("signer_id不能为空")
    if len(data) > SM2_MAX_ID_LENGTH:
        raise ValueError(f"signer_id长度不能超过{SM2_MAX_ID_LENGTH}字节")
    return data

def _encode_passwd(passwd):
    """将口令统一转换为 bytes（str 按 UTF-8 编码）"""
    if isinstance(passwd, str):
        return passwd.encode('utf-8')
    if isinstance(passwd, (bytes, bytearray, memoryview)):
        return bytes(passwd)
    raise TypeError("passwd必须为 str 或 bytes-like")

# === 密钥结构 ===

class SM2_KEY(Structure):
    """SM2 密钥对（私钥与公钥）"""
    _fields_ = [
        ("public_key", SM2_Z256_POINT),
        ("private_key", c_uint64 * 4),
    ]

class SM2_SIGNATURE(Structure):
    """SM2 签名结构（r/s 各32字节）"""
    _fields_ = [
        ("r", c_uint8 * 32),
        ("s", c_uint8 * 32),
    ]

class SM2_SIGN_PRE_COMP(Structure):
    """快速签名预计算项"""
    _fields_ = [
        ("k", c_uint64 * 4),
        ("x1_modn", c_uint64 * 4),
    ]

class SM2_POINT(Structure):
    """SM2 公钥点坐标（x/y 各32字节）"""
    _fields_ = [
        ("x", c_uint8 * 32),
        ("y", c_uint8 * 32),
    ]

class SM2_CIPHERTEXT(Structure):
    """SM2 密文结构（总计 352 字节）"""
    # GmSSL 3.2.0 sm2.h 布局（共 352 字节）：
    #   SM2_POINT point;               // 64 字节
    #   uint8_t hash[32];              // 32 字节
    #   uint8_t ciphertext_size;       // 1 字节（uint8，非 size_t）
    #   uint8_t ciphertext[255];       // 255 字节
    # 字段宽度与顺序必须与 C 定义一致，否则 ciphertext_size 与偏移会错位。
    _fields_ = [
        ("point", SM2_POINT),
        ("hash", c_uint8 * 32),
        ("ciphertext_size", c_uint8),
        ("ciphertext", c_uint8 * SM2_MAX_PLAINTEXT_SIZE),
    ]

class SM2_ENC_PRE_COMP(Structure):
    """加密预计算项"""
    _fields_ = [
        ("k", c_uint64 * 4),
        ("C1", SM2_POINT),
    ]

# === 密钥管理 ===

def sm2_key_generate():
    """生成SM2密钥对"""
    key = SM2_KEY()
    ret = gmssl.sm2_key_generate(byref(key))
    _check(ret, "sm2_key_generate失败")
    return key

def sm2_key_set_private_key(key, private_key):
    """设置SM2私钥。
    private_key 可为 32 字节大端序 bytes，或内部 sm2_z256_t（c_uint64*4）数组。"""
    if isinstance(private_key, (bytes, bytearray, memoryview)):
        raw = bytes(private_key)
        if len(raw) != 32:
            raise ValueError(f"私钥必须为32字节，实际{len(raw)}字节")
        from . import sm2_z256 as _sm2_z256
        limbs = _sm2_z256.sm2_z256_from_bytes(raw)
    elif isinstance(private_key, (list, tuple)):
        if len(private_key) != 4:
            raise ValueError("私钥数组长度必须为4")
        limbs = (c_uint64 * 4)(*private_key)
    elif isinstance(private_key, c_uint64 * 4):
        limbs = private_key
    else:
        raise TypeError(
            "private_key必须为32字节bytes、4项list/tuple或(c_uint64*4)数组")
    ret = gmssl.sm2_key_set_private_key(byref(key), limbs)
    _check(ret, "sm2_key_set_private_key失败")

def sm2_key_set_public_key(key, public_key):
    """设置SM2公钥（public_key 为 SM2_Z256_POINT，可传 SM2_KEY.public_key）"""
    ret = gmssl.sm2_key_set_public_key(byref(key), byref(public_key))
    _check(ret, "sm2_key_set_public_key失败")

def sm2_public_key_equ(key1, key2):
    """判断两公钥是否相等，返回 bool"""
    return gmssl.sm2_public_key_equ(byref(key1), byref(key2)) == 1

def sm2_public_key_digest(key):
    """计算公钥的SM3摘要"""
    dgst = (c_uint8 * 32)()
    ret = gmssl.sm2_public_key_digest(byref(key), dgst)
    _check(ret, "sm2_public_key_digest失败")
    return bytes(dgst)

def sm2_public_key_from_der(key, data):
    """从 DER 解码公钥，结果写入 key（原地修改），返回 None"""
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm2_public_key_from_der(byref(key), byref(in_ptr), byref(inlen))
    _check(ret, "sm2_public_key_from_der失败")
    _check_consumed(inlen, "sm2_public_key_from_der")

def sm2_private_key_from_der(key, data):
    """从 DER 解码私钥，结果写入 key（原地修改），返回 None"""
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm2_private_key_from_der(byref(key), byref(in_ptr), byref(inlen))
    _check(ret, "sm2_private_key_from_der失败")
    _check_consumed(inlen, "sm2_private_key_from_der")

def sm2_public_key_info_from_der(key, data):
    """从 DER 解码公钥信息，结果写入 key（原地修改），返回 None"""
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm2_public_key_info_from_der(byref(key), byref(in_ptr), byref(inlen))
    _check(ret, "sm2_public_key_info_from_der失败")
    _check_consumed(inlen, "sm2_public_key_info_from_der")

def sm2_private_key_info_from_der(key, data):
    """从 DER 解码私钥信息，结果写入 key（原地修改），返回 None"""
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    attrs = c_void_p()
    attrslen = c_size_t()
    ret = gmssl.sm2_private_key_info_from_der(byref(key), byref(attrs), byref(attrslen), byref(in_ptr), byref(inlen))
    _check(ret, "sm2_private_key_info_from_der失败")
    _check_consumed(inlen, "sm2_private_key_info_from_der")

def sm2_private_key_info_decrypt_from_der(key, passwd, data):
    """从 DER 解密私钥信息，结果写入 key（原地修改），返回 None
    passwd 支持 str（UTF-8）或 bytes-like。"""
    attrs = c_void_p()
    attrslen = c_size_t()
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    pw = _encode_passwd(passwd)
    ret = gmssl.sm2_private_key_info_decrypt_from_der(byref(key), byref(attrs), byref(attrslen), pw, byref(in_ptr), byref(inlen))
    _check(ret, "sm2_private_key_info_decrypt_from_der失败")
    _check_consumed(inlen, "sm2_private_key_info_decrypt_from_der")

# === 签名/验签 ===

def sm2_do_sign(key, dgst):
    """SM2底层签名: 返回(r, s)"""
    if len(dgst) != 32:
        raise ValueError("摘要必须为32字节")
    sig = SM2_SIGNATURE()
    ret = gmssl.sm2_do_sign(byref(key), (c_uint8 * 32)(*dgst), byref(sig))
    _check(ret, "sm2_do_sign失败")
    return bytes(sig.r), bytes(sig.s)

def sm2_do_verify(key, dgst, sig_r, sig_s):
    """SM2底层验签"""
    if len(dgst) != 32:
        raise ValueError("摘要必须为32字节")
    if len(sig_r) != 32 or len(sig_s) != 32:
        raise ValueError("签名 r/s 必须各为32字节")
    sig = SM2_SIGNATURE()
    sig.r = (c_uint8 * 32)(*sig_r)
    sig.s = (c_uint8 * 32)(*sig_s)
    return gmssl.sm2_do_verify(byref(key), (c_uint8 * 32)(*dgst), byref(sig)) == 1

def sm2_compute_z(pub_key, signer_id=SM2_DEFAULT_ID):
    """计算SM2签名中的ZA值。
    signer_id 支持 str（UTF-8）或 bytes-like，长度必须为 1..8191 字节。"""
    signer_id = _encode_signer_id(signer_id)
    z = create_string_buffer(32)
    ret = gmssl.sm2_compute_z(z, byref(pub_key), c_char_p(signer_id), c_size_t(len(signer_id)))
    _check(ret, "sm2_compute_z失败")
    return z.raw

def sm2_signature_from_der(data):
    """从 DER 解码签名"""
    sig = SM2_SIGNATURE()
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm2_signature_from_der(byref(sig), byref(in_ptr), byref(inlen))
    _check(ret, "sm2_signature_from_der失败")
    _check_consumed(inlen, "sm2_signature_from_der")
    return bytes(sig.r), bytes(sig.s)

def sm2_sign(key, dgst):
    """SM2签名: 返回DER编码签名"""
    if len(dgst) != 32:
        raise ValueError("摘要必须为32字节")
    sig = create_string_buffer(SM2_MAX_SIGNATURE_SIZE)
    siglen = c_size_t()
    ret = gmssl.sm2_sign(byref(key), (c_uint8 * 32)(*dgst), sig, byref(siglen))
    _check(ret, "sm2_sign失败")
    return sig[:siglen.value]

def sm2_verify(key, dgst, sig):
    """SM2验签"""
    if len(dgst) != 32:
        raise ValueError("摘要必须为32字节")
    return gmssl.sm2_verify(byref(key), (c_uint8 * 32)(*dgst), sig, c_size_t(len(sig))) == 1

def sm2_sign_fixlen(key, dgst, siglen):
    """SM2固定长度签名（siglen只允许70、71或72字节）"""
    if len(dgst) != 32:
        raise ValueError("摘要必须为32字节")
    _validate_fixlen_siglen(siglen)
    sig = create_string_buffer(siglen)
    ret = gmssl.sm2_sign_fixlen(byref(key), (c_uint8 * 32)(*dgst), c_size_t(siglen), sig)
    _check(ret, "sm2_sign_fixlen失败")
    return sig.raw

# -- 快速签名 --
def sm2_fast_sign_compute_key(key):
    """计算快速签名所需的私钥变换"""
    fast_private = (c_uint64 * 4)()
    ret = gmssl.sm2_fast_sign_compute_key(byref(key), fast_private)
    _check(ret, "sm2_fast_sign_compute_key失败")
    return fast_private

def sm2_fast_sign_pre_compute():
    """预计算快速签名参数"""
    pre_comp = (SM2_SIGN_PRE_COMP * SM2_SIGN_PRE_COMP_COUNT)()
    ret = gmssl.sm2_fast_sign_pre_compute(pre_comp)
    _check(ret, "sm2_fast_sign_pre_compute失败")
    return pre_comp

def sm2_fast_sign(fast_private, pre_comp, dgst):
    """快速签名（fast_private 为4项uint64数组，pre_comp 须为32项预计算表）"""
    if len(dgst) != 32:
        raise ValueError("摘要必须为32字节")
    _check_array_len(fast_private, 4, "fast_private")
    _check_array_len(pre_comp, SM2_SIGN_PRE_COMP_COUNT, "pre_comp")
    sig = SM2_SIGNATURE()
    ret = gmssl.sm2_fast_sign(fast_private, pre_comp, (c_uint8 * 32)(*dgst), byref(sig))
    _check(ret, "sm2_fast_sign失败")
    return bytes(sig.r), bytes(sig.s)

def sm2_fast_verify(point_table, dgst, sig_r, sig_s):
    """快速验签（point_table 须为16项公钥点预计算表）"""
    if len(dgst) != 32:
        raise ValueError("摘要必须为32字节")
    if len(sig_r) != 32 or len(sig_s) != 32:
        raise ValueError("签名 r/s 必须各为32字节")
    _check_array_len(point_table, SM2_POINT_TABLE_SIZE, "point_table")
    sig = SM2_SIGNATURE()
    sig.r = (c_uint8 * 32)(*sig_r)
    sig.s = (c_uint8 * 32)(*sig_s)
    return gmssl.sm2_fast_verify(point_table, (c_uint8 * 32)(*dgst), byref(sig)) == 1

# -- 流式签名/验签 --
class SM2_SIGN_CTX(Structure):
    """SM2 流式签名上下文"""
    _fields_ = [
        ("sm3_ctx", SM3_CTX),
        ("saved_sm3_ctx", SM3_CTX),
        ("key", SM2_KEY),
        ("fast_sign_private", c_uint64 * 4),
        ("pre_comp", SM2_SIGN_PRE_COMP * SM2_SIGN_PRE_COMP_COUNT),
        ("num_pre_comp", c_uint),
        ("public_point_table", SM2_Z256_POINT * 16),
    ]

class SM2_VERIFY_CTX(Structure):
    """SM2 流式验签上下文"""
    _fields_ = [
        ("sm3_ctx", SM3_CTX),
        ("saved_sm3_ctx", SM3_CTX),
        ("key", SM2_KEY),
        ("public_point_table", SM2_Z256_POINT * 16),
    ]

def sm2_sign_init(key, signer_id=SM2_DEFAULT_ID):
    """初始化签名上下文（signer_id 支持 str 或 bytes-like，长度 1..8191 字节）"""
    ctx = SM2_SIGN_CTX()
    signer_id = _encode_signer_id(signer_id)
    ret = gmssl.sm2_sign_init(byref(ctx), byref(key), c_char_p(signer_id), c_size_t(len(signer_id)))
    _check(ret, "sm2_sign_init失败")
    return ctx

def sm2_sign_update(ctx, data):
    """更新签名数据"""
    ret = gmssl.sm2_sign_update(byref(ctx), data, c_size_t(len(data)))
    _check(ret, "sm2_sign_update失败")

def sm2_sign_finish(ctx):
    """完成签名，返回DER编码签名"""
    sig = create_string_buffer(SM2_MAX_SIGNATURE_SIZE)
    siglen = c_size_t()
    ret = gmssl.sm2_sign_finish(byref(ctx), sig, byref(siglen))
    _check(ret, "sm2_sign_finish失败")
    return sig[:siglen.value]

def sm2_sign_reset(ctx):
    """重置签名上下文"""
    ret = gmssl.sm2_sign_reset(byref(ctx))
    _check(ret, "sm2_sign_reset失败")

def sm2_sign_finish_fixlen(ctx, siglen):
    """完成签名（固定长度，siglen只允许70、71或72字节）"""
    _validate_fixlen_siglen(siglen)
    sig = create_string_buffer(siglen)
    ret = gmssl.sm2_sign_finish_fixlen(byref(ctx), c_size_t(siglen), sig)
    _check(ret, "sm2_sign_finish_fixlen失败")
    return sig.raw

def sm2_verify_init(key, signer_id=SM2_DEFAULT_ID):
    """初始化验签上下文（signer_id 支持 str 或 bytes-like，长度 1..8191 字节）"""
    ctx = SM2_VERIFY_CTX()
    signer_id = _encode_signer_id(signer_id)
    ret = gmssl.sm2_verify_init(byref(ctx), byref(key), c_char_p(signer_id), c_size_t(len(signer_id)))
    _check(ret, "sm2_verify_init失败")
    return ctx

def sm2_verify_update(ctx, data):
    """更新验签数据"""
    ret = gmssl.sm2_verify_update(byref(ctx), data, c_size_t(len(data)))
    _check(ret, "sm2_verify_update失败")

def sm2_verify_finish(ctx, sig):
    """完成验签"""
    return gmssl.sm2_verify_finish(byref(ctx), sig, c_size_t(len(sig))) == 1

def sm2_verify_reset(ctx):
    """重置验签上下文"""
    ret = gmssl.sm2_verify_reset(byref(ctx))
    _check(ret, "sm2_verify_reset失败")

# === 加密/解密 ===

def sm2_kdf(data, outlen):
    """SM2 KDF密钥派生函数（outlen 必须为非负整数，允许为 0）"""
    if not isinstance(outlen, int) or isinstance(outlen, bool) or outlen < 0:
        raise ValueError("outlen必须为非负整数")
    out = create_string_buffer(outlen)
    ret = gmssl.sm2_kdf(data, c_size_t(len(data)), c_size_t(outlen), out)
    _check(ret, "sm2_kdf失败")
    return out.raw

def sm2_do_encrypt(key, plaintext):
    """SM2底层加密: 返回SM2_CIPHERTEXT结构（明文长度 1..255 字节）"""
    _validate_plaintext(plaintext)
    ct = SM2_CIPHERTEXT()
    ret = gmssl.sm2_do_encrypt(byref(key), plaintext, c_size_t(len(plaintext)), byref(ct))
    _check(ret, "sm2_do_encrypt失败")
    return ct

def sm2_do_decrypt(key, ct):
    """SM2底层解密"""
    out = create_string_buffer(SM2_MAX_PLAINTEXT_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm2_do_decrypt(byref(key), byref(ct), out, byref(outlen))
    _check(ret, "sm2_do_decrypt失败")
    return out[:outlen.value]

def sm2_ciphertext_from_der(data):
    """从 DER 解码密文"""
    ct = SM2_CIPHERTEXT()
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm2_ciphertext_from_der(byref(ct), byref(in_ptr), byref(inlen))
    _check(ret, "sm2_ciphertext_from_der失败")
    _check_consumed(inlen, "sm2_ciphertext_from_der")
    return ct

def sm2_encrypt(key, plaintext):
    """SM2加密: 返回DER编码密文（明文长度 1..255 字节）"""
    _validate_plaintext(plaintext)
    out = create_string_buffer(SM2_MAX_CIPHERTEXT_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm2_encrypt(byref(key), plaintext, c_size_t(len(plaintext)), out, byref(outlen))
    _check(ret, "sm2_encrypt失败")
    return out[:outlen.value]

def sm2_decrypt(key, ciphertext):
    """SM2解密: 输入DER编码密文"""
    out = create_string_buffer(SM2_MAX_PLAINTEXT_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm2_decrypt(byref(key), ciphertext, c_size_t(len(ciphertext)), out, byref(outlen))
    _check(ret, "sm2_decrypt失败")
    return out[:outlen.value]

def sm2_do_encrypt_fixlen(key, plaintext, point_size):
    """SM2定长加密（point_size只允许68、69或70字节；明文长度 1..255 字节）"""
    _validate_fixlen_point_size(point_size)
    _validate_plaintext(plaintext)
    ct = SM2_CIPHERTEXT()
    ret = gmssl.sm2_do_encrypt_fixlen(byref(key), plaintext, c_size_t(len(plaintext)), c_int(point_size), byref(ct))
    _check(ret, "sm2_do_encrypt_fixlen失败")
    return ct

def sm2_encrypt_fixlen(key, plaintext, point_size):
    """SM2定长加密: 返回DER编码密文（point_size只允许68、69或70字节；明文长度 1..255 字节）"""
    _validate_fixlen_point_size(point_size)
    _validate_plaintext(plaintext)
    out = create_string_buffer(SM2_MAX_CIPHERTEXT_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm2_encrypt_fixlen(byref(key), plaintext, c_size_t(len(plaintext)), c_int(point_size), out, byref(outlen))
    _check(ret, "sm2_encrypt_fixlen失败")
    return out[:outlen.value]

# -- 预计算加密 --
def sm2_encrypt_pre_compute():
    """预计算加密参数"""
    pre_comp = (SM2_ENC_PRE_COMP * SM2_ENC_PRE_COMP_NUM)()
    ret = gmssl.sm2_encrypt_pre_compute(pre_comp)
    _check(ret, "sm2_encrypt_pre_compute失败")
    return pre_comp

def sm2_do_encrypt_ex(key, pre_comp, plaintext):
    """使用预计算参数的加密（pre_comp 须为8项预计算表；明文长度 1..255 字节）"""
    _validate_plaintext(plaintext)
    _check_array_len(pre_comp, SM2_ENC_PRE_COMP_NUM, "pre_comp")
    ct = SM2_CIPHERTEXT()
    ret = gmssl.sm2_do_encrypt_ex(byref(key), pre_comp, plaintext, c_size_t(len(plaintext)), byref(ct))
    _check(ret, "sm2_do_encrypt_ex失败")
    return ct

# -- 流式加密 --
class SM2_ENC_CTX(Structure):
    """SM2 流式加密上下文"""
    _fields_ = [
        ("pre_comp", SM2_ENC_PRE_COMP * SM2_ENC_PRE_COMP_NUM),
        ("pre_comp_num", c_size_t),
        ("buf", c_uint8 * SM2_MAX_PLAINTEXT_SIZE),
        ("buf_size", c_size_t),
    ]

class SM2_DEC_CTX(Structure):
    """SM2 流式解密上下文"""
    _fields_ = [
        ("buf", c_uint8 * SM2_MAX_CIPHERTEXT_SIZE),
        ("buf_size", c_size_t),
    ]

def sm2_encrypt_init():
    """初始化加密上下文"""
    ctx = SM2_ENC_CTX()
    ret = gmssl.sm2_encrypt_init(byref(ctx))
    _check(ret, "sm2_encrypt_init失败")
    return ctx

def sm2_encrypt_update(ctx, data):
    """更新流式加密明文数据（明文总长度须为1..255字节）"""
    ret = gmssl.sm2_encrypt_update(byref(ctx), data, c_size_t(len(data)))
    _check(ret, "sm2_encrypt_update失败")

def sm2_encrypt_finish(ctx, public_key):
    """完成流式加密，返回DER编码密文；public_key 为包含公钥的 SM2_KEY"""
    out = create_string_buffer(SM2_MAX_CIPHERTEXT_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm2_encrypt_finish(byref(ctx), byref(public_key), out, byref(outlen))
    _check(ret, "sm2_encrypt_finish失败")
    return out[:outlen.value]

def sm2_encrypt_reset(ctx):
    """重置加密上下文"""
    ret = gmssl.sm2_encrypt_reset(byref(ctx))
    _check(ret, "sm2_encrypt_reset失败")

def sm2_decrypt_init():
    """初始化解密上下文"""
    ctx = SM2_DEC_CTX()
    ret = gmssl.sm2_decrypt_init(byref(ctx))
    _check(ret, "sm2_decrypt_init失败")
    return ctx

def sm2_decrypt_update(ctx, data):
    """更新流式解密密文数据（密文总长度不得超过SM2_MAX_CIPHERTEXT_SIZE）"""
    ret = gmssl.sm2_decrypt_update(byref(ctx), data, c_size_t(len(data)))
    _check(ret, "sm2_decrypt_update失败")

def sm2_decrypt_finish(ctx, key):
    """完成流式解密，返回明文；key 为包含私钥的 SM2_KEY"""
    out = create_string_buffer(SM2_MAX_PLAINTEXT_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm2_decrypt_finish(byref(ctx), byref(key), out, byref(outlen))
    _check(ret, "sm2_decrypt_finish失败")
    return out[:outlen.value]

def sm2_decrypt_reset(ctx):
    """重置解密上下文"""
    ret = gmssl.sm2_decrypt_reset(byref(ctx))
    _check(ret, "sm2_decrypt_reset失败")

# === ECDH 密钥交换 ===

def sm2_do_ecdh(key, peer_key):
    """SM2 ECDH: 计算共享密钥，返回32字节"""
    out = (c_uint8 * 32)()
    ret = gmssl.sm2_do_ecdh(byref(key), byref(peer_key), out)
    _check(ret, "sm2_do_ecdh失败")
    return bytes(out)

def sm2_ecdh(key, uncompressed_point):
    """SM2 ECDH: 使用非压缩公钥点计算共享密钥"""
    if len(uncompressed_point) != 65:
        raise ValueError(f"需要65字节非压缩点，实际{len(uncompressed_point)}字节")
    out = (c_uint8 * 32)()
    ret = gmssl.sm2_ecdh(byref(key), (c_uint8 * 65)(*uncompressed_point), out)
    _check(ret, "sm2_ecdh失败")
    return bytes(out)

# === DER / PEM / 打印 扩展接口 ===

def _sm2_to_der(func, *args, bufsize=1024, what="sm2_to_der"):
    """GmSSL 的 *_to_der 系列函数由调用方提供输出缓冲区"""
    buf = (c_uint8 * bufsize)()
    out_ptr = c_void_p(addressof(buf))
    outlen = c_size_t()
    ret = func(*(args + (byref(out_ptr), byref(outlen))))
    _check(ret, what + "失败")
    return bytes(buf[:outlen.value])

def sm2_public_key_to_der(key):
    """将SM2公钥编码为DER"""
    return _sm2_to_der(gmssl.sm2_public_key_to_der, byref(key),
                       bufsize=128, what="sm2_public_key_to_der")

def sm2_private_key_to_der(key):
    """将SM2私钥编码为DER"""
    return _sm2_to_der(gmssl.sm2_private_key_to_der, byref(key),
                       bufsize=SM2_PRIVATE_KEY_BUF_SIZE, what="sm2_private_key_to_der")

def sm2_public_key_info_to_der(key):
    """将SM2 SubjectPublicKeyInfo 编码为DER"""
    return _sm2_to_der(gmssl.sm2_public_key_info_to_der, byref(key),
                       bufsize=512, what="sm2_public_key_info_to_der")

def sm2_private_key_info_to_der(key):
    """将SM2 PrivateKeyInfo 编码为DER"""
    return _sm2_to_der(gmssl.sm2_private_key_info_to_der, byref(key),
                       bufsize=SM2_PRIVATE_KEY_BUF_SIZE, what="sm2_private_key_info_to_der")

def sm2_private_key_info_encrypt_to_der(key, passwd):
    """将SM2私钥信息加密后编码为DER（passwd 支持 str 或 bytes-like）"""
    pw = _encode_passwd(passwd)
    return _sm2_to_der(gmssl.sm2_private_key_info_encrypt_to_der, byref(key), c_char_p(pw),
                       bufsize=SM2_PRIVATE_KEY_BUF_SIZE, what="sm2_private_key_info_encrypt_to_der")

def sm2_public_key_algor_to_der():
    """将SM2公钥算法标识编码为DER"""
    buf = (c_uint8 * 64)()
    out_ptr = c_void_p(addressof(buf))
    outlen = c_size_t()
    ret = gmssl.sm2_public_key_algor_to_der(byref(out_ptr), byref(outlen))
    _check(ret, "sm2_public_key_algor_to_der失败")
    return bytes(buf[:outlen.value])

def sm2_public_key_algor_from_der(data):
    """校验SM2公钥算法标识DER"""
    data = bytes(data)
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm2_public_key_algor_from_der(byref(in_ptr), byref(inlen))
    _check(ret, "sm2_public_key_algor_from_der失败")
    _check_consumed(inlen, "sm2_public_key_algor_from_der")

def sm2_signature_to_der(sig_r, sig_s=None):
    """将(r, s)编码为DER签名；可传 (r, s) 元组或两个32字节参数"""
    if sig_s is None:
        sig_r, sig_s = sig_r
    if len(sig_r) != 32 or len(sig_s) != 32:
        raise ValueError("签名 r/s 必须各为32字节")
    sig = SM2_SIGNATURE()
    sig.r = (c_uint8 * 32)(*sig_r)
    sig.s = (c_uint8 * 32)(*sig_s)
    return _sm2_to_der(gmssl.sm2_signature_to_der, byref(sig),
                       bufsize=128, what="sm2_signature_to_der")

def sm2_ciphertext_to_der(ct):
    """将SM2_CIPHERTEXT 编码为DER"""
    return _sm2_to_der(gmssl.sm2_ciphertext_to_der, byref(ct),
                       bufsize=512, what="sm2_ciphertext_to_der")

# -- PEM --

def sm2_public_key_info_to_pem(key):
    """导出SM2公钥 SubjectPublicKeyInfo PEM"""
    from . import _pem_export
    return _pem_export(gmssl.sm2_public_key_info_to_pem, byref(key))

def sm2_public_key_info_from_pem(data):
    """从PEM导入SM2公钥，返回SM2_KEY"""
    from . import _pem_import
    key = SM2_KEY()
    ret = _pem_import(gmssl.sm2_public_key_info_from_pem, data, byref(key))
    _check(ret, "sm2_public_key_info_from_pem失败")
    return key

def sm2_private_key_to_pem(key):
    """导出SM2私钥 PEM"""
    from . import _pem_export
    return _pem_export(gmssl.sm2_private_key_to_pem, byref(key))

def sm2_private_key_from_pem(data):
    """从PEM导入SM2私钥，返回SM2_KEY"""
    from . import _pem_import
    key = SM2_KEY()
    ret = _pem_import(gmssl.sm2_private_key_from_pem, data, byref(key))
    _check(ret, "sm2_private_key_from_pem失败")
    return key

def sm2_private_key_info_to_pem(key):
    """导出SM2 PrivateKeyInfo PEM"""
    from . import _pem_export
    return _pem_export(gmssl.sm2_private_key_info_to_pem, byref(key))

def sm2_private_key_info_from_pem(data):
    """从PEM导入SM2 PrivateKeyInfo，返回SM2_KEY"""
    from . import _pem_import
    key = SM2_KEY()
    ret = _pem_import(gmssl.sm2_private_key_info_from_pem, data, byref(key))
    _check(ret, "sm2_private_key_info_from_pem失败")
    return key

def sm2_private_key_info_encrypt_to_pem(key, passwd):
    """导出加密的SM2私钥信息 PEM"""
    from . import _pem_export
    pw = _encode_passwd(passwd)
    return _pem_export(gmssl.sm2_private_key_info_encrypt_to_pem, byref(key), c_char_p(pw))

def sm2_private_key_info_decrypt_from_pem(passwd, data):
    """从加密PEM导入SM2私钥，返回SM2_KEY"""
    from . import _pem_import
    key = SM2_KEY()
    pw = _encode_passwd(passwd)
    ret = _pem_import(gmssl.sm2_private_key_info_decrypt_from_pem, data, byref(key), c_char_p(pw))
    _check(ret, "sm2_private_key_info_decrypt_from_pem失败")
    return key

# -- print --

def _sm2_print(func, *args, what="sm2_print"):
    """调用 FILE* 打印接口并返回输出文本"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(func, *args)

def _strip_der_sequence(data):
    """GmSSL 的 ec_private_key_print/private_key_info_print 接收 SEQUENCE 的内容部分"""
    data = bytes(data)
    if len(data) < 2 or data[0] != 0x30:
        return data
    b = data[1]
    if b < 0x80:
        return data[2:2 + b]
    n = b & 0x7f
    if len(data) < 2 + n:
        return data
    length = int.from_bytes(data[2:2 + n], "big")
    return data[2 + n:2 + n + length]

def sm2_key_print(key, fmt=16, ind=0, label="key"):
    """返回SM2密钥的可读文本表示"""
    return _sm2_print(gmssl.sm2_key_print, c_int(fmt), c_int(ind),
                      label.encode('utf-8'), byref(key), what="sm2_key_print")

def sm2_public_key_print(key, fmt=16, ind=0, label="publicKey"):
    """返回SM2公钥可读文本（key 为 SM2_KEY）"""
    return _sm2_print(gmssl.sm2_public_key_print, c_int(fmt), c_int(ind),
                      label.encode('utf-8'), byref(key))

def sm2_private_key_print(data, fmt=16, ind=0, label="privateKey"):
    """返回 ECPrivateKey DER 字节的可读文本"""
    data = _strip_der_sequence(data)
    return _sm2_print(gmssl.sm2_private_key_print, c_int(fmt), c_int(ind),
                      label.encode('utf-8'), data, c_size_t(len(data)))

def sm2_private_key_info_print(data, fmt=16, ind=0, label="privateKeyInfo"):
    """返回 PrivateKeyInfo DER 字节的可读文本"""
    data = _strip_der_sequence(data)
    return _sm2_print(gmssl.sm2_private_key_info_print, c_int(fmt), c_int(ind),
                      label.encode('utf-8'), data, c_size_t(len(data)))

def sm2_signature_print(sig, fmt=16, ind=0, label="signature"):
    """返回 DER 签名的可读文本"""
    sig = bytes(sig)
    return _sm2_print(gmssl.sm2_signature_print, c_int(fmt), c_int(ind),
                      label.encode('utf-8'), sig, c_size_t(len(sig)))

def sm2_ciphertext_print(ciphertext, fmt=16, ind=0, label="ciphertext"):
    """返回 DER 密文的可读文本"""
    ciphertext = bytes(ciphertext)
    return _sm2_print(gmssl.sm2_ciphertext_print, c_int(fmt), c_int(ind),
                      label.encode('utf-8'), ciphertext, c_size_t(len(ciphertext)))
