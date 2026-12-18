# Copyright 2024-2026 The GmLLC Project.
# Licensed under the Apache License, Version 2.0 (see LICENSE).
#
# sm9.py - SM9 标识密码接口
# 封装 sm9.h 中的算法与编码接口（签名/验签、加密/解密、KEM、密钥交换、
# DER/PEM/bytes 序列化、OID/算法标识与 print 接口）

from ctypes import *
from . import gmssl, libc, _check, _check_consumed
from .sm9_z256 import Sm9Point, Sm9TwistPoint

# === SM3 CTX（内部使用） ===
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

# === SM9 常量 ===
SM9_HID_SIGN = 0x01
SM9_HID_EXCH = 0x02
SM9_HID_ENC = 0x03
SM9_HASH1_PREFIX = 0x01
SM9_HASH2_PREFIX = 0x02
# GmSSL 3.2.0 sm9.h 将 SM9_MAX_ID_SIZE 定义为未定义的 SM2_MAX_ID_SIZE；
# 按其意图对齐 SM2 最大 ID 长度（SM2_MAX_ID_BITS/8 = 8191 字节）。
SM9_MAX_ID_SIZE = 8191
SM9_MAX_PLAINTEXT_SIZE = 255
SM9_MAX_CIPHERTEXT_SIZE = 367
SM9_SIGNATURE_SIZE = 104
SM9_SIGN_MASTER_KEY_MAX_SIZE = 171
SM9_SIGN_MASTER_PUBLIC_KEY_BYTES = 129
SM9_SIGN_MASTER_PUBLIC_KEY_SIZE = 136
SM9_SIGN_KEY_SIZE = 204
SM9_ENC_MASTER_KEY_MAX_SIZE = 105
SM9_ENC_MASTER_PUBLIC_KEY_BYTES = 65
SM9_ENC_MASTER_PUBLIC_KEY_SIZE = 70
SM9_ENC_KEY_SIZE = 204
SM9_MAX_PRIVATE_KEY_SIZE = 204
SM9_MAX_PRIVATE_KEY_INFO_SIZE = 512
SM9_MAX_ENCED_PRIVATE_KEY_INFO_SIZE = 1024

# === z256_hash1 ===
def _sm9_identity(identity):
    """将 SM9 身份标识统一转为非空 bytes（str 按 UTF-8 编码）"""
    if isinstance(identity, str):
        data = identity.encode('utf-8')
    elif isinstance(identity, (bytes, bytearray, memoryview)):
        data = bytes(identity)
    else:
        raise TypeError("identity必须为 str 或 bytes-like")
    if len(data) == 0:
        raise ValueError("identity不能为空")
    if len(data) > SM9_MAX_ID_SIZE:
        raise ValueError(f"identity长度不能超过{SM9_MAX_ID_SIZE}字节")
    return data

def sm9_z256_hash1(identity, hid):
    """SM9密码杂凑函数H1: 计算h1 = H1(ID||hid, N)
    identity 支持 str（UTF-8）或 bytes-like（长度 1..8191 字节）；hid 必须为 0..255 的整数。"""
    if (not isinstance(hid, int) or isinstance(hid, bool)
            or not (0 <= hid <= 255)):
        raise ValueError("hid必须为0到255之间的整数")
    identity = _sm9_identity(identity)
    h1 = (c_uint64 * 4)()
    ret = gmssl.sm9_z256_hash1(h1, c_char_p(identity), c_size_t(len(identity)), c_uint8(hid))
    _check(ret, "sm9_z256_hash1失败")
    return h1

# === OID 相关 ===
def sm9_oid_name(oid):
    """获取SM9 OID名称，无效OID返回None"""
    result = gmssl.sm9_oid_name(c_int(oid))
    return result.decode('ascii') if result else None

def sm9_oid_from_name(name):
    """从名称获取SM9 OID"""
    return gmssl.sm9_oid_from_name(name.encode('ascii'))

# ========== SM9 签名 ==========

class SM9_SIGN_MASTER_KEY(Structure):
    """SM9 签名主密钥对"""
    _fields_ = [
        ("Ppubs", Sm9TwistPoint),
        ("ks", c_uint64 * 4),
    ]

class SM9_SIGN_KEY(Structure):
    """SM9 用户签名私钥"""
    _fields_ = [
        ("Ppubs", Sm9TwistPoint),
        ("ds", Sm9Point),
    ]

class SM9_SIGNATURE(Structure):
    """SM9 签名结构（h 与 S）"""
    _fields_ = [
        ("h", c_uint64 * 4),
        ("S", Sm9Point),
    ]

class SM9_SIGN_CTX(Structure):
    """SM9 流式签名/验签上下文"""
    _fields_ = [
        ("sm3_ctx", SM3_CTX),
    ]

# -- 签名主密钥 --
def sm9_sign_master_key_generate(master_key=None):
    """生成SM9签名主密钥对"""
    if master_key is None:
        master_key = SM9_SIGN_MASTER_KEY()
    ret = gmssl.sm9_sign_master_key_generate(byref(master_key))
    _check(ret, "sm9_sign_master_key_generate失败")
    return master_key

def sm9_sign_master_key_extract_key(master, identity):
    """从签名主密钥提取用户签名私钥"""
    identity = _sm9_identity(identity)
    key = SM9_SIGN_KEY()
    ret = gmssl.sm9_sign_master_key_extract_key(
        byref(master), c_char_p(identity), c_size_t(len(identity)), byref(key))
    _check(ret, "sm9_sign_master_key_extract_key失败")
    return key

def sm9_sign_master_key_from_der(data):
    """从 DER 解码签名主密钥"""
    master = SM9_SIGN_MASTER_KEY()
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_sign_master_key_from_der(byref(master), byref(in_ptr), byref(inlen))
    _check(ret, "sm9_sign_master_key_from_der失败")
    _check_consumed(inlen, "sm9_sign_master_key_from_der")
    return master

def sm9_sign_master_public_key_from_der(master, data):
    """从 DER 解码签名主公钥，结果写入 master（原地修改），返回 None"""
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_sign_master_public_key_from_der(byref(master), byref(in_ptr), byref(inlen))
    _check(ret, "sm9_sign_master_public_key_from_der失败")
    _check_consumed(inlen, "sm9_sign_master_public_key_from_der")

# -- 签名密钥 --
def sm9_sign_key_from_der(data):
    """从 DER 解码签名密钥"""
    key = SM9_SIGN_KEY()
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_sign_key_from_der(byref(key), byref(in_ptr), byref(inlen))
    _check(ret, "sm9_sign_key_from_der失败")
    _check_consumed(inlen, "sm9_sign_key_from_der")
    return key

# -- 签名/验签 底层 --
def sm9_do_sign(key, sm3_ctx):
    """SM9底层签名。
    sm3_ctx 必须已经依次 update 了 SM9_HASH2_PREFIX(0x02) 和消息，且尚未 finish
    （与 sm9_sign_init() + sm9_sign_update() 得到的上下文等价；
    sm9_do_sign 内部会复制上下文并自行 finish）。"""
    sig = SM9_SIGNATURE()
    ret = gmssl.sm9_do_sign(byref(key), byref(sm3_ctx), byref(sig))
    _check(ret, "sm9_do_sign失败")
    return sig

def sm9_do_verify(mpk, identity, sm3_ctx, sig):
    """SM9底层验签。
    sm3_ctx 必须已经依次 update 了 SM9_HASH2_PREFIX(0x02) 和消息，且尚未 finish。"""
    identity = _sm9_identity(identity)
    ret = gmssl.sm9_do_verify(
        byref(mpk), c_char_p(identity), c_size_t(len(identity)),
        byref(sm3_ctx), byref(sig))
    return ret == 1

def sm9_signature_from_der(data):
    """从 DER 解码签名"""
    sig = SM9_SIGNATURE()
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_signature_from_der(byref(sig), byref(in_ptr), byref(inlen))
    _check(ret, "sm9_signature_from_der失败")
    _check_consumed(inlen, "sm9_signature_from_der")
    return sig

def sm9_signature_to_der(sig):
    """将签名编码为 DER（调用方提供缓冲区，GmSSL 不分配内存）"""
    buf = (c_uint8 * 128)()
    out_ptr = c_void_p(addressof(buf))
    outlen = c_size_t()
    ret = gmssl.sm9_signature_to_der(byref(sig), byref(out_ptr), byref(outlen))
    _check(ret, "sm9_signature_to_der失败")
    return bytes(buf[:outlen.value])

# -- 签名/验签 流式接口 --
def sm9_sign_init():
    """初始化SM9签名上下文"""
    ctx = SM9_SIGN_CTX()
    ret = gmssl.sm9_sign_init(byref(ctx))
    _check(ret, "sm9_sign_init失败")
    return ctx

def sm9_sign_update(ctx, data):
    """更新SM9签名数据"""
    ret = gmssl.sm9_sign_update(byref(ctx), data, c_size_t(len(data)))
    _check(ret, "sm9_sign_update失败")

def sm9_sign_finish(ctx, key):
    """完成SM9签名，返回DER编码签名"""
    sig = create_string_buffer(SM9_SIGNATURE_SIZE)
    siglen = c_size_t()
    ret = gmssl.sm9_sign_finish(byref(ctx), byref(key), sig, byref(siglen))
    _check(ret, "sm9_sign_finish失败")
    return sig[:siglen.value]

def sm9_verify_init():
    """初始化SM9验签上下文"""
    ctx = SM9_SIGN_CTX()
    ret = gmssl.sm9_verify_init(byref(ctx))
    _check(ret, "sm9_verify_init失败")
    return ctx

def sm9_verify_update(ctx, data):
    """更新SM9验签数据"""
    ret = gmssl.sm9_verify_update(byref(ctx), data, c_size_t(len(data)))
    _check(ret, "sm9_verify_update失败")

def sm9_verify_finish(ctx, sig, mpk, identity):
    """完成SM9验签"""
    identity = _sm9_identity(identity)
    ret = gmssl.sm9_verify_finish(
        byref(ctx), sig, c_size_t(len(sig)),
        byref(mpk), c_char_p(identity), c_size_t(len(identity)))
    return ret == 1

# ========== SM9 加密 ==========

class SM9_ENC_MASTER_KEY(Structure):
    """SM9 加密主密钥对"""
    _fields_ = [
        ("Ppube", Sm9Point),
        ("ke", c_uint64 * 4),
    ]

class SM9_ENC_KEY(Structure):
    """SM9 用户加密私钥"""
    _fields_ = [
        ("Ppube", Sm9Point),
        ("de", Sm9TwistPoint),
    ]

# -- 加密主密钥 --
def sm9_enc_master_key_generate(master_key=None):
    """生成SM9加密主密钥对"""
    if master_key is None:
        master_key = SM9_ENC_MASTER_KEY()
    ret = gmssl.sm9_enc_master_key_generate(byref(master_key))
    _check(ret, "sm9_enc_master_key_generate失败")
    return master_key

def sm9_enc_master_key_extract_key(master, identity):
    """从加密主密钥提取用户加密私钥"""
    identity = _sm9_identity(identity)
    key = SM9_ENC_KEY()
    ret = gmssl.sm9_enc_master_key_extract_key(
        byref(master), c_char_p(identity), c_size_t(len(identity)), byref(key))
    _check(ret, "sm9_enc_master_key_extract_key失败")
    return key

def sm9_enc_master_key_from_der(data):
    """从 DER 解码加密主密钥"""
    master = SM9_ENC_MASTER_KEY()
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_enc_master_key_from_der(byref(master), byref(in_ptr), byref(inlen))
    _check(ret, "sm9_enc_master_key_from_der失败")
    _check_consumed(inlen, "sm9_enc_master_key_from_der")
    return master

def sm9_enc_master_public_key_from_der(master, data):
    """从 DER 解码加密主公钥，结果写入 master（原地修改），返回 None"""
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_enc_master_public_key_from_der(byref(master), byref(in_ptr), byref(inlen))
    _check(ret, "sm9_enc_master_public_key_from_der失败")
    _check_consumed(inlen, "sm9_enc_master_public_key_from_der")

# -- 加密密钥 --
def sm9_enc_key_from_der(data):
    """从 DER 解码加密密钥"""
    key = SM9_ENC_KEY()
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_enc_key_from_der(byref(key), byref(in_ptr), byref(inlen))
    _check(ret, "sm9_enc_key_from_der失败")
    _check_consumed(inlen, "sm9_enc_key_from_der")
    return key

# -- KEM (密钥封装) --

def _validate_klen(klen):
    """klen 必须为正整数；C 层 klen=0 时 KDF 判零循环会死循环"""
    if not isinstance(klen, int) or isinstance(klen, bool) or klen <= 0:
        raise ValueError("klen必须为正整数")

def sm9_kem_encrypt(mpk, identity, klen):
    """SM9 KEM加密: 封装密钥"""
    _validate_klen(klen)
    identity = _sm9_identity(identity)
    kbuf = create_string_buffer(klen)
    C = Sm9Point()
    ret = gmssl.sm9_kem_encrypt(
        byref(mpk), c_char_p(identity), c_size_t(len(identity)),
        c_size_t(klen), kbuf, byref(C))
    _check(ret, "sm9_kem_encrypt失败")
    return kbuf.raw, C

def sm9_kem_decrypt(key, identity, C, klen):
    """SM9 KEM解密: 解封密钥"""
    _validate_klen(klen)
    identity = _sm9_identity(identity)
    kbuf = create_string_buffer(klen)
    ret = gmssl.sm9_kem_decrypt(
        byref(key), c_char_p(identity), c_size_t(len(identity)),
        byref(C), c_size_t(klen), kbuf)
    _check(ret, "sm9_kem_decrypt失败")
    return kbuf.raw

# -- 加密/解密 底层 --
def sm9_do_encrypt(mpk, identity, plaintext):
    """SM9底层加密: 加密不超过 SM9_MAX_PLAINTEXT_SIZE(255) 字节的明文（允许空明文）"""
    if len(plaintext) > SM9_MAX_PLAINTEXT_SIZE:
        raise ValueError(f"明文不能超过{SM9_MAX_PLAINTEXT_SIZE}字节")
    identity = _sm9_identity(identity)
    C1 = Sm9Point()
    c2 = create_string_buffer(len(plaintext))
    c3 = create_string_buffer(32)  # SM3_HMAC_SIZE（32 字节）
    ret = gmssl.sm9_do_encrypt(
        byref(mpk), c_char_p(identity), c_size_t(len(identity)),
        plaintext, c_size_t(len(plaintext)), byref(C1), c2, c3)
    _check(ret, "sm9_do_encrypt失败")
    return C1, c2.raw[:len(plaintext)], c3.raw

def sm9_do_decrypt(key, identity, C1, c2, c3):
    """SM9底层解密"""
    if len(c3) != 32:
        raise ValueError("SM9 c3 必须为32字节")
    if len(c2) > SM9_MAX_PLAINTEXT_SIZE:
        raise ValueError(f"密文数据不能超过{SM9_MAX_PLAINTEXT_SIZE}字节")
    identity = _sm9_identity(identity)
    out = create_string_buffer(len(c2))
    ret = gmssl.sm9_do_decrypt(
        byref(key), c_char_p(identity), c_size_t(len(identity)),
        byref(C1), c2, c_size_t(len(c2)), c3, out)
    _check(ret, "sm9_do_decrypt失败")
    return out.raw[:len(c2)]

# -- 加密/解密 整体接口 --
def sm9_encrypt(mpk, identity, plaintext):
    """SM9加密: 返回DER编码密文"""
    if len(plaintext) > SM9_MAX_PLAINTEXT_SIZE:
        raise ValueError(f"明文不能超过{SM9_MAX_PLAINTEXT_SIZE}字节")
    identity = _sm9_identity(identity)
    out = create_string_buffer(SM9_MAX_CIPHERTEXT_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm9_encrypt(
        byref(mpk), c_char_p(identity), c_size_t(len(identity)),
        plaintext, c_size_t(len(plaintext)), out, byref(outlen))
    _check(ret, "sm9_encrypt失败")
    return out[:outlen.value]

def sm9_decrypt(key, identity, ciphertext):
    """SM9解密: 输入DER编码密文"""
    identity = _sm9_identity(identity)
    out = create_string_buffer(SM9_MAX_PLAINTEXT_SIZE)
    outlen = c_size_t()
    ret = gmssl.sm9_decrypt(
        byref(key), c_char_p(identity), c_size_t(len(identity)),
        ciphertext, c_size_t(len(ciphertext)), out, byref(outlen))
    _check(ret, "sm9_decrypt失败")
    return out[:outlen.value]

def sm9_ciphertext_from_der(data):
    """从 DER 解码密文，返回 (C1, c2, c3)；c2 长度上限为 255 字节"""
    C1 = Sm9Point()
    c2_ptr = c_void_p()
    c2len = c_size_t()
    c3_ptr = c_void_p()
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_ciphertext_from_der(
        byref(C1), byref(c2_ptr), byref(c2len), byref(c3_ptr),
        byref(in_ptr), byref(inlen))
    _check(ret, "sm9_ciphertext_from_der失败")
    _check_consumed(inlen, "sm9_ciphertext_from_der")
    if c2len.value > SM9_MAX_PLAINTEXT_SIZE:
        raise ValueError(f"SM9 密文 c2 长度不能超过{SM9_MAX_PLAINTEXT_SIZE}字节，实际{c2len.value}字节")
    c2 = create_string_buffer(c2len.value)
    if c2len.value:
        libc.memcpy(c2, c2_ptr, c2len)
    c3 = create_string_buffer(32)
    libc.memcpy(c3, c3_ptr, 32)
    return C1, c2.raw, c3.raw

# ========== SM9 密钥交换 ==========

# SM9 加密主密钥/密钥与密钥交换主密钥/密钥结构布局相同，保留别名以匹配 sm9.h
SM9_EXCH_MASTER_KEY = SM9_ENC_MASTER_KEY
SM9_EXCH_KEY = SM9_ENC_KEY

def sm9_exch_master_key_generate(master_key=None):
    """生成SM9密钥交换主密钥对（与加密主密钥结构相同，HID=0x02）"""
    return sm9_enc_master_key_generate(master_key)

def sm9_exch_master_key_extract_key(master, identity):
    """从交换主密钥提取用户密钥（HID=0x02）"""
    identity = _sm9_identity(identity)
    key = SM9_EXCH_KEY()
    ret = gmssl.sm9_exch_master_key_extract_key(
        byref(master), c_char_p(identity), c_size_t(len(identity)), byref(key))
    _check(ret, "sm9_exch_master_key_extract_key失败")
    return key

def sm9_exch_step_1A(mpk, idB):
    """密钥交换第1步A: 生成RA和rA"""
    idB = _sm9_identity(idB)
    RA = Sm9Point()
    rA = (c_uint64 * 4)()
    ret = gmssl.sm9_exch_step_1A(
        byref(mpk), c_char_p(idB), c_size_t(len(idB)), byref(RA), rA)
    _check(ret, "sm9_exch_step_1A失败")
    return RA, rA

def sm9_exch_step_1B(mpk, idA, idB, key, RA, klen=32):
    """密钥交换第1步B: 生成RB和共享密钥sk（klen为共享密钥字节数，默认32）"""
    _validate_klen(klen)
    idA = _sm9_identity(idA)
    idB = _sm9_identity(idB)
    RB = Sm9Point()
    sk = create_string_buffer(klen)
    ret = gmssl.sm9_exch_step_1B(
        byref(mpk), c_char_p(idA), c_size_t(len(idA)),
        c_char_p(idB), c_size_t(len(idB)),
        byref(key), byref(RA), byref(RB), sk, c_size_t(klen))
    _check(ret, "sm9_exch_step_1B失败")
    return RB, sk.raw

def sm9_exch_step_2A(mpk, idA, idB, key, rA, RA, RB, klen=32):
    """密钥交换第2步A: 计算共享密钥sk（klen为共享密钥字节数，默认32）"""
    _validate_klen(klen)
    idA = _sm9_identity(idA)
    idB = _sm9_identity(idB)
    sk = create_string_buffer(klen)
    ret = gmssl.sm9_exch_step_2A(
        byref(mpk), c_char_p(idA), c_size_t(len(idA)),
        c_char_p(idB), c_size_t(len(idB)),
        byref(key), rA, byref(RA), byref(RB), sk, c_size_t(klen))
    _check(ret, "sm9_exch_step_2A失败")
    return sk.raw

def sm9_exch_step_2B():
    """SM9 密钥交换第2步B占位接口。
    注意：GmSSL 3.2.0 sm9.h 中该函数声明为 int sm9_exch_step_2B()（无参数），
    源码尚未实现（To be continued），调用仅返回占位成功值 1，不产生共享密钥。"""
    return gmssl.sm9_exch_step_2B()

# ========== DER / PEM / bytes / OID / print 扩展接口 ==========

def _sm9_to_der(func, *args, bufsize=2048, what="sm9_to_der"):
    """GmSSL 的 *_to_der/*_to_bytes 系列由调用方提供输出缓冲区"""
    buf = (c_uint8 * bufsize)()
    out_ptr = c_void_p(addressof(buf))
    outlen = c_size_t()
    ret = func(*(args + (byref(out_ptr), byref(outlen))))
    _check(ret, what + "失败")
    return bytes(buf[:outlen.value])

def _sm9_from_bytes(func, data, out_obj, what):
    """调用 *from_bytes 系列函数解析字节串（要求恰好消费全部输入）"""
    data = bytes(data)
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = func(byref(out_obj), byref(in_ptr), byref(inlen))
    _check(ret, what + "失败")
    _check_consumed(inlen, what)
    return out_obj

def _sm9_pw(passwd):
    """将口令统一转换为 bytes（str 按 UTF-8 编码，非 str/bytes-like 抛 TypeError）"""
    if isinstance(passwd, str):
        return passwd.encode('utf-8')
    if isinstance(passwd, (bytes, bytearray, memoryview)):
        return bytes(passwd)
    raise TypeError("passwd必须为 str 或 bytes-like")

# -- OID / 算法标识 --

def sm9_oid_to_der(oid):
    """将SM9 OID编码为DER"""
    return _sm9_to_der(gmssl.sm9_oid_to_der, c_int(oid), bufsize=32, what="sm9_oid_to_der")

def sm9_oid_from_der(data):
    """从DER解码SM9 OID"""
    oid = c_int()
    data = bytes(data)
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_oid_from_der(byref(oid), byref(in_ptr), byref(inlen))
    _check(ret, "sm9_oid_from_der失败")
    _check_consumed(inlen, "sm9_oid_from_der")
    return oid.value

def sm9_algor_to_der(alg, params):
    """将SM9算法标识编码为DER"""
    return _sm9_to_der(gmssl.sm9_algor_to_der, c_int(alg), c_int(params),
                       bufsize=64, what="sm9_algor_to_der")

def sm9_algor_from_der(data):
    """从DER解码SM9算法标识，返回(alg, params)"""
    alg = c_int()
    params = c_int()
    data = bytes(data)
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_algor_from_der(byref(alg), byref(params), byref(in_ptr), byref(inlen))
    _check(ret, "sm9_algor_from_der失败")
    _check_consumed(inlen, "sm9_algor_from_der")
    return alg.value, params.value

# -- 签名主密钥序列化 --

def sm9_sign_master_key_to_der(msk):
    """将SM9签名主密钥编码为DER"""
    return _sm9_to_der(gmssl.sm9_sign_master_key_to_der, byref(msk),
                       what="sm9_sign_master_key_to_der")

def sm9_sign_master_key_info_encrypt_to_der(msk, passwd):
    """将SM9签名主密钥信息加密编码为DER"""
    return _sm9_to_der(gmssl.sm9_sign_master_key_info_encrypt_to_der, byref(msk),
                       c_char_p(_sm9_pw(passwd)), what="sm9_sign_master_key_info_encrypt_to_der")

def sm9_sign_master_key_info_decrypt_from_der(passwd, data):
    """从加密DER解码SM9签名主密钥"""
    msk = SM9_SIGN_MASTER_KEY()
    data = bytes(data)
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_sign_master_key_info_decrypt_from_der(
        byref(msk), c_char_p(_sm9_pw(passwd)), byref(in_ptr), byref(inlen))
    _check(ret, "sm9_sign_master_key_info_decrypt_from_der失败")
    _check_consumed(inlen, "sm9_sign_master_key_info_decrypt_from_der")
    return msk

def sm9_sign_master_key_info_encrypt_to_pem(msk, passwd):
    """将SM9签名主密钥信息加密导出为PEM"""
    from . import _pem_export
    return _pem_export(gmssl.sm9_sign_master_key_info_encrypt_to_pem,
                       byref(msk), c_char_p(_sm9_pw(passwd)))

def sm9_sign_master_key_info_decrypt_from_pem(passwd, data):
    """从加密PEM导入SM9签名主密钥"""
    from . import _pem_import
    msk = SM9_SIGN_MASTER_KEY()
    ret = _pem_import(gmssl.sm9_sign_master_key_info_decrypt_from_pem,
                      data, byref(msk), c_char_p(_sm9_pw(passwd)))
    _check(ret, "sm9_sign_master_key_info_decrypt_from_pem失败")
    return msk

def sm9_sign_master_key_print(msk, fmt=16, ind=0, label="sm9SignMasterKey"):
    """返回SM9签名主密钥可读文本"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(gmssl.sm9_sign_master_key_print, c_int(fmt), c_int(ind),
                              label.encode('utf-8'), byref(msk))

# -- 签名主公钥序列化 --

def sm9_sign_master_public_key_to_bytes(msk):
    """将SM9签名主公钥编码为129字节原始串"""
    return _sm9_to_der(gmssl.sm9_sign_master_public_key_to_bytes, byref(msk),
                       bufsize=160, what="sm9_sign_master_public_key_to_bytes")

def sm9_sign_master_public_key_from_bytes(data):
    """从原始字节串导入SM9签名主公钥，返回SM9_SIGN_MASTER_KEY"""
    msk = SM9_SIGN_MASTER_KEY()
    return _sm9_from_bytes(gmssl.sm9_sign_master_public_key_from_bytes, data, msk,
                           "sm9_sign_master_public_key_from_bytes")

def sm9_sign_master_public_key_to_der(msk):
    """将SM9签名主公钥编码为DER"""
    return _sm9_to_der(gmssl.sm9_sign_master_public_key_to_der, byref(msk),
                       what="sm9_sign_master_public_key_to_der")

def sm9_sign_master_public_key_to_pem(msk):
    """导出SM9签名主公钥PEM"""
    from . import _pem_export
    return _pem_export(gmssl.sm9_sign_master_public_key_to_pem, byref(msk))

def sm9_sign_master_public_key_from_pem(data):
    """从PEM导入SM9签名主公钥"""
    from . import _pem_import
    msk = SM9_SIGN_MASTER_KEY()
    ret = _pem_import(gmssl.sm9_sign_master_public_key_from_pem, data, byref(msk))
    _check(ret, "sm9_sign_master_public_key_from_pem失败")
    return msk

def sm9_sign_master_public_key_print(msk, fmt=16, ind=0, label="sm9SignMasterPublicKey"):
    """返回SM9签名主公钥可读文本"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(gmssl.sm9_sign_master_public_key_print, c_int(fmt), c_int(ind),
                              label.encode('utf-8'), byref(msk))

# -- 签名密钥序列化 --

def sm9_sign_key_to_der(key):
    """将SM9签名密钥编码为DER"""
    return _sm9_to_der(gmssl.sm9_sign_key_to_der, byref(key), what="sm9_sign_key_to_der")

def sm9_sign_key_info_encrypt_to_der(key, passwd):
    """将SM9签名密钥信息加密编码为DER"""
    return _sm9_to_der(gmssl.sm9_sign_key_info_encrypt_to_der, byref(key),
                       c_char_p(_sm9_pw(passwd)), what="sm9_sign_key_info_encrypt_to_der")

def sm9_sign_key_info_decrypt_from_der(passwd, data):
    """从加密DER解码SM9签名密钥"""
    key = SM9_SIGN_KEY()
    data = bytes(data)
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_sign_key_info_decrypt_from_der(
        byref(key), c_char_p(_sm9_pw(passwd)), byref(in_ptr), byref(inlen))
    _check(ret, "sm9_sign_key_info_decrypt_from_der失败")
    _check_consumed(inlen, "sm9_sign_key_info_decrypt_from_der")
    return key

def sm9_sign_key_info_encrypt_to_pem(key, passwd):
    """将SM9签名密钥信息加密导出为PEM"""
    from . import _pem_export
    return _pem_export(gmssl.sm9_sign_key_info_encrypt_to_pem,
                       byref(key), c_char_p(_sm9_pw(passwd)))

def sm9_sign_key_info_decrypt_from_pem(passwd, data):
    """从加密PEM导入SM9签名密钥"""
    from . import _pem_import
    key = SM9_SIGN_KEY()
    ret = _pem_import(gmssl.sm9_sign_key_info_decrypt_from_pem, data,
                      byref(key), c_char_p(_sm9_pw(passwd)))
    _check(ret, "sm9_sign_key_info_decrypt_from_pem失败")
    return key

def sm9_sign_key_print(key, fmt=16, ind=0, label="sm9SignKey"):
    """返回SM9签名密钥可读文本"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(gmssl.sm9_sign_key_print, c_int(fmt), c_int(ind),
                              label.encode('utf-8'), byref(key))

def sm9_signature_print(sig, fmt=16, ind=0, label="sm9Signature"):
    """返回SM9 DER签名的可读文本"""
    from . import _print_via_tmpfile
    sig = bytes(sig)
    return _print_via_tmpfile(gmssl.sm9_signature_print, c_int(fmt), c_int(ind),
                              label.encode('utf-8'), sig, c_size_t(len(sig)))

# -- 加密主密钥序列化 --

def sm9_enc_master_key_to_der(msk):
    """将SM9加密主密钥编码为DER"""
    return _sm9_to_der(gmssl.sm9_enc_master_key_to_der, byref(msk),
                       what="sm9_enc_master_key_to_der")

def sm9_enc_master_key_info_encrypt_to_der(msk, passwd):
    """将SM9加密主密钥信息加密编码为DER"""
    return _sm9_to_der(gmssl.sm9_enc_master_key_info_encrypt_to_der, byref(msk),
                       c_char_p(_sm9_pw(passwd)), what="sm9_enc_master_key_info_encrypt_to_der")

def sm9_enc_master_key_info_decrypt_from_der(passwd, data):
    """从加密DER解码SM9加密主密钥"""
    msk = SM9_ENC_MASTER_KEY()
    data = bytes(data)
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_enc_master_key_info_decrypt_from_der(
        byref(msk), c_char_p(_sm9_pw(passwd)), byref(in_ptr), byref(inlen))
    _check(ret, "sm9_enc_master_key_info_decrypt_from_der失败")
    _check_consumed(inlen, "sm9_enc_master_key_info_decrypt_from_der")
    return msk

def sm9_enc_master_key_info_encrypt_to_pem(msk, passwd):
    """将SM9加密主密钥信息加密导出为PEM"""
    from . import _pem_export
    return _pem_export(gmssl.sm9_enc_master_key_info_encrypt_to_pem,
                       byref(msk), c_char_p(_sm9_pw(passwd)))

def sm9_enc_master_key_info_decrypt_from_pem(passwd, data):
    """从加密PEM导入SM9加密主密钥"""
    from . import _pem_import
    msk = SM9_ENC_MASTER_KEY()
    ret = _pem_import(gmssl.sm9_enc_master_key_info_decrypt_from_pem, data,
                      byref(msk), c_char_p(_sm9_pw(passwd)))
    _check(ret, "sm9_enc_master_key_info_decrypt_from_pem失败")
    return msk

def sm9_enc_master_key_print(msk, fmt=16, ind=0, label="sm9EncMasterKey"):
    """返回SM9加密主密钥可读文本"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(gmssl.sm9_enc_master_key_print, c_int(fmt), c_int(ind),
                              label.encode('utf-8'), byref(msk))

# -- 加密主公钥序列化 --

def sm9_enc_master_public_key_to_bytes(mpk):
    """将SM9加密主公钥编码为65字节原始串"""
    return _sm9_to_der(gmssl.sm9_enc_master_public_key_to_bytes, byref(mpk),
                       bufsize=80, what="sm9_enc_master_public_key_to_bytes")

def sm9_enc_master_public_key_from_bytes(data):
    """从原始字节串导入SM9加密主公钥"""
    mpk = SM9_ENC_MASTER_KEY()
    return _sm9_from_bytes(gmssl.sm9_enc_master_public_key_from_bytes, data, mpk,
                           "sm9_enc_master_public_key_from_bytes")

def sm9_enc_master_public_key_to_der(mpk):
    """将SM9加密主公钥编码为DER"""
    return _sm9_to_der(gmssl.sm9_enc_master_public_key_to_der, byref(mpk),
                       what="sm9_enc_master_public_key_to_der")

def sm9_enc_master_public_key_to_pem(mpk):
    """导出SM9加密主公钥PEM"""
    from . import _pem_export
    return _pem_export(gmssl.sm9_enc_master_public_key_to_pem, byref(mpk))

def sm9_enc_master_public_key_from_pem(data):
    """从PEM导入SM9加密主公钥"""
    from . import _pem_import
    mpk = SM9_ENC_MASTER_KEY()
    ret = _pem_import(gmssl.sm9_enc_master_public_key_from_pem, data, byref(mpk))
    _check(ret, "sm9_enc_master_public_key_from_pem失败")
    return mpk

def sm9_enc_master_public_key_print(mpk, fmt=16, ind=0, label="sm9EncMasterPublicKey"):
    """返回SM9加密主公钥可读文本"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(gmssl.sm9_enc_master_public_key_print, c_int(fmt), c_int(ind),
                              label.encode('utf-8'), byref(mpk))

# -- 加密密钥序列化 --

def sm9_enc_key_to_der(key):
    """将SM9加密密钥编码为DER"""
    return _sm9_to_der(gmssl.sm9_enc_key_to_der, byref(key), what="sm9_enc_key_to_der")

def sm9_enc_key_info_encrypt_to_der(key, passwd):
    """将SM9加密密钥信息加密编码为DER"""
    return _sm9_to_der(gmssl.sm9_enc_key_info_encrypt_to_der, byref(key),
                       c_char_p(_sm9_pw(passwd)), what="sm9_enc_key_info_encrypt_to_der")

def sm9_enc_key_info_decrypt_from_der(passwd, data):
    """从加密DER解码SM9加密密钥"""
    key = SM9_ENC_KEY()
    data = bytes(data)
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm9_enc_key_info_decrypt_from_der(
        byref(key), c_char_p(_sm9_pw(passwd)), byref(in_ptr), byref(inlen))
    _check(ret, "sm9_enc_key_info_decrypt_from_der失败")
    _check_consumed(inlen, "sm9_enc_key_info_decrypt_from_der")
    return key

def sm9_enc_key_info_encrypt_to_pem(key, passwd):
    """将SM9加密密钥信息加密导出为PEM"""
    from . import _pem_export
    return _pem_export(gmssl.sm9_enc_key_info_encrypt_to_pem,
                       byref(key), c_char_p(_sm9_pw(passwd)))

def sm9_enc_key_info_decrypt_from_pem(passwd, data):
    """从加密PEM导入SM9加密密钥"""
    from . import _pem_import
    key = SM9_ENC_KEY()
    ret = _pem_import(gmssl.sm9_enc_key_info_decrypt_from_pem, data,
                      byref(key), c_char_p(_sm9_pw(passwd)))
    _check(ret, "sm9_enc_key_info_decrypt_from_pem失败")
    return key

def sm9_enc_key_print(key, fmt=16, ind=0, label="sm9EncKey"):
    """返回SM9加密密钥可读文本"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(gmssl.sm9_enc_key_print, c_int(fmt), c_int(ind),
                              label.encode('utf-8'), byref(key))

# -- 密文序列化 --

def sm9_ciphertext_to_der(C1, c2, c3):
    """由(C1, c2, c3)组装DER编码SM9密文"""
    if len(c3) != 32:
        raise ValueError("SM9 c3 必须为32字节")
    if len(c2) > SM9_MAX_PLAINTEXT_SIZE:
        # C 层不校验 c2len，超出固定输出缓冲区会导致越界写
        raise ValueError(f"c2不能超过{SM9_MAX_PLAINTEXT_SIZE}字节")
    return _sm9_to_der(gmssl.sm9_ciphertext_to_der,
                       byref(C1), c2, c_size_t(len(c2)), c3,
                       bufsize=SM9_MAX_CIPHERTEXT_SIZE, what="sm9_ciphertext_to_der")

def sm9_ciphertext_print(ciphertext, fmt=16, ind=0, label="sm9Ciphertext"):
    """返回SM9 DER密文的可读文本"""
    from . import _print_via_tmpfile
    ciphertext = bytes(ciphertext)
    return _print_via_tmpfile(gmssl.sm9_ciphertext_print, c_int(fmt), c_int(ind),
                              label.encode('utf-8'), ciphertext, c_size_t(len(ciphertext)))
