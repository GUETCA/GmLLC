# -*- coding: utf-8 -*-
# Copyright 2024-2026 The GmLLC Project.
# Licensed under the Apache License, Version 2.0 (see LICENSE).
"""
test_all.py - GmLLC 库功能与边界回归测试

覆盖所有模块的核心功能与输入校验回归：
  SM2, SM3, SM4, SM9, ZUC, sm2_z256, sm9_z256
"""

import sys
import os
import traceback

# 输出重定向到非 UTF-8 编码时（如 Windows 管道）仍能正常打印中文测试结果。
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="backslashreplace")

# 仓库根目录的父目录加入 sys.path，使仓库目录本身（GmLLC）可作为包导入。
# 注意：仓库目录名与导入名必须大小写一致（Linux/macOS 文件系统大小写敏感）。
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from GmLLC import gmssl, rand_bytes, version_num, version_str, GMLLC_VERSION
from GmLLC import sm2, sm2_z256, sm3, sm4, sm9, sm9_z256, zuc
from GmLLC.error import NativeError, StateError

PASS_COUNT = 0
FAIL_COUNT = 0
SKIP_COUNT = 0
FAIL_DETAILS = []


def test(name):
    """装饰器：记录测试结果"""
    def decorator(func):
        def wrapper():
            global PASS_COUNT, FAIL_COUNT, SKIP_COUNT
            try:
                func()
                PASS_COUNT += 1
                print(f"  [PASS] {name}")
            except Exception as e:
                FAIL_COUNT += 1
                msg = f"  [FAIL] {name}: {e}"
                print(msg)
                FAIL_DETAILS.append(f"{name}\n  {traceback.format_exc().strip()}")
            sys.stdout.flush()
        return wrapper
    return decorator


# ============================================================
# 基础库信息
# ============================================================
@test("库版本信息")
def test_version():
    v = version_num()
    assert v > 0, f"版本号异常: {v}"
    s = version_str()
    assert isinstance(s, str) and len(s) > 0, f"版本字符串异常: {s}"
    print(f"    GmLLC: {GMLLC_VERSION}, GmSSL: {s}")

@test("rand_bytes 随机数生成")
def test_rand_bytes():
    r1 = rand_bytes(32)
    r2 = rand_bytes(32)
    assert len(r1) == 32
    assert len(r2) == 32
    assert r1 != r2, "两次随机数不应相同"


# ============================================================
# SM3 哈希
# ============================================================
@test("SM3 基本哈希")
def test_sm3_basic():
    ctx = sm3.sm3_init()
    sm3.sm3_update(ctx, b"Hello, SM3!")
    dgst = sm3.sm3_finish(ctx)
    assert len(dgst) == 32, f"摘要长度应为32，实际{len(dgst)}"

@test("SM3 空消息")
def test_sm3_empty():
    expected = bytes.fromhex("1AB21D8355CFA17F8E61194831E81A8F22BEC8C728FEFB747ED035EB5082AA2B")
    ctx = sm3.sm3_init()
    dgst = sm3.sm3_finish(ctx)
    assert dgst == expected, f"空消息SM3值不匹配: {dgst.hex()}"

@test("SM3 流式哈希一致性")
def test_sm3_streaming():
    msg = b"Hello, SM3! This is a test message."
    # 一次性
    ctx = sm3.sm3_init()
    sm3.sm3_update(ctx, msg)
    d1 = sm3.sm3_finish(ctx)
    # 流式
    ctx = sm3.sm3_init()
    sm3.sm3_update(ctx, msg[:10])
    sm3.sm3_update(ctx, msg[10:])
    d2 = sm3.sm3_finish(ctx)
    assert d1 == d2, "流式哈希与一次性哈希不一致"

@test("SM3 便捷类 Sm3")
def test_sm3_class():
    obj = sm3.Sm3()
    obj.update(b"Hello")
    obj.update(b" World")
    d = obj.digest()
    assert len(d) == 32

@test("SM3 便捷类 reset")
def test_sm3_reset():
    obj = sm3.Sm3()
    obj.update(b"test1")
    d1 = obj.digest()
    obj.reset()
    obj.update(b"test2")
    d2 = obj.digest()
    assert d1 != d2, "reset后应产生不同摘要"

@test("SM3 上下文复制")
def test_sm3_copy():
    obj1 = sm3.Sm3()
    obj1.update(b"prefix-")
    obj2 = obj1.copy()
    obj1.update(b"AAA")
    obj2.update(b"BBB")
    assert obj1.digest() != obj2.digest(), "复制后应独立"

@test("SM3 HMAC")
def test_sm3_hmac():
    key = b"my-secret-key-12345"
    msg = b"Important message"
    ctx = sm3.sm3_hmac_init(key)
    sm3.sm3_hmac_update(ctx, msg)
    mac = sm3.sm3_hmac_finish(ctx)
    assert len(mac) == 32

@test("SM3 HMAC 不同密钥结果不同")
def test_sm3_hmac_diff_key():
    msg = b"same message"
    ctx1 = sm3.sm3_hmac_init(b"key-one-1234567890")
    sm3.sm3_hmac_update(ctx1, msg)
    m1 = sm3.sm3_hmac_finish(ctx1)
    ctx2 = sm3.sm3_hmac_init(b"key-two-1234567890")
    sm3.sm3_hmac_update(ctx2, msg)
    m2 = sm3.sm3_hmac_finish(ctx2)
    assert m1 != m2, "不同密钥应产生不同HMAC"

@test("SM3 HMAC 便捷类")
def test_sm3_hmac_class():
    key = b"key-for-hmac-class"
    msg = b"test message"
    obj = sm3.Sm3Hmac(key)
    obj.update(msg)
    mac = obj.generate_mac()
    assert len(mac) == 32

@test("SM3 KDF")
def test_sm3_kdf():
    ctx = sm3.sm3_kdf_init(32)
    sm3.sm3_kdf_update(ctx, b"secret-material")
    key = sm3.sm3_kdf_finish(ctx)
    assert len(key) == 32

@test("SM3 KDF 不同长度")
def test_sm3_kdf_len():
    ctx16 = sm3.sm3_kdf_init(16)
    sm3.sm3_kdf_update(ctx16, b"test")
    k16 = sm3.sm3_kdf_finish(ctx16)
    ctx48 = sm3.sm3_kdf_init(48)
    sm3.sm3_kdf_update(ctx48, b"test")
    k48 = sm3.sm3_kdf_finish(ctx48)
    assert len(k16) == 16
    assert len(k48) == 48

@test("SM3 PBKDF2")
def test_sm3_pbkdf2():
    key = sm3.sm3_pbkdf2("password", b"12345678", 10000, 32)
    assert len(key) == 32

@test("SM3 PBKDF2 确定性")
def test_sm3_pbkdf2_deterministic():
    k1 = sm3.sm3_pbkdf2("password", b"12345678", 10000, 32)
    k2 = sm3.sm3_pbkdf2("password", b"12345678", 10000, 32)
    assert k1 == k2, "相同参数应产生相同密钥"

@test("SM3 DIGEST 通用接口")
def test_sm3_digest():
    ctx = sm3.sm3_digest_init()
    sm3.sm3_digest_update(ctx, b"Hello")
    dgst = sm3.sm3_digest_finish(ctx)
    assert len(dgst) == 32

@test("SM3 块压缩")
def test_sm3_compress_blocks():
    iv = [0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
          0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E]
    sm3.sm3_compress_blocks(iv, bytes(64), 1)
    assert iv[0] != 0x7380166F, "压缩后digest应改变"


# ============================================================
# SM4 分组密码
# ============================================================
@test("SM4 基本加密解密")
def test_sm4_basic():
    key = rand_bytes(16)
    block = b"Hello SM4 ECB!!!"  # 16字节
    enc_key = sm4.sm4_set_encrypt_key(key)
    dec_key = sm4.sm4_set_decrypt_key(key)
    ct = sm4.sm4_encrypt(enc_key, block)
    pt = sm4.sm4_encrypt(dec_key, ct)
    assert pt == block, f"SM4加解密不匹配: {pt} != {block}"

@test("SM4 ECB 批量加密")
def test_sm4_ecb_blocks():
    key = rand_bytes(16)
    enc_key = sm4.sm4_set_encrypt_key(key)
    data = b"A" * 64
    ct = sm4.sm4_encrypt_blocks(enc_key, data)
    assert len(ct) == 64

@test("SM4 CBC Padding 加解密")
def test_sm4_cbc_padding():
    key = rand_bytes(16)
    iv = rand_bytes(16)
    pt = b"SM4 CBC mode test with padding data!"
    enc_key = sm4.sm4_set_encrypt_key(key)
    dec_key = sm4.sm4_set_decrypt_key(key)
    ct = sm4.sm4_cbc_padding_encrypt(enc_key, iv, pt)
    pt2 = sm4.sm4_cbc_padding_decrypt(dec_key, iv, ct)
    assert pt2 == pt, "SM4 CBC Padding解密不匹配"

@test("SM4 CBC 批量块加解密")
def test_sm4_cbc_blocks():
    key = rand_bytes(16)
    iv = rand_bytes(16)
    data = b"A" * 64
    enc_key = sm4.sm4_set_encrypt_key(key)
    dec_key = sm4.sm4_set_decrypt_key(key)
    iv_after, ct = sm4.sm4_cbc_encrypt_blocks(enc_key, iv, data)
    iv_after2, pt = sm4.sm4_cbc_decrypt_blocks(dec_key, iv, ct)
    assert pt == data, "CBC批量解密不匹配"

@test("SM4 CBC 流式加解密")
def test_sm4_cbc_streaming():
    key = rand_bytes(16)
    iv = rand_bytes(16)
    pt = b"SM4 CBC streaming encryption test with padding!"
    cbc_enc = sm4.Sm4Cbc(key, iv, encrypt=True)
    ct1 = cbc_enc.update(pt[:10])
    ct2 = cbc_enc.update(pt[10:])
    ct3 = cbc_enc.finish()
    ct = ct1 + ct2 + ct3
    cbc_dec = sm4.Sm4Cbc(key, iv, encrypt=False)
    pt1 = cbc_dec.update(ct)
    pt2 = cbc_dec.finish()
    pt_full = pt1 + pt2
    assert pt_full == pt, "CBC流式解密不匹配"

@test("SM4 CTR 流式加解密")
def test_sm4_ctr():
    key = rand_bytes(16)
    ctr = bytes(16)
    pt = b"SM4 CTR mode encryption test!"
    ctr_enc = sm4.Sm4Ctr(key, ctr)
    ct = ctr_enc.update(pt) + ctr_enc.finish()
    ctr_dec = sm4.Sm4Ctr(key, ctr)
    pt2 = ctr_dec.update(ct) + ctr_dec.finish()
    assert pt2 == pt, "CTR解密不匹配"

@test("SM4 CTR 批量加密")
def test_sm4_ctr_blocks():
    key = rand_bytes(16)
    ctr = bytes(16)
    data = b"A" * 64
    enc_key = sm4.sm4_set_encrypt_key(key)
    ctr_after, ct = sm4.sm4_ctr_encrypt_blocks(enc_key, ctr, data)
    assert len(ct) == 64

@test("SM4 CTR32 流式加密")
def test_sm4_ctr32():
    key = rand_bytes(16)
    pt = b"SM4 CTR32 test message data!"
    ctx = sm4.sm4_ctr32_encrypt_init(key, bytes(16))
    ct = sm4.sm4_ctr32_encrypt_update(ctx, pt)
    ct_fin = sm4.sm4_ctr32_encrypt_finish(ctx)
    assert len(ct) + len(ct_fin) == len(pt)

@test("SM4 GCM 加解密")
def test_sm4_gcm():
    key = rand_bytes(16)
    iv = rand_bytes(12)
    aad = b"Additional Auth Data"
    pt = b"Secret message for GCM"
    enc_key = sm4.sm4_set_encrypt_key(key)
    ct, tag = sm4.sm4_gcm_encrypt(enc_key, iv, aad, pt, 16)
    pt2 = sm4.sm4_gcm_decrypt(enc_key, iv, aad, ct, tag)
    assert pt2 == pt, "GCM解密不匹配"

@test("SM4 GCM 错误标签拒绝")
def test_sm4_gcm_wrong_tag():
    key = rand_bytes(16)
    iv = rand_bytes(12)
    aad = b"AAD"
    pt = b"test message"
    enc_key = sm4.sm4_set_encrypt_key(key)
    ct, tag = sm4.sm4_gcm_encrypt(enc_key, iv, aad, pt, 16)
    try:
        sm4.sm4_gcm_decrypt(enc_key, iv, aad, ct, bytes(16))
        assert False, "错误标签应该被拒绝"
    except NativeError:
        pass  # 预期行为

@test("SM4 GCM 流式加解密")
def test_sm4_gcm_streaming():
    key = rand_bytes(16)
    iv = rand_bytes(12)
    aad = b"Streaming AAD"
    pt = b"Streaming GCM test message data!"
    taglen = 16
    gcm_enc = sm4.Sm4Gcm(key, iv, aad, taglen, encrypt=True)
    ct1 = gcm_enc.update(pt[:10])
    ct2 = gcm_enc.update(pt[10:])
    ct3 = gcm_enc.finish()
    ct = ct1 + ct2 + ct3
    gcm_dec = sm4.Sm4Gcm(key, iv, aad, taglen, encrypt=False)
    pt1 = gcm_dec.update(ct)
    pt2 = gcm_dec.finish()
    pt_full = pt1 + pt2
    assert pt_full == pt, "GCM流式解密不匹配"
    # 底层流式接口：密文与标签作为连续字节流，标签可跨多个 update 分段传入
    enc_key = sm4.sm4_set_encrypt_key(key)
    raw_ct, raw_tag = sm4.sm4_gcm_encrypt(enc_key, iv, aad, pt, taglen)
    dec_ctx = sm4.sm4_gcm_decrypt_init(key, 16, iv, aad, taglen)
    stream = raw_ct + raw_tag
    split_out = b"".join(
        sm4.sm4_gcm_decrypt_update(dec_ctx, stream[i:i + 3])
        for i in range(0, len(stream), 3))
    split_out += sm4.sm4_gcm_decrypt_finish(dec_ctx)
    assert split_out == pt, "GCM标签分段输入解密不匹配"

@test("SM4 便捷类 Sm4Ecb")
def test_sm4_ecb_class():
    key = rand_bytes(16)
    ecb = sm4.Sm4Ecb(key, encrypt=True)
    ct = ecb.encrypt(b"Hello SM4 ECB!!!")
    assert len(ct) == 16

@test("SM4 密钥长度校验")
def test_sm4_key_len():
    try:
        sm4.sm4_set_encrypt_key(b"short")
        assert False, "应该拒绝短密钥"
    except ValueError:
        pass


# ============================================================
# SM2 椭圆曲线公钥密码
# ============================================================
@test("SM2 密钥生成")
def test_sm2_keygen():
    key = sm2.sm2_key_generate()
    assert key is not None

@test("SM2 从私钥恢复密钥")
def test_sm2_set_private():
    key1 = sm2.sm2_key_generate()
    key2 = sm2.SM2_KEY()
    sm2.sm2_key_set_private_key(key2, key1.private_key)
    # 验证公钥相同
    assert sm2.sm2_public_key_equ(key1, key2) == 1

@test("SM2 公钥摘要")
def test_sm2_pubkey_digest():
    key = sm2.sm2_key_generate()
    dgst = sm2.sm2_public_key_digest(key)
    assert len(dgst) == 32

@test("SM2 ZA 计算")
def test_sm2_compute_z():
    key = sm2.sm2_key_generate()
    z = sm2.sm2_compute_z(key.public_key, sm2.SM2_DEFAULT_ID)
    assert len(z) == 32

@test("SM2 底层签名验签 (do_sign/do_verify)")
def test_sm2_do_sign_verify():
    key = sm2.sm2_key_generate()
    ctx = sm3.sm3_init()
    sm3.sm3_update(ctx, b"test message")
    dgst = sm3.sm3_finish(ctx)
    r, s = sm2.sm2_do_sign(key, dgst)
    assert len(r) == 32 and len(s) == 32
    assert sm2.sm2_do_verify(key, dgst, r, s), "验签失败"

@test("SM2 DER 签名验签")
def test_sm2_sign_verify():
    key = sm2.sm2_key_generate()
    ctx = sm3.sm3_init()
    sm3.sm3_update(ctx, b"test message for DER")
    dgst = sm3.sm3_finish(ctx)
    sig = sm2.sm2_sign(key, dgst)
    assert len(sig) > 0
    assert sm2.sm2_verify(key, dgst, sig), "DER验签失败"

@test("SM2 流式签名验签")
def test_sm2_streaming_sign():
    key = sm2.sm2_key_generate()
    msg = b"Hello, SM2! This is a test message for signature."
    sign_ctx = sm2.sm2_sign_init(key, sm2.SM2_DEFAULT_ID)
    sm2.sm2_sign_update(sign_ctx, msg[:10])
    sm2.sm2_sign_update(sign_ctx, msg[10:])
    sig = sm2.sm2_sign_finish(sign_ctx)
    verify_ctx = sm2.sm2_verify_init(key, sm2.SM2_DEFAULT_ID)
    sm2.sm2_verify_update(verify_ctx, msg[:10])
    sm2.sm2_verify_update(verify_ctx, msg[10:])
    assert sm2.sm2_verify_finish(verify_ctx, sig), "流式验签失败"

@test("SM2 快速签名")
def test_sm2_fast_sign():
    key = sm2.sm2_key_generate()
    ctx = sm3.sm3_init()
    sm3.sm3_update(ctx, b"fast sign test")
    dgst = sm3.sm3_finish(ctx)
    fast_priv = sm2.sm2_fast_sign_compute_key(key)
    pre_comp = sm2.sm2_fast_sign_pre_compute()
    r, s = sm2.sm2_fast_sign(fast_priv, pre_comp, dgst)
    assert len(r) == 32 and len(s) == 32

@test("SM2 固定长度签名")
def test_sm2_fixlen_sign():
    key = sm2.sm2_key_generate()
    ctx = sm3.sm3_init()
    sm3.sm3_update(ctx, b"fixlen test")
    dgst = sm3.sm3_finish(ctx)
    sig = sm2.sm2_sign_fixlen(key, dgst, 70)
    assert len(sig) == 70

@test("SM2 底层加密解密 (do_encrypt/do_decrypt)")
def test_sm2_do_encrypt_decrypt():
    key = sm2.sm2_key_generate()
    pt = b"SM2 encryption test"
    ct = sm2.sm2_do_encrypt(key, pt)
    pt2 = sm2.sm2_do_decrypt(key, ct)
    assert pt2 == pt, f"SM2底层解密不匹配: {pt2} != {pt}"

@test("SM2 DER 加密解密")
def test_sm2_encrypt_decrypt():
    key = sm2.sm2_key_generate()
    pt = b"SM2 DER crypto test"
    ct = sm2.sm2_encrypt(key, pt)
    pt2 = sm2.sm2_decrypt(key, ct)
    assert pt2 == pt, "SM2 DER解密不匹配"

@test("SM2 预计算加密")
def test_sm2_pre_comp_encrypt():
    key = sm2.sm2_key_generate()
    pt = b"PreComp test"
    pre = sm2.sm2_encrypt_pre_compute()
    ct = sm2.sm2_do_encrypt_ex(key, pre, pt)
    pt2 = sm2.sm2_do_decrypt(key, ct)
    assert pt2 == pt

@test("SM2 流式加密解密")
def test_sm2_streaming_encrypt():
    key = sm2.sm2_key_generate()
    pt = b"SM2 streaming encryption test"
    enc_ctx = sm2.sm2_encrypt_init()
    sm2.sm2_encrypt_update(enc_ctx, pt[:5])
    sm2.sm2_encrypt_update(enc_ctx, pt[5:])
    ct = sm2.sm2_encrypt_finish(enc_ctx, key)
    dec_ctx = sm2.sm2_decrypt_init()
    sm2.sm2_decrypt_update(dec_ctx, ct)
    pt2 = sm2.sm2_decrypt_finish(dec_ctx, key)
    assert pt2 == pt, f"SM2流式解密不匹配: {pt2} != {pt}"

@test("SM2 ECDH 密钥交换")
def test_sm2_ecdh():
    keyA = sm2.sm2_key_generate()
    keyB = sm2.sm2_key_generate()
    shared_A = sm2.sm2_do_ecdh(keyA, keyB)
    shared_B = sm2.sm2_do_ecdh(keyB, keyA)
    assert len(shared_A) == 32
    assert shared_A == shared_B, "ECDH密钥不一致"

@test("SM2 ECDH 非压缩点")
def test_sm2_ecdh_uncompressed():
    keyA = sm2.sm2_key_generate()
    keyB = sm2.sm2_key_generate()
    shared_A = sm2.sm2_do_ecdh(keyA, keyB)
    pubB = sm2_z256.sm2_z256_point_to_uncompressed_octets(keyB.public_key)
    shared_A2 = sm2.sm2_ecdh(keyA, pubB)
    assert shared_A == shared_A2, "ECDH非压缩点结果不一致"

@test("SM2 签名上下文重置")
def test_sm2_sign_reset():
    key = sm2.sm2_key_generate()
    ctx = sm2.sm2_sign_init(key)
    sm2.sm2_sign_update(ctx, b"AAA")
    sm2.sm2_sign_reset(ctx)
    sm2.sm2_sign_update(ctx, b"BBB")
    sig = sm2.sm2_sign_finish(ctx)
    vctx = sm2.sm2_verify_init(key)
    sm2.sm2_verify_update(vctx, b"BBB")
    assert sm2.sm2_verify_finish(vctx, sig), "重置后签名验签失败"

@test("SM2 加密上下文重置")
def test_sm2_encrypt_reset():
    key = sm2.sm2_key_generate()
    ctx = sm2.sm2_encrypt_init()
    sm2.sm2_encrypt_update(ctx, b"data1")
    sm2.sm2_encrypt_reset(ctx)
    sm2.sm2_encrypt_update(ctx, b"data2")
    ct = sm2.sm2_encrypt_finish(ctx, key)
    dctx = sm2.sm2_decrypt_init()
    sm2.sm2_decrypt_update(dctx, ct)
    pt = sm2.sm2_decrypt_finish(dctx, key)
    assert pt == b"data2", f"重置后加密解密不匹配: {pt}"

@test("SM2 错误签名拒绝")
def test_sm2_wrong_signature():
    key = sm2.sm2_key_generate()
    ctx = sm3.sm3_init()
    sm3.sm3_update(ctx, b"real message")
    dgst = sm3.sm3_finish(ctx)
    sig = sm2.sm2_sign(key, dgst)
    # 用错误摘要验签
    ctx2 = sm3.sm3_init()
    sm3.sm3_update(ctx2, b"wrong message")
    dgst2 = sm3.sm3_finish(ctx2)
    # 用错误摘要验签应该失败
    result = sm2.sm2_verify(key, dgst2, sig)
    assert not result, "错误摘要不应该验签成功"

@test("SM2 明文长度校验")
def test_sm2_plaintext_limit():
    key = sm2.sm2_key_generate()
    try:
        # 超过256字节应该报错
        sm2.sm2_do_encrypt(key, b"A" * 260)
        assert False, "应该拒绝超长明文"
    except (ValueError, NativeError):
        pass

@test("SM2 摘要长度校验")
def test_sm2_digest_len():
    key = sm2.sm2_key_generate()
    try:
        sm2.sm2_do_sign(key, b"short")
        assert False, "应该拒绝非32字节摘要"
    except ValueError:
        pass


# ============================================================
# SM2 Z256 低层数学
# ============================================================
@test("SM2 Z256 基本运算")
def test_sm2_z256_basic():
    a = sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000001")
    b = sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000002")
    c = sm2_z256.sm2_z256_modp_add(a, b)
    assert sm2_z256.sm2_z256_equ_hex(c, "0000000000000000000000000000000000000000000000000000000000000003")

@test("SM2 Z256 乘法和减法")
def test_sm2_z256_mul_sub():
    a = sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000005")
    b = sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000003")
    c = sm2_z256.sm2_z256_modp_sub(a, b)
    assert sm2_z256.sm2_z256_equ_hex(c, "0000000000000000000000000000000000000000000000000000000000000002")

@test("SM2 Z256 字节转换")
def test_sm2_z256_bytes():
    data = bytes(32)
    a = sm2_z256.sm2_z256_from_bytes(data)
    assert sm2_z256.sm2_z256_is_zero(a)
    b = sm2_z256.sm2_z256_to_bytes(a)
    assert b == data

@test("SM2 Z256 比较")
def test_sm2_z256_cmp():
    a = sm2_z256.sm2_z256_set_one()
    b = sm2_z256.sm2_z256_set_zero()
    assert not sm2_z256.sm2_z256_equ(a, b)
    assert sm2_z256.sm2_z256_is_zero(b)
    assert not sm2_z256.sm2_z256_is_zero(a)

@test("SM2 Z256 曲线参数")
def test_sm2_z256_params():
    p = sm2_z256.sm2_z256_prime()
    n = sm2_z256.sm2_z256_order()
    assert p is not None
    assert n is not None

@test("SM2 Z256 点运算")
def test_sm2_z256_points():
    # 生成元
    gen = sm2_z256.sm2_z256_point_mul_generator(
        sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000001"))
    assert sm2_z256.sm2_z256_point_is_on_curve(gen)

@test("SM2 Z256 无穷远点")
def test_sm2_z256_infinity():
    inf = sm2_z256.sm2_z256_point_set_infinity()
    assert sm2_z256.sm2_z256_point_is_at_infinity(inf)

@test("SM2 Z256 点编码")
def test_sm2_z256_point_encoding():
    gen = sm2_z256.sm2_z256_point_mul_generator(
        sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000001"))
    uncomp = sm2_z256.sm2_z256_point_to_uncompressed_octets(gen)
    assert len(uncomp) == 65 and uncomp[0] == 0x04
    comp = sm2_z256.sm2_z256_point_to_compressed_octets(gen)
    assert len(comp) == 33

@test("SM2 Z256 点从字节构造")
def test_sm2_z256_point_from_bytes():
    gen = sm2_z256.sm2_z256_point_mul_generator(
        sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000001"))
    octets = sm2_z256.sm2_z256_point_to_uncompressed_octets(gen)
    P = sm2_z256.sm2_z256_point_from_octets(octets)
    assert sm2_z256.sm2_z256_point_is_on_curve(P)

@test("SM2 Z256 标量乘预计算")
def test_sm2_z256_mul_pre_compute():
    k = sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000003")
    gen = sm2_z256.sm2_z256_point_mul_generator(
        sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000001"))
    pre = sm2_z256.sm2_z256_point_mul_pre_compute(gen)
    R1 = sm2_z256.sm2_z256_point_mul(k, gen)
    R2 = sm2_z256.sm2_z256_point_mul_ex(k, pre)
    assert sm2_z256.sm2_z256_point_equ(R1, R2)

@test("SM2 Z256 点加法")
def test_sm2_z256_point_add():
    k1 = sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000001")
    k2 = sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000002")
    gen = sm2_z256.sm2_z256_point_mul_generator(
        sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000001"))
    P1 = sm2_z256.sm2_z256_point_mul(k1, gen)
    P2 = sm2_z256.sm2_z256_point_mul(k2, gen)
    P3 = sm2_z256.sm2_z256_point_add(P1, P2)
    k3 = sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000003")
    P3_expected = sm2_z256.sm2_z256_point_mul(k3, gen)
    assert sm2_z256.sm2_z256_point_equ(P3, P3_expected)

@test("SM2 Z256 点取负和减法")
def test_sm2_z256_point_neg():
    k = sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000005")
    gen = sm2_z256.sm2_z256_point_mul_generator(
        sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000001"))
    P = sm2_z256.sm2_z256_point_mul(k, gen)
    negP = sm2_z256.sm2_z256_point_neg(P)
    sumP = sm2_z256.sm2_z256_point_add(P, negP)
    assert sm2_z256.sm2_z256_point_is_at_infinity(sumP)

@test("SM2 Z256 随机数")
def test_sm2_z256_rand():
    n = sm2_z256.sm2_z256_order()
    r = sm2_z256.sm2_z256_rand_range(n)
    assert r is not None

@test("SM2 Z256 模逆运算")
def test_sm2_z256_mod_inv():
    a = sm2_z256.sm2_z256_from_hex("0000000000000000000000000000000000000000000000000000000000000003")
    inv_a = sm2_z256.sm2_z256_modn_inv(a)
    one = sm2_z256.sm2_z256_modn_mul(a, inv_a)
    assert sm2_z256.sm2_z256_equ_hex(one, "0000000000000000000000000000000000000000000000000000000000000001")


# ============================================================
# SM9 标识密码
# ============================================================
@test("SM9 签名主密钥生成")
def test_sm9_sign_master_key_gen():
    master = sm9.sm9_sign_master_key_generate()
    assert master is not None

@test("SM9 签名密钥提取")
def test_sm9_sign_key_extract():
    master = sm9.sm9_sign_master_key_generate()
    key = sm9.sm9_sign_master_key_extract_key(master, "alice@test.com")
    assert key is not None

@test("SM9 流式签名验签")
def test_sm9_sign_verify():
    master = sm9.sm9_sign_master_key_generate()
    key = sm9.sm9_sign_master_key_extract_key(master, "alice@test.com")
    ctx = sm9.sm9_sign_init()
    sm9.sm9_sign_update(ctx, b"Hello, SM9!")
    sig = sm9.sm9_sign_finish(ctx, key)
    assert len(sig) > 0
    vctx = sm9.sm9_verify_init()
    sm9.sm9_verify_update(vctx, b"Hello, SM9!")
    assert sm9.sm9_verify_finish(vctx, sig, master, "alice@test.com"), "验签失败"

@test("SM9 流式签名验签（中文标识）")
def test_sm9_sign_verify_cn():
    master = sm9.sm9_sign_master_key_generate()
    key = sm9.sm9_sign_master_key_extract_key(master, "张三@test.com")
    ctx = sm9.sm9_sign_init()
    sm9.sm9_sign_update(ctx, b"SM9 test with Chinese ID")
    sig = sm9.sm9_sign_finish(ctx, key)
    vctx = sm9.sm9_verify_init()
    sm9.sm9_verify_update(vctx, b"SM9 test with Chinese ID")
    assert sm9.sm9_verify_finish(vctx, sig, master, "张三@test.com"), "中文标识验签失败"

@test("SM9 底层签名验签 (do_sign/do_verify)")
def test_sm9_do_sign_verify():
    master = sm9.sm9_sign_master_key_generate()
    key = sm9.sm9_sign_master_key_extract_key(master, "bob@test.com")
    # 低层 do_sign/do_verify 要求上下文已写入 HASH2 前缀 0x02 + 消息，且未 finish
    sm3_ctx = sm3.sm3_init()
    sm3.sm3_update(sm3_ctx, bytes([sm9.SM9_HASH2_PREFIX]))
    sm3.sm3_update(sm3_ctx, b"message for do_sign")
    sig = sm9.sm9_do_sign(key, sm3_ctx)
    sm3_ctx2 = sm3.sm3_init()
    sm3.sm3_update(sm3_ctx2, bytes([sm9.SM9_HASH2_PREFIX]))
    sm3.sm3_update(sm3_ctx2, b"message for do_sign")
    assert sm9.sm9_do_verify(master, "bob@test.com", sm3_ctx2, sig), "底层验签失败"
    # 低层签名应能被标准流式验签接口验证（DER 编码互操作）
    sig_der = sm9.sm9_signature_to_der(sig)
    vctx = sm9.sm9_verify_init()
    sm9.sm9_verify_update(vctx, b"message for do_sign")
    assert sm9.sm9_verify_finish(vctx, sig_der, master, "bob@test.com"), "低层签名与流式验签不互通"

@test("SM9 加密主密钥生成")
def test_sm9_enc_master_key_gen():
    master = sm9.sm9_enc_master_key_generate()
    assert master is not None

@test("SM9 加密密钥提取")
def test_sm9_enc_key_extract():
    master = sm9.sm9_enc_master_key_generate()
    key = sm9.sm9_enc_master_key_extract_key(master, "alice@test.com")
    assert key is not None

@test("SM9 加密解密")
def test_sm9_encrypt_decrypt():
    master = sm9.sm9_enc_master_key_generate()
    key = sm9.sm9_enc_master_key_extract_key(master, "alice@test.com")
    pt = b"SM9 encryption test"
    ct = sm9.sm9_encrypt(master, "alice@test.com", pt)
    pt2 = sm9.sm9_decrypt(key, "alice@test.com", ct)
    assert pt2 == pt, f"SM9解密不匹配: {pt2}"

@test("SM9 底层加密解密 (do_encrypt/do_decrypt)")
def test_sm9_do_encrypt_decrypt():
    master = sm9.sm9_enc_master_key_generate()
    key = sm9.sm9_enc_master_key_extract_key(master, "bob@test.com")
    pt = b"SM9 do_encrypt test"
    C1, c2, c3 = sm9.sm9_do_encrypt(master, "bob@test.com", pt)
    pt2 = sm9.sm9_do_decrypt(key, "bob@test.com", C1, c2, c3)
    assert pt2 == pt

@test("SM9 KEM 密钥封装")
def test_sm9_kem():
    master = sm9.sm9_enc_master_key_generate()
    key = sm9.sm9_enc_master_key_extract_key(master, "alice@test.com")
    kbuf, C = sm9.sm9_kem_encrypt(master, "alice@test.com", 32)
    kbuf2 = sm9.sm9_kem_decrypt(key, "alice@test.com", C, 32)
    assert kbuf == kbuf2, "KEM密钥不一致"

@test("SM9 KEM 不同长度")
def test_sm9_kem_len():
    master = sm9.sm9_enc_master_key_generate()
    key = sm9.sm9_enc_master_key_extract_key(master, "test@test.com")
    kbuf, C = sm9.sm9_kem_encrypt(master, "test@test.com", 16)
    kbuf2 = sm9.sm9_kem_decrypt(key, "test@test.com", C, 16)
    assert kbuf == kbuf2

@test("SM9 密钥交换")
def test_sm9_exchange():
    master = sm9.sm9_exch_master_key_generate()
    keyA = sm9.sm9_exch_master_key_extract_key(master, "alice@test.com")
    keyB = sm9.sm9_exch_master_key_extract_key(master, "bob@test.com")
    RA, rA = sm9.sm9_exch_step_1A(master, "bob@test.com")
    RB, skB = sm9.sm9_exch_step_1B(master, "alice@test.com", "bob@test.com", keyB, RA)
    skA = sm9.sm9_exch_step_2A(master, "alice@test.com", "bob@test.com", keyA, rA, RA, RB)
    assert skA == skB, "密钥交换不一致"

@test("SM9 错误标识验签失败")
def test_sm9_wrong_id_verify():
    master = sm9.sm9_sign_master_key_generate()
    key = sm9.sm9_sign_master_key_extract_key(master, "alice@test.com")
    ctx = sm9.sm9_sign_init()
    sm9.sm9_sign_update(ctx, b"test")
    sig = sm9.sm9_sign_finish(ctx, key)
    vctx = sm9.sm9_verify_init()
    sm9.sm9_verify_update(vctx, b"test")
    # 用错误的标识验签
    result = sm9.sm9_verify_finish(vctx, sig, master, "bob@test.com")
    assert not result, "错误标识不应该验签成功"

@test("SM9 z256_hash1")
def test_sm9_hash1():
    h1 = sm9.sm9_z256_hash1("alice@test.com", sm9.SM9_HID_SIGN)
    assert h1 is not None

@test("SM9 OID")
def test_sm9_oid():
    name = sm9.sm9_oid_name(0)
    # OID 0 可能不存在，返回None也是正常的
    assert name is None or (isinstance(name, str) and len(name) > 0)


# ============================================================
# SM9 Z256 低层数学
# ============================================================
@test("SM9 Z256 基本运算")
def test_sm9_z256_basic():
    a = sm9_z256.z256_from_hex("0000000000000000000000000000000000000000000000000000000000000001")
    b = sm9_z256.z256_from_hex("0000000000000000000000000000000000000000000000000000000000000002")
    c = sm9_z256.z256_modp_add(a, b)
    assert sm9_z256.z256_equ_hex(c, "0000000000000000000000000000000000000000000000000000000000000003")

@test("SM9 Z256 字节转换")
def test_sm9_z256_bytes():
    a = sm9_z256.z256_set_zero()
    assert sm9_z256.z256_is_zero(a)
    b = sm9_z256.z256_to_bytes(a)
    assert b == bytes(32)

@test("SM9 Z256 十六进制")
def test_sm9_z256_hex():
    a = sm9_z256.z256_from_hex("0000000000000000000000000000000000000000000000000000000000000001")
    h = sm9_z256.z256_to_hex(a)
    assert len(h) == 64

@test("SM9 Z256 比较")
def test_sm9_z256_cmp():
    a = sm9_z256.z256_set_one()
    b = sm9_z256.z256_set_zero()
    assert sm9_z256.z256_cmp(a, b) > 0
    assert sm9_z256.z256_cmp(b, a) < 0

@test("SM9 Z256 模运算")
def test_sm9_z256_mod():
    a = sm9_z256.z256_from_hex("0000000000000000000000000000000000000000000000000000000000000005")
    b = sm9_z256.z256_from_hex("0000000000000000000000000000000000000000000000000000000000000003")
    c = sm9_z256.z256_modn_sub(a, b)
    assert sm9_z256.z256_equ_hex(c, "0000000000000000000000000000000000000000000000000000000000000002")

@test("SM9 Fp2 运算")
def test_sm9_fp2():
    a = sm9_z256.fp2_set_one()
    assert sm9_z256.fp2_is_one(a)
    b = sm9_z256.fp2_rand()
    c = sm9_z256.fp2_add(a, b)
    assert not sm9_z256.fp2_equ(c, b)

@test("SM9 Fp4 运算")
def test_sm9_fp4():
    a = sm9_z256.fp4_rand()
    b = sm9_z256.fp4_rand()
    c = sm9_z256.fp4_add(a, b)
    assert not sm9_z256.fp4_is_zero(c) or (sm9_z256.fp4_is_zero(a) and sm9_z256.fp4_is_zero(b))

@test("SM9 Fp12 运算")
def test_sm9_fp12():
    one = sm9_z256.fp12_set_one()
    a = sm9_z256.fp12_rand()
    b = sm9_z256.fp12_mul(a, one)
    assert sm9_z256.fp12_equ(a, b)

@test("SM9 G1 生成元")
def test_sm9_g1_generator():
    P1 = sm9_z256.z256_generator()
    assert sm9_z256.z256_point_is_on_curve(P1)

@test("SM9 G2 生成元")
def test_sm9_g2_generator():
    P2 = sm9_z256.z256_twist_generator()
    assert sm9_z256.z256_twist_point_is_on_curve(P2)

@test("SM9 G1 点运算")
def test_sm9_g1_ops():
    P1 = sm9_z256.z256_generator()
    P2 = sm9_z256.z256_point_dbl(P1)
    assert sm9_z256.z256_point_is_on_curve(P2)
    P3 = sm9_z256.z256_point_add(P1, P2)
    assert sm9_z256.z256_point_is_on_curve(P3)

@test("SM9 G2 点运算")
def test_sm9_g2_ops():
    P2 = sm9_z256.z256_twist_generator()
    Q = sm9_z256.z256_twist_point_dbl(P2)
    assert sm9_z256.z256_twist_point_is_on_curve(Q)

@test("SM9 G1 标量乘")
def test_sm9_g1_scalar_mul():
    k = sm9_z256.z256_from_hex("0000000000000000000000000000000000000000000000000000000000000003")
    P1 = sm9_z256.z256_generator()
    R = sm9_z256.z256_point_mul(k, P1)
    assert sm9_z256.z256_point_is_on_curve(R)

@test("SM9 G2 标量乘")
def test_sm9_g2_scalar_mul():
    k = sm9_z256.z256_from_hex("0000000000000000000000000000000000000000000000000000000000000003")
    P2 = sm9_z256.z256_twist_generator()
    R = sm9_z256.z256_twist_point_mul(k, P2)
    assert sm9_z256.z256_twist_point_is_on_curve(R)

@test("SM9 配对运算")
def test_sm9_pairing():
    P1 = sm9_z256.z256_generator()
    P2 = sm9_z256.z256_twist_generator()
    pairing = sm9_z256.z256_pairing(P2, P1)
    assert pairing is not None

@test("SM9 G1 点编码")
def test_sm9_g1_encoding():
    P1 = sm9_z256.z256_generator()
    octets = sm9_z256.z256_point_to_uncompressed_octets(P1)
    assert len(octets) == 65 and octets[0] == 0x04
    Q = sm9_z256.z256_point_from_uncompressed_octets(octets)
    assert sm9_z256.z256_point_equ(P1, Q)

@test("SM9 G2 点编码")
def test_sm9_g2_encoding():
    P2 = sm9_z256.z256_twist_generator()
    octets = sm9_z256.z256_twist_point_to_uncompressed_octets(P2)
    assert len(octets) == 129 and octets[0] == 0x04

@test("SM9 最终求幂")
def test_sm9_final_exponent():
    P1 = sm9_z256.z256_generator()
    P2 = sm9_z256.z256_twist_generator()
    f = sm9_z256.z256_pairing(P2, P1)
    r = sm9_z256.z256_final_exponent(f)
    assert r is not None

@test("SM9 Fp12 序列化")
def test_sm9_fp12_serialize():
    a = sm9_z256.fp12_rand()
    data = sm9_z256.fp12_to_bytes(a)
    assert len(data) == 384
    b = sm9_z256.fp12_from_bytes(data)
    assert sm9_z256.fp12_equ(a, b)


# ============================================================
# ZUC 祖冲之序列密码
# ============================================================
@test("ZUC-128 基本加密解密")
def test_zuc_basic():
    key = rand_bytes(16)
    iv = rand_bytes(16)
    state = zuc.ZUC_STATE()
    zuc.zuc_init(state, key, iv)
    pt = b"Hello, ZUC-128! This is a test message for ZUC stream cipher."
    ct = zuc.zuc_encrypt(state, pt)
    state2 = zuc.ZUC_STATE()
    zuc.zuc_init(state2, key, iv)
    pt2 = zuc.zuc_encrypt(state2, ct)
    assert pt2 == pt, "ZUC解密不匹配"

@test("ZUC-128 密钥流生成")
def test_zuc_keystream():
    key = rand_bytes(16)
    iv = rand_bytes(16)
    state = zuc.ZUC_STATE()
    zuc.zuc_init(state, key, iv)
    ks = zuc.zuc_generate_keystream(state, 10)
    assert len(ks) == 40  # 10 words * 4 bytes
    state_kw = zuc.ZUC_STATE()
    zuc.zuc_init(state_kw, key, iv)
    kw = zuc.zuc_generate_keyword(state_kw)
    assert kw.to_bytes(4, "big") == ks[:4], "密钥流字序应为大端"
    state_enc = zuc.ZUC_STATE()
    zuc.zuc_init(state_enc, key, iv)
    assert zuc.zuc_encrypt(state_enc, b"\x00" * 40) == ks, "密钥流应与全零加密输出一致"

@test("ZUC-128 单个密钥字")
def test_zuc_keyword():
    key = rand_bytes(16)
    iv = rand_bytes(16)
    state = zuc.ZUC_STATE()
    zuc.zuc_init(state, key, iv)
    kw = zuc.zuc_generate_keyword(state)
    assert isinstance(kw, int)

@test("ZUC-128 流式加密")
def test_zuc_streaming():
    key = rand_bytes(16)
    iv = rand_bytes(16)
    pt = b"ZUC streaming test message!"
    zuc_ctx = zuc.Zuc(key, iv)
    ct1 = zuc_ctx.update(pt[:10])
    ct2 = zuc_ctx.update(pt[10:])
    ct3 = zuc_ctx.finish()
    ct = ct1 + ct2 + ct3
    zuc_ctx2 = zuc.Zuc(key, iv)
    pt1 = zuc_ctx2.update(ct)
    pt2 = zuc_ctx2.finish()
    assert pt1 + pt2 == pt, "ZUC流式解密不匹配"

@test("ZUC-128 MAC")
def test_zuc_mac():
    key = rand_bytes(16)
    iv = rand_bytes(16)
    msg = b"Message for MAC"
    ctx = zuc.ZUC_MAC_CTX()
    zuc.zuc_mac_init(ctx, key, iv)
    mac = zuc.zuc_mac_finish(ctx, msg, len(msg) * 8)
    assert len(mac) == 4
    ctx2 = zuc.ZUC_MAC_CTX()
    zuc.zuc_mac_init(ctx2, key, iv)
    zuc.zuc_mac_update(ctx2, msg[:5])
    mac2 = zuc.zuc_mac_finish(ctx2, msg[5:], (len(msg) - 5) * 8)
    assert mac2 == mac, "分段 MAC 应与一次性 MAC 一致"

@test("ZUC-128 MAC 便捷类")
def test_zuc_mac_class():
    key = rand_bytes(16)
    iv = rand_bytes(16)
    msg = b"Test MAC"
    obj = zuc.ZucMac(key, iv)
    obj.update(msg)
    mac = obj.finish(b"", 0)
    assert len(mac) == 4
    ctx = zuc.ZUC_MAC_CTX()
    zuc.zuc_mac_init(ctx, key, iv)
    assert mac == zuc.zuc_mac_finish(ctx, msg, len(msg) * 8)

@test("ZUC-128 EEA 加密")
def test_zuc_eea():
    key = rand_bytes(16)
    input_words = [0x01234567, 0x89ABCDEF, 0x01234567, 0x89ABCDEF]
    nbits = len(input_words) * 32
    output = zuc.zuc_eea_encrypt(input_words, nbits, key, 0x12345678, 5, 0)
    recovered = zuc.zuc_eea_encrypt(output, nbits, key, 0x12345678, 5, 0)
    assert recovered == input_words, "EEA解密不匹配"

@test("ZUC-128 EIA 完整性")
def test_zuc_eia():
    key = rand_bytes(16)
    data = [0x01234567, 0x89ABCDEF, 0x01234567, 0x89ABCDEF]
    nbits = len(data) * 32
    mac = zuc.zuc_eia_generate_mac(data, nbits, key, 0x12345678, 5, 0)
    assert isinstance(mac, int)

@test("ZUC-256 密钥流生成")
def test_zuc256_keystream():
    key = rand_bytes(32)
    iv = rand_bytes(23)
    state = zuc.ZUC_STATE()
    zuc.zuc256_init(state, key, iv)
    ks = zuc.zuc256_generate_keystream(state, 8)
    assert len(ks) == 32
    state_kw = zuc.ZUC_STATE()
    zuc.zuc256_init(state_kw, key, iv)
    kw = zuc.zuc256_generate_keyword(state_kw)
    assert kw.to_bytes(4, "big") == ks[:4], "ZUC-256 密钥流字序应为大端"

@test("ZUC-256 单个密钥字")
def test_zuc256_keyword():
    key = rand_bytes(32)
    iv = rand_bytes(23)
    state = zuc.ZUC_STATE()
    zuc.zuc256_init(state, key, iv)
    kw = zuc.zuc256_generate_keyword(state)
    assert isinstance(kw, int)

@test("ZUC-256 MAC 32位")
def test_zuc256_mac32():
    key = rand_bytes(32)
    iv = rand_bytes(23)
    msg = b"ZUC-256 MAC test"
    ctx = zuc.ZUC256_MAC_CTX()
    zuc.zuc256_mac_init(ctx, key, iv, 32)
    zuc.zuc256_mac_update(ctx, msg)
    mac = zuc.zuc256_mac_finish(ctx, b"", 0, 4)
    assert len(mac) == 4
    ctx2 = zuc.ZUC256_MAC_CTX()
    zuc.zuc256_mac_init(ctx2, key, iv, 32)
    assert mac == zuc.zuc256_mac_finish(ctx2, msg, len(msg) * 8, 4)

@test("ZUC-256 MAC 64位")
def test_zuc256_mac64():
    key = rand_bytes(32)
    iv = rand_bytes(23)
    msg = b"ZUC-256 MAC test"
    ctx = zuc.ZUC256_MAC_CTX()
    zuc.zuc256_mac_init(ctx, key, iv, 64)
    zuc.zuc256_mac_update(ctx, msg)
    mac = zuc.zuc256_mac_finish(ctx, b"", 0, 8)
    assert len(mac) == 8
    ctx2 = zuc.ZUC256_MAC_CTX()
    zuc.zuc256_mac_init(ctx2, key, iv, 64)
    assert mac == zuc.zuc256_mac_finish(ctx2, msg, len(msg) * 8, 8)

@test("ZUC-256 MAC 128位")
def test_zuc256_mac128():
    key = rand_bytes(32)
    iv = rand_bytes(23)
    msg = b"ZUC-256 MAC test"
    ctx = zuc.ZUC256_MAC_CTX()
    zuc.zuc256_mac_init(ctx, key, iv, 128)
    zuc.zuc256_mac_update(ctx, msg)
    mac = zuc.zuc256_mac_finish(ctx, b"", 0, 16)
    assert len(mac) == 16
    ctx2 = zuc.ZUC256_MAC_CTX()
    zuc.zuc256_mac_init(ctx2, key, iv, 128)
    assert mac == zuc.zuc256_mac_finish(ctx2, msg, len(msg) * 8, 16)

@test("ZUC-256 MAC 便捷类")
def test_zuc256_mac_class():
    key = rand_bytes(32)
    iv = rand_bytes(23)
    msg = b"ZUC-256 MAC class test"
    obj = zuc.Zuc256Mac(key, iv, 128)
    obj.update(msg)
    mac = obj.finish(b"", 0)
    assert len(mac) == 16
    ctx = zuc.ZUC256_MAC_CTX()
    zuc.zuc256_mac_init(ctx, key, iv, 128)
    assert mac == zuc.zuc256_mac_finish(ctx, msg, len(msg) * 8, 16)

@test("ZUC 密钥长度校验")
def test_zuc_key_len():
    state = zuc.ZUC_STATE()
    try:
        zuc.zuc_init(state, b"short", bytes(16))
        assert False, "应拒绝短密钥"
    except ValueError:
        pass

@test("ZUC IV长度校验")
def test_zuc_iv_len():
    state = zuc.ZUC_STATE()
    try:
        zuc.zuc_init(state, bytes(16), b"short")
        assert False, "应拒绝短IV"
    except ValueError:
        pass


# ============================================================
# 回归测试：边界、兼容性与缺陷覆盖
# ============================================================
@test("回归: SM9 Z256 to_hex/to_bits 无缓冲越界")
def test_reg_z256_to_hex_bits():
    import ctypes
    for i in range(1, 50):
        a = (ctypes.c_uint64 * 4)(i, i + 1, i + 2, i + 3)
        h = sm9_z256.z256_to_hex(a)
        b = sm9_z256.z256_to_bits(a)
        assert len(h) == 64, f"hex长度应为64，实际{len(h)}"
        assert len(b) == 256, f"bits长度应为256，实际{len(b)}"

@test("回归: SM2_CIPHERTEXT 结构布局")
def test_reg_sm2_ciphertext_layout():
    import ctypes
    assert ctypes.sizeof(sm2.SM2_CIPHERTEXT) == 352
    assert sm2.SM2_CIPHERTEXT.ciphertext.offset == 97
    key = sm2.sm2_key_generate()
    pt = b"ABCDEFGHIJKLMNOPQRS"
    pre = sm2.sm2_encrypt_pre_compute()
    for ct in (sm2.sm2_do_encrypt(key, pt), sm2.sm2_do_encrypt_ex(key, pre, pt)):
        assert ct.ciphertext_size == len(pt), f"ciphertext_size异常: {ct.ciphertext_size}"
        assert sm2.sm2_do_decrypt(key, ct) == pt

@test("回归: sm2_z256_point_to_der 往返")
def test_reg_point_to_der():
    P = sm2_z256.sm2_z256_point_mul_generator(
        sm2_z256.sm2_z256_from_hex("00" * 31 + "02"))
    der = sm2_z256.sm2_z256_point_to_der(P)
    assert 0 < len(der) <= 67
    P2 = sm2_z256.sm2_z256_point_from_der(der)
    assert sm2_z256.sm2_z256_point_equ(P, P2)
    # 兼容别名与官方 get_xy 返回一致
    x1, y1 = sm2_z256.sm2_z256_point_get_xy(P)
    x2, y2 = sm2_z256.sm2_z256_point_get_affine(P)
    assert list(x1) == list(x2) and list(y1) == list(y2)

@test("回归: copy_conditional 原地语义与两参数调用兼容")
def test_reg_copy_conditional():
    from ctypes import c_uint64
    src = (c_uint64 * 4)(1, 0, 0, 0)
    dst = (c_uint64 * 4)(9, 9, 9, 9)
    sm2_z256.sm2_z256_copy_conditional(dst, src, 0)
    assert list(dst) == [9, 9, 9, 9]
    ret = sm2_z256.sm2_z256_copy_conditional(dst, src, 1)
    assert list(dst) == [1, 0, 0, 0] and list(ret) == [1, 0, 0, 0]

    s9 = sm9_z256.z256_from_hex("00" * 31 + "01")
    d9 = (c_uint64 * 4)(9, 9, 9, 9)
    sm9_z256.z256_copy_conditional(d9, s9, 0)
    assert list(d9) == [9, 9, 9, 9]
    sm9_z256.z256_copy_conditional(d9, s9, 1)
    assert list(d9) == [1, 0, 0, 0]
    # 两参数位置形式与关键字形式
    old = sm9_z256.z256_copy_conditional(s9, 1)
    assert list(old) == [1, 0, 0, 0]
    old_kw = sm9_z256.z256_copy_conditional(a=s9, move=1)
    assert list(old_kw) == [1, 0, 0, 0]
    old_kw0 = sm9_z256.z256_copy_conditional(a=s9, move=0)
    assert list(old_kw0) == [0, 0, 0, 0]

@test("回归: ZUC 32位返回值按无符号解析")
def test_reg_zuc_unsigned():
    state = zuc.ZUC_STATE()
    zuc.zuc_init(state, rand_bytes(16), rand_bytes(16))
    for _ in range(200):
        v = zuc.zuc_generate_keyword(state)
        assert 0 <= v <= 0xFFFFFFFF, f"ZUC密钥字越界: {v}"

    state256 = zuc.ZUC_STATE()
    zuc.zuc256_init(state256, rand_bytes(32), rand_bytes(23))
    for _ in range(200):
        v = zuc.zuc256_generate_keyword(state256)
        assert 0 <= v <= 0xFFFFFFFF, f"ZUC-256密钥字越界: {v}"

    key = rand_bytes(16)
    for i in range(50):
        m = zuc.zuc_eia_generate_mac([1, 2, 3, 4], 128, key, i, 1, 0)
        assert 0 <= m <= 0xFFFFFFFF, f"EIA MAC越界: {m}"

@test("回归: 结构体字段类型与C一致")
def test_reg_struct_field_types():
    assert zuc.ZUC256_MAC_CTX.macbits.size == 4
    ctx = zuc.Zuc256Mac(rand_bytes(32), rand_bytes(23), 64)
    assert ctx.ctx.macbits == 64
    assert sm2.SM2_SIGN_CTX.num_pre_comp.size == 4

@test("回归: ZUC-256 MAC finish 缓冲区大小校验")
def test_reg_zuc256_mac_size_guard():
    ctx = zuc.ZUC256_MAC_CTX()
    zuc.zuc256_mac_init(ctx, rand_bytes(32), rand_bytes(23), 128)
    try:
        zuc.zuc256_mac_finish(ctx, b"abc", 24, 4)
        assert False, "过小的mac_size应抛ValueError"
    except ValueError:
        pass
    # 校验失败不应破坏ctx，省略mac_size时按ctx.macbits返回16字节
    mac = zuc.zuc256_mac_finish(ctx, b"abc", 24)
    assert len(mac) == 16

@test("回归: SM4 IV/CTR长度校验")
def test_reg_sm4_iv_validation():
    key = rand_bytes(16)
    k = sm4.sm4_set_encrypt_key(key)
    calls = [
        lambda: sm4.sm4_cbc_encrypt_init(key, b"\x01\x02"),
        lambda: sm4.sm4_cbc_decrypt_init(key, b"\x01\x02"),
        lambda: sm4.sm4_ctr_encrypt_init(key, b"\x01\x02"),
        lambda: sm4.sm4_ctr32_encrypt_init(key, b"\x01\x02"),
        lambda: sm4.sm4_cbc_encrypt_blocks(k, b"\x01\x02", b"A" * 16),
        lambda: sm4.sm4_cbc_decrypt_blocks(k, b"\x01\x02", b"A" * 16),
        lambda: sm4.sm4_ctr_encrypt_blocks(k, b"\x01\x02", b"A" * 16),
        lambda: sm4.sm4_ctr32_encrypt_blocks(k, b"\x01\x02", b"A" * 16),
        lambda: sm4.sm4_cbc_padding_encrypt(k, b"\x01\x02", b"A" * 16),
        lambda: sm4.sm4_cbc_padding_decrypt(k, b"\x01\x02", b"A" * 16),
        lambda: sm4.sm4_ctr_encrypt(k, b"\x01\x02", b"A" * 16),
        lambda: sm4.sm4_ctr32_encrypt(k, b"\x01\x02", b"A" * 16),
    ]
    for call in calls:
        try:
            call()
            assert False, "短IV应抛ValueError"
        except ValueError:
            pass

@test("回归: SM4 批量数据对齐与GCM密钥长度校验")
def test_reg_sm4_alignment_gcm_key():
    key = rand_bytes(16)
    k = sm4.sm4_set_encrypt_key(key)
    iv = rand_bytes(16)
    for call in [
        lambda: sm4.sm4_encrypt_blocks(k, b"A" * 17),
        lambda: sm4.sm4_cbc_encrypt_blocks(k, iv, b"A" * 17),
        lambda: sm4.sm4_cbc_decrypt_blocks(k, iv, b"A" * 17),
        lambda: sm4.sm4_ctr_encrypt_blocks(k, iv, b"A" * 17),
        lambda: sm4.sm4_ctr32_encrypt_blocks(k, iv, b"A" * 17),
    ]:
        try:
            call()
            assert False, "非16字节倍数应抛ValueError"
        except ValueError:
            pass
    try:
        sm4.sm4_gcm_encrypt_init(b"\x01" * 4, 16, b"\x00" * 12, b"", 16)
        assert False, "密钥长度不足应抛ValueError"
    except ValueError:
        pass
    try:
        sm4.sm4_gcm_decrypt_init(b"\x01" * 16, 32, b"\x00" * 12, b"", 16)
        assert False, "keylen非16应抛ValueError"
    except ValueError:
        pass

@test("回归: sm3_compress_blocks 支持tuple并校验长度")
def test_reg_sm3_compress_tuple():
    iv = [0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
          0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E]
    res_tuple = sm3.sm3_compress_blocks(tuple(iv), bytes(64), 1)
    assert isinstance(res_tuple, tuple) and len(res_tuple) == 8
    lst = list(iv)
    sm3.sm3_compress_blocks(lst, bytes(64), 1)
    assert tuple(lst) == res_tuple
    for call in [
        lambda: sm3.sm3_compress_blocks(list(iv), bytes(63), 1),
        lambda: sm3.sm3_compress_blocks(tuple(iv[:7]), bytes(64), 1),
        lambda: sm3.sm3_compress_blocks(list(iv), bytes(64), -1),
    ]:
        try:
            call()
            assert False, "非法参数应抛ValueError"
        except ValueError:
            pass

@test("回归: sm2_key_set_private_key 支持32字节bytes")
def test_reg_sm2_set_private_key_bytes():
    key = sm2.sm2_key_generate()
    raw = sm2_z256.sm2_z256_to_bytes(key.private_key)
    k2 = sm2.SM2_KEY()
    sm2.sm2_key_set_private_key(k2, raw)
    assert sm2.sm2_public_key_equ(key, k2) == 1, "bytes私钥与limbs私钥推导公钥不一致"
    k3 = sm2.SM2_KEY()
    sm2.sm2_key_set_private_key(k3, key.private_key)
    assert sm2.sm2_public_key_equ(key, k3) == 1
    for bad in (b"\x01" * 31, b"\x01" * 33):
        try:
            sm2.sm2_key_set_private_key(sm2.SM2_KEY(), bad)
            assert False, "错误长度私钥应抛ValueError"
        except ValueError:
            pass

@test("回归: sm2_z256_from_hex 输入校验")
def test_reg_sm2_z256_from_hex_validation():
    r = sm2_z256.sm2_z256_from_hex("00" * 31 + "01")
    assert sm2_z256.sm2_z256_equ_hex(r, "00" * 31 + "01")
    for bad in ("ff", "0" * 63, "0" * 65, "zz" * 32, "0_" * 32, 123):
        try:
            sm2_z256.sm2_z256_from_hex(bad)
            assert False, f"非法hex应抛ValueError: {bad!r}"
        except ValueError:
            pass

@test("回归: SM9 密钥交换支持自定义klen")
def test_reg_sm9_exchange_klen():
    master = sm9.sm9_exch_master_key_generate()
    keyA = sm9.sm9_exch_master_key_extract_key(master, "alice@test.com")
    keyB = sm9.sm9_exch_master_key_extract_key(master, "bob@test.com")
    RA, rA = sm9.sm9_exch_step_1A(master, "bob@test.com")
    RB, skB = sm9.sm9_exch_step_1B(
        master, "alice@test.com", "bob@test.com", keyB, RA, klen=16)
    skA = sm9.sm9_exch_step_2A(
        master, "alice@test.com", "bob@test.com", keyA, rA, RA, RB, klen=16)
    assert len(skA) == 16 and len(skB) == 16 and skA == skB

@test("回归: error.ValueError 为内建ValueError")
def test_reg_error_valueerror_alias():
    from GmLLC import error as err_mod
    assert err_mod.ValueError is ValueError

@test("回归: SM2 DER/PEM/print 扩展接口")
def test_reg_sm2_der_pem_print():
    k = sm2.sm2_key_generate()
    d = sm2.sm2_private_key_to_der(k)
    k2 = sm2.sm2_key_generate()
    sm2.sm2_private_key_from_der(k2, d)
    assert sm2.sm2_private_key_to_der(k2) == d
    pi = sm2.sm2_private_key_info_to_der(k)
    k3 = sm2.sm2_key_generate()
    sm2.sm2_private_key_info_from_der(k3, pi)
    assert sm2.sm2_private_key_info_to_der(k3) == pi
    ed = sm2.sm2_private_key_info_encrypt_to_der(k, "pw123")
    k4 = sm2.sm2_key_generate()
    sm2.sm2_private_key_info_decrypt_from_der(k4, "pw123", ed)
    assert sm2.sm2_private_key_to_der(k4) == d
    # PEM 往返
    assert sm2.sm2_private_key_to_der(
        sm2.sm2_private_key_from_pem(sm2.sm2_private_key_to_pem(k))) == d
    assert sm2.sm2_private_key_to_der(
        sm2.sm2_private_key_info_from_pem(sm2.sm2_private_key_info_to_pem(k))) == d
    assert sm2.sm2_public_key_equ(
        sm2.sm2_public_key_info_from_pem(sm2.sm2_public_key_info_to_pem(k)), k) == 1
    assert sm2.sm2_private_key_to_der(
        sm2.sm2_private_key_info_decrypt_from_pem(
            "pw123", sm2.sm2_private_key_info_encrypt_to_pem(k, "pw123"))) == d
    # DER 编解码
    r, s = sm2.sm2_do_sign(k, b"\x11" * 32)
    sigder = sm2.sm2_signature_to_der(r, s)
    assert sm2.sm2_signature_from_der(sigder) == (r, s)
    ct = sm2.sm2_do_encrypt(k, b"hello")
    ct2 = sm2.sm2_ciphertext_from_der(sm2.sm2_ciphertext_to_der(ct))
    assert sm2.sm2_do_decrypt(k, ct2) == b"hello"
    sm2.sm2_public_key_algor_from_der(sm2.sm2_public_key_algor_to_der())
    # print
    assert sm2.sm2_key_print(k) and sm2.sm2_public_key_print(k)
    assert sm2.sm2_private_key_print(d)
    assert sm2.sm2_private_key_info_print(pi)
    assert sm2.sm2_signature_print(sigder) and sm2.sm2_ciphertext_print(sm2.sm2_encrypt(k, b"hello"))

@test("回归: SM3 HKDF 扩展接口")
def test_reg_sm3_hkdf():
    prk = sm3.sm3_hkdf_extract(b"salt", b"ikm")
    assert len(prk) == 32
    okm = sm3.sm3_hkdf_expand(prk, b"info", 42)
    assert len(okm) == 42
    assert okm == sm3.sm3_hkdf_expand(prk, b"info", 42)
    assert sm3.sm3_hkdf_expand(prk, b"", 0) == b""

@test("回归: SM4 GF128/GHASH/ECB/OFB/CFB/CCM/XTS 扩展接口")
def test_reg_sm4_new_modes():
    a = sm4.gf128_from_bytes(bytes(range(16)))
    assert sm4.gf128_to_bytes(a) == bytes(range(16))
    assert sm4.gf128_equ_hex(a, bytes(range(16)).hex())
    assert sm4.gf128_to_bytes(sm4.gf128_mul(a, sm4.gf128_set_one())) == bytes(range(16))
    assert sm4.gf128_to_bytes(sm4.gf128_add(a, a)) == b"\x00" * 16
    assert sm4.gf128_print(a)
    # GHASH 一次性与流式一致
    h = bytes(range(16))
    g1 = sm4.ghash(h, b"aad", b"ciphertext")
    ctx = sm4.ghash_init(h, b"aad")
    sm4.ghash_update(ctx, b"cipher")
    sm4.ghash_update(ctx, b"text")
    assert sm4.ghash_finish(ctx) == g1
    key = bytes(range(16))
    pt = bytes(range(16)) * 3
    # ECB 流式
    ec = sm4.sm4_ecb_encrypt_init(key)
    ct = sm4.sm4_ecb_encrypt_update(ec, pt[:7]) + sm4.sm4_ecb_encrypt_update(ec, pt[7:]) + sm4.sm4_ecb_encrypt_finish(ec)
    dc = sm4.sm4_ecb_decrypt_init(key)
    assert sm4.sm4_ecb_decrypt_update(dc, ct) + sm4.sm4_ecb_decrypt_finish(dc) == pt
    # OFB
    ko = sm4.sm4_set_encrypt_key(key)
    iv = bytes(range(16))
    _, c1 = sm4.sm4_ofb_encrypt(ko, iv, pt)
    assert sm4.sm4_ofb_encrypt(ko, iv, c1)[1] == pt
    # CFB 1/8/16 字节
    for sb in (1, 8, 16):
        _, c2 = sm4.sm4_cfb_encrypt(ko, sb, iv, pt)
        assert sm4.sm4_cfb_decrypt(ko, sb, iv, c2)[1] == pt
    # CCM
    for ivlen in (7, 12, 13):
        civ = bytes(range(ivlen))
        c3, tag = sm4.sm4_ccm_encrypt(ko, civ, b"aad", pt, 16)
        assert sm4.sm4_ccm_decrypt(ko, civ, b"aad", c3, tag) == pt
    # XTS 一次性与流式
    k32 = bytes(range(32))
    k1e = sm4.sm4_set_encrypt_key(k32[:16])
    k1d = sm4.sm4_set_decrypt_key(k32[:16])
    k2e = sm4.sm4_set_encrypt_key(k32[16:])
    tw = bytes(range(16))
    data = bytes(range(64))
    xc = sm4.sm4_xts_encrypt(k1e, k2e, tw, data)
    assert sm4.sm4_xts_decrypt(k1d, k2e, tw, xc) == data
    xe = sm4.sm4_xts_encrypt_init(k32, tw, 64)
    xc2 = sm4.sm4_xts_encrypt_update(xe, data) + sm4.sm4_xts_encrypt_finish(xe)
    xd = sm4.sm4_xts_decrypt_init(k32, tw, 64)
    assert sm4.sm4_xts_decrypt_update(xd, xc2) + sm4.sm4_xts_decrypt_finish(xd) == data

@test("回归: SM9 DER/PEM/bytes/print 扩展接口")
def test_reg_sm9_der_pem_print():
    m = sm9.sm9_sign_master_key_generate()
    mpk_b = sm9.sm9_sign_master_public_key_to_bytes(m)
    assert sm9.sm9_sign_master_public_key_to_bytes(
        sm9.sm9_sign_master_public_key_from_bytes(mpk_b)) == mpk_b
    md = sm9.sm9_sign_master_key_to_der(m)
    m2 = sm9.sm9_sign_master_key_from_der(md)
    assert sm9.sm9_sign_master_key_to_der(m2) == md
    m3 = sm9.sm9_sign_master_key_info_decrypt_from_der(
        "pw", sm9.sm9_sign_master_key_info_encrypt_to_der(m, "pw"))
    assert sm9.sm9_sign_master_public_key_to_bytes(m3) == mpk_b
    m4 = sm9.sm9_sign_master_key_info_decrypt_from_pem(
        "pw", sm9.sm9_sign_master_key_info_encrypt_to_pem(m, "pw"))
    assert sm9.sm9_sign_master_public_key_to_bytes(m4) == mpk_b
    m5 = sm9.SM9_SIGN_MASTER_KEY()
    sm9.sm9_sign_master_public_key_from_der(m5, sm9.sm9_sign_master_public_key_to_der(m))
    assert sm9.sm9_sign_master_public_key_to_bytes(m5) == mpk_b
    m6 = sm9.sm9_sign_master_public_key_from_pem(sm9.sm9_sign_master_public_key_to_pem(m))
    assert sm9.sm9_sign_master_public_key_to_bytes(m6) == mpk_b
    sk = sm9.sm9_sign_master_key_extract_key(m, "alice")
    skd = sm9.sm9_sign_key_to_der(sk)
    assert sm9.sm9_sign_key_to_der(sm9.sm9_sign_key_from_der(skd)) == skd
    assert sm9.sm9_sign_key_to_der(sm9.sm9_sign_key_info_decrypt_from_der(
        "pw", sm9.sm9_sign_key_info_encrypt_to_der(sk, "pw"))) == skd
    assert sm9.sm9_sign_key_to_der(sm9.sm9_sign_key_info_decrypt_from_pem(
        "pw", sm9.sm9_sign_key_info_encrypt_to_pem(sk, "pw"))) == skd
    sc = sm9.sm9_sign_init()
    sm9.sm9_sign_update(sc, b"msg")
    sig = sm9.sm9_sign_finish(sc, sk)
    vc = sm9.sm9_verify_init()
    sm9.sm9_verify_update(vc, b"msg")
    assert sm9.sm9_verify_finish(vc, sig, m6, "alice")
    # 加密主密钥/密钥
    em = sm9.sm9_enc_master_key_generate()
    eb = sm9.sm9_enc_master_public_key_to_bytes(em)
    assert sm9.sm9_enc_master_public_key_to_bytes(
        sm9.sm9_enc_master_public_key_from_bytes(eb)) == eb
    ed = sm9.sm9_enc_master_key_to_der(em)
    em2 = sm9.sm9_enc_master_key_from_der(ed)
    assert sm9.sm9_enc_master_key_to_der(em2) == ed
    assert sm9.sm9_enc_master_public_key_to_bytes(
        sm9.sm9_enc_master_key_info_decrypt_from_der(
            "pw", sm9.sm9_enc_master_key_info_encrypt_to_der(em, "pw"))) == eb
    em4 = sm9.sm9_enc_master_public_key_from_pem(
        sm9.sm9_enc_master_public_key_to_pem(em))
    assert sm9.sm9_enc_master_public_key_to_bytes(em4) == eb
    ek = sm9.sm9_enc_master_key_extract_key(em, "bob")
    ekd = sm9.sm9_enc_key_to_der(ek)
    assert sm9.sm9_enc_key_to_der(sm9.sm9_enc_key_from_der(ekd)) == ekd
    ek4 = sm9.sm9_enc_key_info_decrypt_from_pem(
        "pw", sm9.sm9_enc_key_info_encrypt_to_pem(ek, "pw"))
    assert sm9.sm9_enc_key_to_der(ek4) == ekd
    ct = sm9.sm9_encrypt(em4, "bob", b"hello bob")
    assert sm9.sm9_decrypt(ek4, "bob", ct) == b"hello bob"
    # 密文 DER 重组
    C1, c2, c3 = sm9.sm9_do_encrypt(em4, "bob", b"hello bob")
    C1b, c2b, c3b = sm9.sm9_ciphertext_from_der(sm9.sm9_ciphertext_to_der(C1, c2, c3))
    assert c2b == c2 and c3b == c3
    # OID / algor
    oid = sm9.sm9_oid_from_name("sm9sign")
    assert sm9.sm9_oid_from_der(sm9.sm9_oid_to_der(oid)) == oid
    assert sm9.sm9_algor_from_der(sm9.sm9_algor_to_der(10, -1)) == (10, -1)
    # print
    assert sm9.sm9_sign_master_key_print(m) and sm9.sm9_sign_master_public_key_print(m)
    assert sm9.sm9_sign_key_print(sk) and sm9.sm9_signature_print(sig)
    assert sm9.sm9_enc_master_key_print(em) and sm9.sm9_enc_master_public_key_print(em)
    assert sm9.sm9_enc_key_print(ek) and sm9.sm9_ciphertext_print(ct)
    assert sm9.sm9_exch_step_2B() == 1  # 上游占位实现

@test("回归: Z256 is_odd/print 扩展接口")
def test_reg_z256_extended_print():
    a = sm2_z256.sm2_z256_from_hex("00" * 31 + "03")
    assert sm2_z256.sm2_z256_is_odd(a)
    assert sm2_z256.sm2_z256_print(a)
    P = sm2_z256.sm2_z256_point_mul_generator(a)
    assert sm2_z256.sm2_z256_point_print(P)
    aff = sm2_z256.SM2_Z256_AFFINE_POINT()
    aff.x, aff.y = sm2_z256.sm2_z256_point_get_xy(P)
    assert sm2_z256.sm2_z256_point_affine_print(aff)
    assert sm9_z256.z256_print(sm9_z256.z256_set_one())
    assert sm9_z256.z256_point_print(sm9_z256.z256_point_mul_generator(a))
    assert sm9_z256.z256_twist_point_print(sm9_z256.z256_twist_point_mul_generator(a))


@test("回归: 十六进制解析与缓冲区边界")
def test_reg_hex_bounds():
    # SM9 Fp2/Fp4/Fp12 hex 输出包含结尾 NUL，验证长度与往返
    a2 = sm9_z256.fp2_rand()
    h2 = sm9_z256.fp2_to_hex(a2)
    assert len(h2) == 129 and sm9_z256.fp2_equ(a2, sm9_z256.fp2_from_hex(h2))
    a4 = sm9_z256.fp4_rand()
    h4 = sm9_z256.fp4_to_hex(a4)
    assert len(h4) == 259 and sm9_z256.fp4_equ(a4, sm9_z256.fp4_from_hex(h4))
    a12 = sm9_z256.fp12_rand()
    h12 = sm9_z256.fp12_to_hex(a12)
    assert len(h12) == 779 and sm9_z256.fp12_equ(a12, sm9_z256.fp12_from_hex(h12))
    for fn, bad in ((sm9_z256.fp2_from_hex, "0"*64), (sm9_z256.fp4_from_hex, "0"*128),
                    (sm9_z256.fp12_from_hex, "zz"), (sm9_z256.z256_from_hex, "00"),
                    (sm9_z256.z256_point_from_hex, "00"), (sm9_z256.z256_twist_point_from_hex, "00")):
        try:
            fn(bad)
            assert False, f"非法SM9 hex应抛ValueError: {bad[:8]!r}"
        except ValueError:
            pass
    assert not sm9_z256.z256_equ_hex(sm9_z256.z256_set_one(), "zz" * 32)
    assert not sm9_z256.z256_equ_hex(sm9_z256.z256_set_one(), 123)
    # SM9 G1/G2 hex 往返
    P1 = sm9_z256.z256_generator()
    o1 = sm9_z256.z256_point_to_uncompressed_octets(P1)
    h1 = o1[1:33].hex() + "\n" + o1[33:65].hex()
    assert sm9_z256.z256_point_equ(P1, sm9_z256.z256_point_from_hex(h1))
    P2 = sm9_z256.z256_twist_generator()
    o2 = sm9_z256.z256_twist_point_to_uncompressed_octets(P2)
    hp2 = "\n".join(o2[i:i+32].hex() for i in range(1, 129, 32))
    P2b = sm9_z256.z256_twist_point_from_hex(hp2)
    assert sm9_z256.z256_twist_point_to_uncompressed_octets(P2b) == o2
    # SM2 z256 / point hex
    key = sm2.sm2_key_generate()
    P = key.public_key
    hp = sm2_z256.sm2_z256_point_to_uncompressed_octets(P)[1:].hex()
    assert len(hp) == 128
    Pb = sm2_z256.sm2_z256_point_from_hex(hp)
    assert sm2_z256.sm2_z256_point_equ(P, Pb)
    assert sm2_z256.sm2_z256_point_equ_hex(P, hp)
    assert not sm2_z256.sm2_z256_point_equ_hex(P, "00")
    assert not sm2_z256.sm2_z256_equ_hex(sm2_z256.sm2_z256_one(), "zz" * 32)
    for bad in ("00", "z" * 128):
        try:
            sm2_z256.sm2_z256_point_from_hex(bad)
            assert False, "非法SM2点hex应抛ValueError"
        except ValueError:
            pass
    # gf128 hex 比较：非法输入必须返回 False（C 返回 -1 不能当作相等）
    z = sm4.gf128_set_zero()
    assert sm4.gf128_equ_hex(z, "zz" * 16) is False
    assert sm4.gf128_equ_hex(z, "0" * 31) is False
    try:
        sm4.gf128_from_hex("zz" * 16)
        assert False
    except ValueError:
        pass

@test("回归: SM9 klen/长度边界与空明文")
def test_reg_sm9_bounds_and_empty():
    m = sm9.sm9_enc_master_key_generate()
    k = sm9.sm9_enc_master_key_extract_key(m, "alice")
    # klen=0 在 C 层会因判零循环死循环，必须在 Python 层拦截
    for klen in (0, -1, False, 1.5):
        for fn in (lambda kl=klen: sm9.sm9_kem_encrypt(m, "alice", kl),
                   lambda kl=klen: sm9.sm9_kem_decrypt(k, "alice", None, kl),
                   lambda kl=klen: sm9.sm9_exch_step_1B(None, None, None, None, None, klen=kl),
                   lambda kl=klen: sm9.sm9_exch_step_2A(None, None, None, None, None, None, None, klen=kl)):
            try:
                fn()
                assert False, f"非法klen应抛ValueError: {klen!r}"
            except ValueError:
                pass
    kbuf, C = sm9.sm9_kem_encrypt(m, "alice", 16)
    assert len(kbuf) == 16 and len(sm9.sm9_kem_decrypt(k, "alice", C, 16)) == 16
    # 空明文加解密与 DER 往返
    C1, c2, c3 = sm9.sm9_do_encrypt(m, "alice", b"")
    assert c2 == b"" and sm9.sm9_do_decrypt(k, "alice", C1, c2, c3) == b""
    ct = sm9.sm9_encrypt(m, "alice", b"")
    assert sm9.sm9_decrypt(k, "alice", ct) == b""
    C1b, c2b, c3b = sm9.sm9_ciphertext_from_der(sm9.sm9_ciphertext_to_der(C1, c2, c3))
    assert c2b == b"" and c3b == c3
    # 长度边界
    C1, c2, c3 = sm9.sm9_do_encrypt(m, "alice", b"hi")
    for fn in (lambda: sm9.sm9_do_encrypt(m, "alice", b"x" * 256),
               lambda: sm9.sm9_encrypt(m, "alice", b"x" * 256),
               lambda: sm9.sm9_do_decrypt(k, "alice", C1, c2, b""),
               lambda: sm9.sm9_do_decrypt(k, "alice", C1, b"x" * 256, c3),
               lambda: sm9.sm9_ciphertext_to_der(C1, b"x" * 256, c3)):
        try:
            fn()
            assert False, "超长/短c3边界应抛ValueError"
        except ValueError:
            pass

@test("回归: ZUC MAC/EEA/EIA 参数边界")
def test_reg_zuc_bounds():
    key, iv = bytes(range(16)), bytes(range(16))
    ctx = zuc.ZUC_MAC_CTX()
    zuc.zuc_mac_init(ctx, key, iv)
    for data, nbits in ((b"x", 9), (b"", 1), (b"abc", -1)):
        try:
            zuc.zuc_mac_finish(ctx, data, nbits)
            assert False, f"zuc_mac_finish非法nbits应抛ValueError: {nbits}"
        except ValueError:
            pass
    assert len(zuc.zuc_mac_finish(ctx, b"", 0)) == 4
    k32, iv23 = bytes(range(32)), bytes(range(23))
    for macbits in (31, 50, 256, 0):
        try:
            zuc.zuc256_mac_init(zuc.ZUC256_MAC_CTX(), k32, iv23, macbits)
            assert False, f"非法macbits应抛ValueError: {macbits}"
        except ValueError:
            pass
    try:
        zuc.zuc256_mac_finish(zuc.ZUC256_MAC_CTX(), b"", 0)
        assert False, "未初始化ctx应抛StateError"
    except StateError:
        pass
    ctx256 = zuc.ZUC256_MAC_CTX()
    zuc.zuc256_mac_init(ctx256, k32, iv23, 128)
    try:
        zuc.zuc256_mac_finish(ctx256, b"x" * 4, 33)
        assert False, "nbits超过数据位数应抛ValueError"
    except ValueError:
        pass
    for fn in (lambda: zuc.zuc_eea_encrypt([], -1, key, 0, 0, 0),
               lambda: zuc.zuc_eia_generate_mac([], -1, key, 0, 0, 0)):
        try:
            fn()
            assert False, "负nbits应抛ValueError"
        except ValueError:
            pass

@test("回归: SM4 空消息与 XTS 流式分块")
def test_reg_sm4_xts_empty():
    key = bytes(range(16))
    ko = sm4.sm4_set_encrypt_key(key)
    iv = bytes(range(16))
    ct, tag = sm4.sm4_gcm_encrypt(ko, iv, b"aad", b"")
    assert ct == b"" and sm4.sm4_gcm_decrypt(ko, iv, b"aad", ct, tag) == b""
    ct, tag = sm4.sm4_ccm_encrypt(ko, iv[:12], b"aad", b"")
    assert ct == b"" and sm4.sm4_ccm_decrypt(ko, iv[:12], b"aad", ct, tag) == b""
    k32, tw = bytes(range(32)), bytes(range(16))
    data = bytes((i * 7) % 256 for i in range(192))
    e = sm4.sm4_xts_encrypt_init(k32, tw, 64)
    enc = b""
    for i in range(0, len(data), 7):
        enc += sm4.sm4_xts_encrypt_update(e, data[i:i+7])
    enc += sm4.sm4_xts_encrypt_finish(e)
    assert len(enc) == len(data)
    d = sm4.sm4_xts_decrypt_init(k32, tw, 64)
    dec = b""
    for i in range(0, len(enc), 9):
        dec += sm4.sm4_xts_decrypt_update(d, enc[i:i+9])
    dec += sm4.sm4_xts_decrypt_finish(d)
    assert dec == data
    # 单次 XTS 非16倍数字节（密文窃取）
    data2 = bytes(range(200))
    c2 = sm4.sm4_xts_encrypt(sm4.sm4_set_encrypt_key(k32[:16]),
                             sm4.sm4_set_encrypt_key(k32[16:]), tw, data2)
    assert sm4.sm4_xts_decrypt(sm4.sm4_set_decrypt_key(k32[:16]),
                                sm4.sm4_set_encrypt_key(k32[16:]), tw, c2) == data2

@test("回归: SM2 验签/加密参数边界")
def test_reg_sm2_bounds():
    key = sm2.sm2_key_generate()
    dgst = b"\x00" * 32
    assert len(sm2.sm2_compute_z(key.public_key, sm2.SM2_DEFAULT_ID)) == 32
    for fn in (lambda: sm2.sm2_do_verify(key, dgst, b"\x01", b"\x02"),
               lambda: sm2.sm2_fast_verify(None, dgst, b"\x01" * 31, b"\x02" * 32),
               lambda: sm2.sm2_encrypt_fixlen(key, b"x" * 256, 32),
               lambda: sm2.sm2_do_encrypt_ex(key, None, b"x" * 256)):
        try:
            fn()
            assert False, "SM2参数边界应抛ValueError"
        except ValueError:
            pass
    ed = sm2.sm2_private_key_info_encrypt_to_der(key, b"pw")
    k2 = sm2.SM2_KEY()
    sm2.sm2_private_key_info_decrypt_from_der(k2, b"pw", ed)
    assert sm2.sm2_private_key_to_der(k2) == sm2.sm2_private_key_to_der(key)


@test("回归: ZUC 密钥流字节序与 EEA/EIA 字数校验")
def test_reg_zuc_extra():
    key, iv = bytes(range(16)), bytes(range(16))
    s1 = zuc.ZUC_STATE(); zuc.zuc_init(s1, key, iv)
    ks = zuc.zuc_generate_keystream(s1, 4)
    s2 = zuc.ZUC_STATE(); zuc.zuc_init(s2, key, iv)
    assert ks == zuc.zuc_encrypt(s2, b"\x00" * 16)
    for fn in (
        lambda: zuc.zuc_eea_encrypt([1, 2], 128, key, 0, 0, 0),
        lambda: zuc.zuc_eia_generate_mac([1, 2], 128, key, 0, 0, 0),
        lambda: zuc.zuc_eea_encrypt([1, 2, 3], 64, key, 0, 0, 0),
        lambda: zuc.zuc_eea_encrypt([0x100000000], 32, key, 0, 0, 0),
        lambda: zuc.zuc_generate_keystream(s1, -1),
        lambda: zuc.zuc256_generate_keystream(s1, True),
    ):
        try:
            fn()
            assert False, "非法 ZUC 参数应抛 ValueError"
        except ValueError:
            pass
    s0 = zuc.ZUC_STATE(); zuc.zuc_init(s0, key, iv)
    assert zuc.zuc_generate_keystream(s0, 0) == b""

@test("回归: SM9 Z256 eval_g_line 与 no_pre 一致")
def test_reg_sm9_z256_eval_g_line():
    from ctypes import c_uint64
    P = sm9_z256.z256_twist_generator()
    T = sm9_z256.z256_twist_point_mul_generator((c_uint64 * 4)(2, 0, 0, 0))
    Q = sm9_z256.z256_point_to_affine(
        sm9_z256.z256_point_mul_generator((c_uint64 * 4)(3, 0, 0, 0)))
    # 测试侧按官方 no_pre 公式准备 pre 参数（库本身不计算，只透传）
    pre = (sm9_z256.Fp2 * 5)()
    def _copy_fp2(dst, src):
        for j in range(8):
            dst[j] = src[j]
    _copy_fp2(pre[0], sm9_z256.fp2_sqr(T.Y))
    _copy_fp2(pre[4], sm9_z256.fp2_dbl(sm9_z256.fp2_mul(T.X, T.Z)))
    p1 = sm9_z256.fp2_mul(sm9_z256.fp2_sqr(T.Z), T.Z)
    _copy_fp2(pre[1], p1)
    _copy_fp2(pre[2], sm9_z256.fp2_dbl(sm9_z256.fp2_mul_fp(p1, Q.Y)))
    _copy_fp2(pre[3], sm9_z256.fp2_neg(sm9_z256.fp2_dbl(sm9_z256.fp2_mul_fp(p1, Q.X))))
    R1, lw1 = sm9_z256.z256_eval_g_line(P, T, Q, pre)
    R2, lw2 = sm9_z256.z256_eval_g_line_no_pre(P, T, Q)
    # 三参数兼容调用
    R3, lw3 = sm9_z256.z256_eval_g_line(P, T, Q)
    assert bytes(R1) == bytes(R2) == bytes(R3)
    assert [list(x) for x in lw1] == [list(x) for x in lw2] == [list(x) for x in lw3]
    assert sm9_z256.Fp2.__doc__ and sm9_z256.Fp4.__doc__ and sm9_z256.Fp12.__doc__

@test("回归: Unicode 临时路径 PEM/print（跨平台）")
def test_reg_unicode_temp_path():
    import tempfile, shutil
    old_tempdir = tempfile.tempdir
    base = tempfile.gettempdir()
    path = os.path.join(base, f"GmLLC中文路径回归_{os.getpid()}")
    os.makedirs(path, exist_ok=True)
    tempfile.tempdir = path
    try:
        key = sm2.sm2_key_generate()
        pem = sm2.sm2_private_key_to_pem(key)
        key2 = sm2.sm2_private_key_from_pem(pem)
        assert sm2.sm2_private_key_to_der(key2) == sm2.sm2_private_key_to_der(key)
        assert len(sm2.sm2_key_print(key)) > 0
    finally:
        tempfile.tempdir = old_tempdir
        shutil.rmtree(path, ignore_errors=True)

@test("回归: 动态库加载失败保留根因")
def test_reg_dll_error_root_cause():
    import tempfile, shutil
    import GmLLC
    old_dir = GmLLC._PACKAGE_DIR
    old_env = os.environ.pop("GMSSL_LIBRARY", None)
    path = tempfile.mkdtemp(prefix="gmllc_bad_dll_")
    try:
        bad = os.path.join(path, GmLLC._candidate_lib_names()[0])
        with open(bad, "wb") as f:
            f.write(b"not a dll")
        GmLLC._PACKAGE_DIR = path
        try:
            GmLLC._load_dll()
            assert False, "损坏的候选动态库应加载失败"
        except RuntimeError as e:
            assert e.__cause__ is not None
            assert "加载失败" in str(e)
    finally:
        GmLLC._PACKAGE_DIR = old_dir
        if old_env is not None:
            os.environ["GMSSL_LIBRARY"] = old_env
        shutil.rmtree(path, ignore_errors=True)

@test("回归: DER/bytes 解析拒绝尾随字节")
def test_reg_der_trailing_bytes():
    key = sm2.sm2_key_generate()
    sig_r, sig_s = sm2.sm2_do_sign(key, b"\x00" * 32)
    ct = sm2.sm2_do_encrypt(key, b"abc")
    P = sm2_z256.sm2_z256_point_mul_generator(sm2_z256.sm2_z256_from_hex("00" * 31 + "02"))
    checks = [
        lambda: sm2.sm2_public_key_from_der(sm2.SM2_KEY(), sm2.sm2_public_key_to_der(key) + b"X"),
        lambda: sm2.sm2_private_key_from_der(sm2.SM2_KEY(), sm2.sm2_private_key_to_der(key) + b"X"),
        lambda: sm2.sm2_public_key_info_from_der(sm2.SM2_KEY(), sm2.sm2_public_key_info_to_der(key) + b"X"),
        lambda: sm2.sm2_signature_from_der(sm2.sm2_signature_to_der(sig_r, sig_s) + b"X"),
        lambda: sm2.sm2_ciphertext_from_der(sm2.sm2_ciphertext_to_der(ct) + b"X"),
        lambda: sm2_z256.sm2_z256_point_from_der(sm2_z256.sm2_z256_point_to_der(P) + b"X"),
    ]
    msk = sm9.sm9_sign_master_key_generate()
    msk_bytes = sm9.sm9_sign_master_public_key_to_bytes(msk)
    sk = sm9.sm9_sign_master_key_extract_key(msk, "a")
    sign_ctx = sm9.sm9_sign_init()
    sm9.sm9_sign_update(sign_ctx, b"abc")
    sig_obj = sm9.sm9_signature_from_der(sm9.sm9_sign_finish(sign_ctx, sk))
    oid = sm9.sm9_oid_from_name("sm9sign")
    checks += [
        lambda: sm9.sm9_sign_master_public_key_from_bytes(msk_bytes + b"X"),
        lambda: sm9.sm9_sign_master_public_key_from_der(sm9.SM9_SIGN_MASTER_KEY(),
                                                        sm9.sm9_sign_master_public_key_to_der(msk) + b"X"),
        lambda: sm9.sm9_oid_from_der(sm9.sm9_oid_to_der(oid) + b"X"),
        lambda: sm9.sm9_signature_from_der(sm9.sm9_signature_to_der(sig_obj) + b"X"),
    ]
    for fn in checks:
        try:
            fn()
            assert False, "尾随字节应抛 ValueError"
        except ValueError:
            pass

@test("回归: SM2 固定长度签名长度校验")
def test_reg_sm2_fixlen_validation():
    key = sm2.sm2_key_generate()
    dgst = b"\x00" * 32
    ctx = sm2.sm2_sign_init(key)
    for n in (-1, 0, 69, 73, 10**9):
        for fn in (lambda n=n: sm2.sm2_sign_fixlen(key, dgst, n),
                   lambda n=n: sm2.sm2_sign_finish_fixlen(ctx, n)):
            try:
                fn()
                assert False, f"非法 siglen={n} 应抛 ValueError"
            except ValueError:
                pass
    for n in (70, 71, 72):
        assert len(sm2.sm2_sign_fixlen(key, dgst, n)) == n
        c = sm2.sm2_sign_init(key)
        sm2.sm2_sign_update(c, b"abc")
        assert len(sm2.sm2_sign_finish_fixlen(c, n)) == n

@test("回归: 低层数组/参数边界校验")
def test_reg_lowlevel_bounds():
    from ctypes import c_uint64
    key = sm2.sm2_key_generate()
    a = sm2_z256.sm2_z256_one()
    for w, i in ((0, 0), (32, 0), (5, -1), (5, 52), (True, 0)):
        try:
            sm2_z256.sm2_z256_get_booth(a, w, i)
            assert False, f"非法 booth 参数 {(w, i)} 应抛 ValueError"
        except ValueError:
            pass
    for i in range(0, 52):
        sm2_z256.sm2_z256_get_booth(a, 5, i)
    for data in (b"", b"x" * 32, b"x" * 64, b"x" * 66):
        try:
            sm2_z256.sm2_z256_point_from_octets(data)
            assert False, f"非法点编码长度 {len(data)} 应抛 ValueError"
        except ValueError:
            pass
    try:
        sm2_z256.sm2_z256_point_from_octets("not bytes")
        assert False, "非字节串应抛 TypeError"
    except TypeError:
        pass
    small_pts = (sm2_z256.SM2_Z256_POINT * 2)()
    for fn in (
        lambda: sm2_z256.sm2_z256_point_mul_ex((c_uint64 * 4)(1, 0, 0, 0), small_pts),
        lambda: sm2.sm2_fast_verify(small_pts, b"\x00" * 32, b"\x00" * 32, b"\x00" * 32),
        lambda: sm2.sm2_fast_sign((c_uint64 * 4)(1, 0, 0, 0), (sm2.SM2_SIGN_PRE_COMP * 2)(), b"\x00" * 32),
        lambda: sm2.sm2_do_encrypt_ex(key, (sm2.SM2_ENC_PRE_COMP * 2)(), b"x"),
    ):
        try:
            fn()
            assert False, "过短的预计算表应抛 ValueError"
        except ValueError:
            pass
    for n in (-1, True, "16"):
        try:
            sm3.sm3_kdf_init(n)
            assert False, "非法 KDF outlen 应抛 ValueError"
        except ValueError:
            pass
    assert sm3.sm3_kdf_finish(sm3.sm3_kdf_init(0)) == b""
    for bad in (None, "x", [0] * 7, [0] * 9):
        try:
            sm3.sm3_compress_blocks(bad, b"\x00" * 64, 1)
            assert False, "不支持的 digest 类型应抛异常"
        except (TypeError, ValueError):
            pass

@test("回归: SM4 XTS 上下文显式释放与 finish 释放")
def test_reg_xts_context_cleanup():
    k32, iv = bytes(range(32)), bytes(range(16))
    e = sm4.sm4_xts_encrypt_init(k32, iv, 64)
    assert e.block
    e.close()
    assert not e.block
    e.close()
    d = sm4.sm4_xts_decrypt_init(k32, iv, 64)
    assert d.block
    d.close()
    assert not d.block
    e2 = sm4.sm4_xts_encrypt_init(k32, iv, 64)
    sm4.sm4_xts_encrypt_update(e2, bytes(64))
    sm4.sm4_xts_encrypt_finish(e2)
    assert e2.block is None

@test("回归: SM9 密钥交换别名与 Fp 类型文档")
def test_reg_sm9_aliases_docs():
    assert sm9.SM9_EXCH_MASTER_KEY is sm9.SM9_ENC_MASTER_KEY
    assert sm9.SM9_EXCH_KEY is sm9.SM9_ENC_KEY
    key = sm9.sm9_exch_master_key_extract_key(sm9.sm9_exch_master_key_generate(), "alice")
    assert isinstance(key, sm9.SM9_EXCH_KEY)

@test("回归: Z256 取负与扩域基本运算直接转发")
def test_reg_z256_zero_negation():
    one2 = sm2_z256.sm2_z256_one()
    neg = sm2_z256.sm2_z256_modp_neg(one2)
    assert sm2_z256.sm2_z256_is_zero(sm2_z256.sm2_z256_modp_add(one2, neg))
    neg_n = sm2_z256.sm2_z256_modn_neg(one2)
    assert sm2_z256.sm2_z256_is_zero(sm2_z256.sm2_z256_modn_add(one2, neg_n))
    o2 = sm9_z256.fp2_set_one()
    neg1 = sm9_z256.z256_modp_neg(sm9_z256.z256_set_one())
    assert sm9_z256.z256_is_zero(sm9_z256.z256_modp_add(sm9_z256.z256_set_one(), neg1))
    assert sm9_z256.fp2_is_zero(sm9_z256.fp2_add(o2, sm9_z256.fp2_neg(o2)))
    # 其余接口直接透传动态库结果（含官方对非规范零的原始行为），仅校验返回结构尺寸
    assert len(sm9_z256.fp2_conjugate(o2)) == 8
    assert len(sm9_z256.fp2_mul_u(o2, o2)) == 8
    one4 = sm9_z256.fp4_from_hex("\n".join(["0" * 64] * 3 + ["0" * 63 + "1"]))
    assert len(sm9_z256.fp4_add(one4, sm9_z256.fp4_neg(one4))) == 16
    assert len(sm9_z256.fp4_conjugate(one4)) == 16
    one12 = sm9_z256.fp12_set_one()
    assert len(sm9_z256.fp12_add(one12, sm9_z256.fp12_neg(one12))) == 48
    assert len(sm9_z256.fp12_frobenius(one12)) == 48
    assert len(sm9_z256.fp12_frobenius2(one12)) == 48
    assert len(sm9_z256.fp12_frobenius3(one12)) == 48
    assert len(sm9_z256.fp12_frobenius6(one12)) == 48

@test("回归: SM9 Z256 G2 点加法与完全加法")
def test_reg_sm9_z256_twist_point_add_general():
    from ctypes import c_uint64
    Q = sm9_z256.z256_twist_generator()
    Q2 = sm9_z256.z256_twist_point_dbl(Q)
    Q3 = sm9_z256.z256_twist_point_mul_generator((c_uint64 * 4)(3, 0, 0, 0))
    # 官方 sm9_z256_twist_point_add 要求第二操作数为仿射点（Z=1）
    assert sm9_z256.z256_twist_point_equ(sm9_z256.z256_twist_point_add(Q, Q), Q2)
    # 任意 Jacobian 点使用完全加法
    R1 = sm9_z256.z256_twist_point_add_full(Q2, Q3)
    R2 = sm9_z256.z256_twist_point_mul_generator((c_uint64 * 4)(5, 0, 0, 0))
    assert sm9_z256.z256_twist_point_equ(R1, R2)
    assert sm9_z256.z256_twist_point_equ(sm9_z256.z256_twist_point_sub(Q3, Q), Q2)

@test("回归: SM2 定长加密 point_size 校验")
def test_reg_sm2_fixlen_encrypt_validation():
    key = sm2.sm2_key_generate()
    for ps in (-1, 0, 67, 71, 10**9, True, 68.0):
        for fn in (lambda ps=ps: sm2.sm2_do_encrypt_fixlen(key, b"abc", ps),
                   lambda ps=ps: sm2.sm2_encrypt_fixlen(key, b"abc", ps)):
            try:
                fn()
                assert False, f"非法 point_size={ps!r} 应抛 ValueError"
            except ValueError:
                pass
    for ps in (68, 69, 70):
        ct = sm2.sm2_do_encrypt_fixlen(key, b"abc", ps)
        assert sm2.sm2_do_decrypt(key, ct) == b"abc"
        der = sm2.sm2_encrypt_fixlen(key, b"abc", ps)
        assert sm2.sm2_decrypt(key, der) == b"abc"
    try:
        sm2.sm2_sign_fixlen(key, b"\x00" * 32, 70.0)
        assert False, "非整数 siglen 应抛 ValueError"
    except ValueError:
        pass


@test("回归: 参数边界与严格整数校验")
def test_reg_parameter_bounds():
    import tempfile, shutil
    import GmLLC

    # __init__: rand_bytes 严格校验 + 环境变量加载失败保留根因
    for bad in (-1, 1.0, True):
        try:
            rand_bytes(bad)
            assert False, f"rand_bytes({bad!r}) 应抛 ValueError"
        except ValueError:
            pass
    assert rand_bytes(0) == b""
    old_env = os.environ.get("GMSSL_LIBRARY")
    os.environ["GMSSL_LIBRARY"] = os.path.join(tempfile.gettempdir(), "gmllc_missing_lib_test.bin")
    try:
        try:
            GmLLC._load_dll()
            assert False, "不存在的 GMSSL_LIBRARY 应加载失败"
        except RuntimeError as e:
            assert e.__cause__ is not None, "环境变量分支应保留 __cause__ 根因"
    finally:
        if old_env is None:
            os.environ.pop("GMSSL_LIBRARY", None)
        else:
            os.environ["GMSSL_LIBRARY"] = old_env

    # SM2: 空明文/超长明文、KDF outlen
    key = sm2.sm2_key_generate()
    for fn in (
        lambda: sm2.sm2_do_encrypt(key, b""),
        lambda: sm2.sm2_encrypt(key, b""),
        lambda: sm2.sm2_do_encrypt_fixlen(key, b"", 68),
        lambda: sm2.sm2_encrypt_fixlen(key, b"", 68),
        lambda: sm2.sm2_encrypt(key, b"x" * 256),
        lambda: sm2.sm2_kdf(b"x", -1),
        lambda: sm2.sm2_kdf(b"x", 1.0),
        lambda: sm2.sm2_kdf(b"x", True),
    ):
        try:
            fn()
            assert False, "SM2 明文/KDF 边界应抛 ValueError"
        except ValueError:
            pass
    assert sm2.sm2_kdf(b"x", 0) == b""

    # SM3: PBKDF2/HKDF 严格整数与 str salt 支持
    for fn in (
        lambda: sm3.sm3_pbkdf2(b"p", b"s", 10000.0, 16),
        lambda: sm3.sm3_pbkdf2(b"p", b"s", 9999, 16),
        lambda: sm3.sm3_pbkdf2(b"p", b"s", 10000, 16.0),
        lambda: sm3.sm3_pbkdf2(b"p", b"s", 10000, -1),
        lambda: sm3.sm3_hkdf_expand(b"k" * 32, b"i", 1.0),
        lambda: sm3.sm3_hkdf_expand(b"k" * 32, b"i", -1),
        lambda: sm3.sm3_hkdf_expand(b"k" * 32, b"i", sm3.SM3_HKDF_MAX_INFO_SIZE + 1),
    ):
        try:
            fn()
            assert False, "SM3 参数边界应抛 ValueError"
        except ValueError:
            pass
    assert sm3.sm3_pbkdf2(b"p", b"s", 10000, 0) == b""
    assert sm3.sm3_pbkdf2("密码", "盐", 10000, 16) == sm3.sm3_pbkdf2(
        "密码".encode("utf-8"), "盐".encode("utf-8"), 10000, 16)
    assert sm3.sm3_hkdf_expand(b"k" * 32, b"i", 0) == b""

    # SM4: GCM/CCM/CFB/XTS 严格校验
    raw_key = bytes(range(16))
    ko = sm4.sm4_set_encrypt_key(raw_key)
    iv12 = bytes(range(12))
    for fn in (
        lambda: sm4.sm4_gcm_encrypt(ko, b"", b"a", b"p", 16),
        lambda: sm4.sm4_gcm_encrypt(ko, b"i" * 65, b"a", b"p", 16),
        lambda: sm4.sm4_gcm_encrypt(ko, iv12, b"a", b"p", 11),
        lambda: sm4.sm4_gcm_encrypt(ko, iv12, b"a", b"p", 16.0),
        lambda: sm4.sm4_gcm_decrypt(ko, b"", b"a", b"", b"t" * 16),
        lambda: sm4.sm4_gcm_decrypt(ko, iv12, b"a", b"", b"t" * 11),
        lambda: sm4.sm4_gcm_encrypt_init(raw_key, 16.0, iv12, b"", 16),
        lambda: sm4.sm4_gcm_decrypt_init(raw_key, 16, iv12, b"", 16.0),
        lambda: sm4.sm4_gcm_encrypt_init(raw_key, 16, b"i" * 65, b"", 16),
        lambda: sm4.sm4_ccm_encrypt(ko, iv12, b"a", b"p", 8.0),
        lambda: sm4.sm4_cfb_encrypt_init(raw_key, iv12, 8.0),
        lambda: sm4.sm4_cfb_decrypt_init(raw_key, iv12, True),
        lambda: sm4.sm4_xts_encrypt_init(bytes(32), bytes(16), 64.0),
        lambda: sm4.sm4_xts_decrypt_init(bytes(32), bytes(16), True),
    ):
        try:
            fn()
            assert False, "SM4 参数严格校验应抛 ValueError"
        except ValueError:
            pass

    # ZUC: EEA/EIA count/bearer/direction 与 ZUC-256 MAC 参数严格校验
    zkey = bytes(range(16))
    for fn in (
        lambda: zuc.zuc_eea_encrypt([], 0, zkey, -1, 0, 0),
        lambda: zuc.zuc_eea_encrypt([], 0, zkey, 0x100000000, 0, 0),
        lambda: zuc.zuc_eea_encrypt([], 0, zkey, 0, 32, 0),
        lambda: zuc.zuc_eea_encrypt([], 0, zkey, 0, -1, 0),
        lambda: zuc.zuc_eea_encrypt([], 0, zkey, 0, 0, 2),
        lambda: zuc.zuc_eia_generate_mac([], 0, zkey, 0, 0, True),
        lambda: zuc.zuc256_mac_init(zuc.ZUC256_MAC_CTX(), bytes(32), bytes(23), 32.0),
    ):
        try:
            fn()
            assert False, "ZUC 参数严格校验应抛 ValueError"
        except ValueError:
            pass
    ctx = zuc.ZUC256_MAC_CTX()
    zuc.zuc256_mac_init(ctx, bytes(32), bytes(23), 128)
    for bad_size in (4, 15, 16.0, True):
        try:
            zuc.zuc256_mac_finish(ctx, b"", 0, bad_size)
            assert False, f"zuc256_mac_finish mac_size={bad_size!r} 应抛 ValueError"
        except ValueError:
            pass

    # SM9: hash1 hid 校验 + ciphertext_from_der c2len>255 上限
    for hid in (-1, 256, 1.0, True):
        try:
            sm9.sm9_z256_hash1("alice", hid)
            assert False, f"非法 hid={hid!r} 应抛 ValueError"
        except ValueError:
            pass
    assert len(sm9.sm9_z256_hash1("alice", 1)) > 0
    def _der_len(n):
        if n < 128:
            return bytes([n])
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(b)]) + b
    c1 = sm9_z256.z256_point_to_uncompressed_octets(sm9_z256.z256_generator())
    body = (b"\x02\x01\x00" + b"\x03" + _der_len(66) + b"\x00" + c1
            + b"\x04" + _der_len(32) + bytes(32)
            + b"\x04" + _der_len(256) + bytes(256))
    der = b"\x30" + _der_len(len(body)) + body
    try:
        sm9.sm9_ciphertext_from_der(der)
        assert False, "c2len=256 的 SM9 密文 DER 应抛 ValueError"
    except ValueError:
        pass


@test("回归: sm2_z256_rshift 范围与 Booth window_size=31")
def test_reg_rshift_booth():
    a = sm2_z256.sm2_z256_from_hex("0123456789ABCDEF" * 4)
    int_a = int.from_bytes(sm2_z256.sm2_z256_to_bytes(a), "big")
    for n in (0, 1, 7, 63):
        got = sm2_z256.sm2_z256_to_bytes(sm2_z256.sm2_z256_rshift(a, n))
        assert got == ((int_a >> n) & ((1 << 256) - 1)).to_bytes(32, "big")
    for bad in (-1, 64, 65, 128, 1.0, True):
        try:
            sm2_z256.sm2_z256_rshift(a, bad)
            assert False, f"rshift nbits={bad!r} 应抛 ValueError"
        except ValueError:
            pass

    def booth_py(x, w, i):
        mask = (1 << w) - 1
        if i == 0:
            return ((x << 1) & mask) - (x & mask)
        j = i * w - 1
        return ((x >> j) & mask) - ((x >> (j + 1)) & mask)

    samples = [
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "0123456789ABCDEF" * 4,
        "80" + "00" * 31,
        "00" * 32,
    ]
    for hx in samples:
        v = sm2_z256.sm2_z256_from_hex(hx)
        x = int(hx, 16)
        for i in range(9):
            assert sm2_z256.sm2_z256_get_booth(v, 31, i) == booth_py(x, 31, i)
    for w, i in ((0, 0), (32, 0), (31, 9), (8, 32), (8, -1)):
        try:
            sm2_z256.sm2_z256_get_booth(a, w, i)
            assert False, f"get_booth({w}, {i}) 应抛 ValueError"
        except ValueError:
            pass


@test("回归: ZUC MAC 分段 finish(b\"\", 0) 与一次性一致")
def test_reg_zuc_mac_streaming_semantics():
    key, iv = bytes(range(16)), bytes(range(16))
    msg = b"Message for ZUC-128 MAC computation"
    ctx1 = zuc.ZUC_MAC_CTX()
    zuc.zuc_mac_init(ctx1, key, iv)
    mac_one = zuc.zuc_mac_finish(ctx1, msg, len(msg) * 8)
    ctx2 = zuc.ZUC_MAC_CTX()
    zuc.zuc_mac_init(ctx2, key, iv)
    zuc.zuc_mac_update(ctx2, msg)
    mac_split = zuc.zuc_mac_finish(ctx2, b"", 0)
    assert mac_one == mac_split, "update(整段)+finish(b'',0) 应等于一次性 finish(msg)"
    k32, iv23 = bytes(range(32)), bytes(range(23))
    for bits, size in ((32, 4), (64, 8), (128, 16)):
        c1 = zuc.ZUC256_MAC_CTX()
        zuc.zuc256_mac_init(c1, k32, iv23, bits)
        m1 = zuc.zuc256_mac_finish(c1, msg, len(msg) * 8, size)
        c2 = zuc.ZUC256_MAC_CTX()
        zuc.zuc256_mac_init(c2, k32, iv23, bits)
        zuc.zuc256_mac_update(c2, msg)
        m2 = zuc.zuc256_mac_finish(c2, b"", 0, size)
        assert len(m1) == size and m1 == m2


@test("回归: 边界校验（SM2 ID/口令类型、SM3 salt、CCM 长度、SM9 空身份）")
def test_reg_boundary_checks():
    # SM2 最大 ID 长度必须与 GmSSL 头文件一致（SM2_MAX_ID_BITS/8 = 8191）
    assert sm2.SM2_MAX_ID_LENGTH == sm2.SM2_MAX_ID_BITS // 8 == 8191
    key = sm2.sm2_key_generate()
    for bad_id in (b"", "", b"A" * 8192, "A" * 8192):
        for fn in (
            lambda bad_id=bad_id: sm2.sm2_compute_z(key.public_key, bad_id),
            lambda bad_id=bad_id: sm2.sm2_sign_init(key, bad_id),
            lambda bad_id=bad_id: sm2.sm2_verify_init(key, bad_id),
        ):
            try:
                fn()
                assert False, "非法 SM2 signer_id 应抛 ValueError"
            except ValueError:
                pass
    for bad_id in (None, 123, 1.0):
        try:
            sm2.sm2_compute_z(key.public_key, bad_id)
            assert False, "非 str/bytes-like signer_id 应抛 TypeError"
        except TypeError:
            pass
    assert len(sm2.sm2_compute_z(key.public_key, b"A" * 8191)) == 32

    # 口令类型校验：int 不应再被 bytes(int) 静默当作 N 个零字节口令
    try:
        sm2.sm2_private_key_info_encrypt_to_der(key, 123)
        assert False, "SM2 非 str/bytes-like passwd 应抛 TypeError"
    except TypeError:
        pass
    msk9 = sm9.sm9_sign_master_key_generate()
    try:
        sm9.sm9_sign_master_key_info_encrypt_to_der(msk9, 123)
        assert False, "SM9 非 str/bytes-like passwd 应抛 TypeError"
    except TypeError:
        pass

    # SM3 PBKDF2 空 salt 在 Python 层拒绝（与 C 层约束一致）
    for empty_salt in (b"", ""):
        try:
            sm3.sm3_pbkdf2(b"password", empty_salt, 10000, 16)
            assert False, "空 salt 应抛 ValueError"
        except ValueError:
            pass
    assert len(sm3.sm3_pbkdf2(b"password", b"salt", 10000, 16)) == 16

    # SM4 CCM 消息长度上限随 IV 长度变化（ivlen=13 时 L=2，最大 65535 字节）
    key_sm4 = sm4.sm4_set_encrypt_key(b"\x00" * 16)
    iv = b"\x00" * 13
    try:
        sm4.sm4_ccm_encrypt(key_sm4, iv, b"", b"A" * 65536)
        assert False, "CCM 超长明文应抛 ValueError"
    except ValueError:
        pass
    try:
        sm4.sm4_ccm_decrypt(key_sm4, iv, b"", b"A" * 65536, b"\x00" * 16)
        assert False, "CCM 超长密文应抛 ValueError"
    except ValueError:
        pass
    max_pt = b"A" * 65535
    ct, tag = sm4.sm4_ccm_encrypt(key_sm4, iv, b"", max_pt)
    assert sm4.sm4_ccm_decrypt(key_sm4, iv, b"", ct, tag) == max_pt

    # SM9 identity 长度 1..8191 字节，且类型必须为 str/bytes-like
    assert sm9.SM9_MAX_ID_SIZE == 8191
    for bad_id in (b"", "", b"A" * 8192, "A" * 8192):
        try:
            sm9.sm9_z256_hash1(bad_id, sm9.SM9_HID_SIGN)
            assert False, "空/超长 SM9 identity 应抛 ValueError"
        except ValueError:
            pass
    assert len(sm9.sm9_z256_hash1(b"A" * 8191, sm9.SM9_HID_SIGN)) == 4
    for fn in (
        lambda: sm9.sm9_sign_master_key_extract_key(msk9, b""),
        lambda: sm9.sm9_sign_master_key_extract_key(msk9, ""),
    ):
        try:
            fn()
            assert False, "空 SM9 identity 应抛 ValueError"
        except ValueError:
            pass
    for bad_id in (None, 123, 1.0):
        try:
            sm9.sm9_z256_hash1(bad_id, sm9.SM9_HID_SIGN)
            assert False, "非 str/bytes-like SM9 identity 应抛 TypeError"
        except TypeError:
            pass


@test("回归: 类型校验与 SM3 DIGEST 密钥模式/空更新")
def test_reg_type_and_digest_checks():
    # sm2_key_set_private_key 对非法对象抛出 TypeError
    key = sm2.sm2_key_generate()
    for bad in (123, None, "32字节私钥", 1.0):
        try:
            sm2.sm2_key_set_private_key(sm2.SM2_KEY(), bad)
            assert False, "非法私钥类型应抛 TypeError"
        except TypeError:
            pass
    assert sm2.sm2_public_key_equ(key, key) is True
    assert sm2.sm2_public_key_equ(key, sm2.sm2_key_generate()) is False

    # SM3 DIGEST：空更新为空操作；支持 keyed HMAC 模式（key 12..64 字节）
    msg = b"Hello SM3 DIGEST" * 5
    ctx = sm3.sm3_digest_init()
    sm3.sm3_digest_update(ctx, b"")
    sm3.sm3_digest_update(ctx, msg[:10])
    sm3.sm3_digest_update(ctx, b"")
    sm3.sm3_digest_update(ctx, msg[10:])
    assert sm3.sm3_digest_finish(ctx) == sm3.sm3_finish(_sm3_hash(msg))

    hkey = b"1234567890123456"
    ctx = sm3.sm3_digest_init(hkey)
    sm3.sm3_digest_init(hkey)  # 可重复初始化
    sm3.sm3_digest_update(ctx, msg)
    dgst_keyed = sm3.sm3_digest_finish(ctx)
    hctx = sm3.sm3_hmac_init(hkey)
    sm3.sm3_hmac_update(hctx, msg)
    assert dgst_keyed == sm3.sm3_hmac_finish(hctx)
    ctx_str = sm3.sm3_digest_init("1234567890123456")
    sm3.sm3_digest_update(ctx_str, msg)
    assert sm3.sm3_digest_finish(ctx_str) == dgst_keyed
    for bad_key in (b"1" * 11, b"1" * 65):
        try:
            sm3.sm3_digest_init(bad_key)
            assert False, "非法 keyed DIGEST 密钥长度应抛 ValueError"
        except ValueError:
            pass
    for bad_key in (123, 1.0, []):
        try:
            sm3.sm3_digest_init(bad_key)
            assert False, "非法 keyed DIGEST 密钥类型应抛 TypeError"
        except TypeError:
            pass


@test("回归: 静态常量副本、SM9 无穷远点与 SM3 文本参数类型")
def test_reg_constants_and_text_params():
    # 静态常量接口返回独立副本，修改返回值不影响后续获取或动态库静态数据
    p = sm2_z256.sm2_z256_prime()
    p_base = list(p)
    p[0] = (p[0] + 1) & 0xFFFFFFFFFFFFFFFF
    assert list(sm2_z256.sm2_z256_prime()) == p_base
    for fn in (sm2_z256.sm2_z256_order, sm2_z256.sm2_z256_order_minus_one,
               sm2_z256.sm2_z256_one):
        value = fn()
        base = list(value)
        value[0] = (value[0] + 1) & 0xFFFFFFFFFFFFFFFF
        assert list(fn()) == base

    g1 = sm9_z256.z256_generator()
    g1_base = bytes(g1)
    g1.X[0] = (g1.X[0] + 1) & 0xFFFFFFFFFFFFFFFF
    assert bytes(sm9_z256.z256_generator()) == g1_base
    g2 = sm9_z256.z256_twist_generator()
    g2_base = bytes(g2)
    g2.X[0] = (g2.X[0] + 1) & 0xFFFFFFFFFFFFFFFF
    assert bytes(sm9_z256.z256_twist_generator()) == g2_base
    n = sm9_z256.z256_order()
    n_base = list(n)
    n[0] = (n[0] + 1) & 0xFFFFFFFFFFFFFFFF
    assert list(sm9_z256.z256_order()) == n_base

    # SM9 G1/G2 无穷远点坐标查询直接调用动态库（不做 Python 侧特殊处理）
    inf = sm9_z256.z256_point_set_infinity()
    x, y = sm9_z256.z256_point_get_xy(inf)
    assert all(v == 0 for v in x) and all(v == 0 for v in y)
    x2, y2 = sm9_z256.z256_twist_point_get_xy(sm9_z256.z256_twist_point_set_infinity())
    assert all(v == 0 for v in x2) and all(v == 0 for v in y2)
    try:
        sm9_z256.z256_point_to_affine(inf)
        assert False, "无穷远点转仿射应抛 ValueError"
    except ValueError:
        pass

    # SM3 文本参数：str/bytes-like 可用，非法类型统一抛 TypeError
    salt = b"12345678"
    assert sm3.sm3_pbkdf2(bytearray(b"password"), bytearray(salt), 10000, 16) == \
        sm3.sm3_pbkdf2(b"password", salt, 10000, 16)
    assert sm3.sm3_pbkdf2(memoryview(b"password"), memoryview(salt), 10000, 16) == \
        sm3.sm3_pbkdf2(b"password", salt, 10000, 16)
    for fn in (
        lambda: sm3.sm3_pbkdf2(123, salt, 10000, 16),
        lambda: sm3.sm3_pbkdf2(b"password", 123, 10000, 16),
        lambda: sm3.sm3_pbkdf2(b"password", [1, 2], 10000, 16),
    ):
        try:
            fn()
            assert False, "PBKDF2 非法文本参数类型应抛 TypeError"
        except TypeError:
            pass

    prk = sm3.sm3_hkdf_extract(bytearray(b"salt"), memoryview(b"ikm"))
    assert prk == sm3.sm3_hkdf_extract(b"salt", b"ikm")
    for fn in (
        lambda: sm3.sm3_hkdf_extract(123, b"ikm"),
        lambda: sm3.sm3_hkdf_extract(b"salt", [1, 2]),
        lambda: sm3.sm3_hkdf_expand(prk, 123, 16),
        lambda: sm3.sm3_hkdf_expand(prk, [1, 2], 16),
    ):
        try:
            fn()
            assert False, "HKDF 非法文本参数类型应抛 TypeError"
        except TypeError:
            pass

    msg = b"round5 hmac message"
    hctx = sm3.sm3_hmac_init("key-text")
    sm3.sm3_hmac_update(hctx, msg)
    mac_str = sm3.sm3_hmac_finish(hctx)
    hctx = sm3.sm3_hmac_init(bytearray(b"key-text"))
    sm3.sm3_hmac_update(hctx, msg)
    assert sm3.sm3_hmac_finish(hctx) == mac_str
    hmac_obj = sm3.Sm3Hmac(b"old-key")
    hmac_obj.reset("key-text")
    hmac_obj.update(msg)
    assert hmac_obj.generate_mac() == mac_str
    for bad_key in (123, 1.0, []):
        try:
            sm3.sm3_hmac_init(bad_key)
            assert False, "HMAC 非法密钥类型应抛 TypeError"
        except TypeError:
            pass


@test("回归: SM4 组合模式与补充导出符号封装")
def test_reg_combined_modes_and_extra_exports():
    import ctypes
    from ctypes import c_uint64

    # 新增结构体 ABI 大小（与官方 C 头文件一致）
    assert ctypes.sizeof(sm4.SM4_CBC_MAC_CTX) == 152
    assert ctypes.sizeof(sm4.SM4_CBC_SM3_HMAC_CTX) == 384
    assert ctypes.sizeof(sm4.SM4_CTR_SM3_HMAC_CTX) == 384

    # SM4-CBC-MAC：与手工零 IV CBC 加密（末尾零填充）对照
    key16 = bytes(range(16))
    enc_key = sm4.sm4_set_encrypt_key(key16)
    for msg in (b"", b"A", b"A" * 16, bytes(range(40))):
        ref = bytes(16)
        padded = msg + bytes((-len(msg)) % 16)
        for off in range(0, len(padded), 16):
            block = bytes(a ^ b for a, b in zip(ref, padded[off:off + 16]))
            ref = sm4.sm4_encrypt(enc_key, block)
        ctx = sm4.sm4_cbc_mac_init(key16)
        pos = 0
        for step in (1, 7, 3, 16):
            if pos >= len(msg):
                break
            sm4.sm4_cbc_mac_update(ctx, msg[pos:pos + step])
            pos += step
        if pos < len(msg):
            sm4.sm4_cbc_mac_update(ctx, msg[pos:])
        assert sm4.sm4_cbc_mac_finish(ctx) == ref

    # SM4-CBC-SM3-HMAC 与 SM4-CTR-SM3-HMAC：流式加解密、分段标签、篡改检测
    key48 = bytes(range(48))
    iv = bytes(range(16))
    aad = b"associated-data"
    for prefix in ("cbc", "ctr"):
        init_e = getattr(sm4, f"sm4_{prefix}_sm3_hmac_encrypt_init")
        upd_e = getattr(sm4, f"sm4_{prefix}_sm3_hmac_encrypt_update")
        fin_e = getattr(sm4, f"sm4_{prefix}_sm3_hmac_encrypt_finish")
        init_d = getattr(sm4, f"sm4_{prefix}_sm3_hmac_decrypt_init")
        upd_d = getattr(sm4, f"sm4_{prefix}_sm3_hmac_decrypt_update")
        fin_d = getattr(sm4, f"sm4_{prefix}_sm3_hmac_decrypt_finish")
        for pt in (b"", b"abc", bytes(range(16)), bytes(range(100))):
            ctx = init_e(key48, iv, aad)
            ct = b""
            for off in range(0, len(pt), 5):
                ct += upd_e(ctx, pt[off:off + 5])
            ct += upd_e(ctx, b"")
            ct += fin_e(ctx)
            if prefix == "ctr":
                assert len(ct) == len(pt) + 32
            else:
                assert len(ct) == ((len(pt) // 16) + 1) * 16 + 32
            ctx = init_d(key48, iv, aad)
            out = b""
            for off in range(0, len(ct), 7):
                out += upd_d(ctx, ct[off:off + 7])
            out += fin_d(ctx)
            assert out == pt, f"{prefix} 解密结果不一致"
            bad = bytearray(ct)
            bad[-1] ^= 0x01
            try:
                ctx = init_d(key48, iv, aad)
                for off in range(0, len(bad), 7):
                    upd_d(ctx, bytes(bad[off:off + 7]))
                fin_d(ctx)
                assert False, f"{prefix} 篡改标签应抛出 NativeError"
            except NativeError:
                pass
    for fn in (
        lambda: sm4.sm4_cbc_mac_init(b"short"),
        lambda: sm4.sm4_cbc_sm3_hmac_encrypt_init(b"short", iv, aad),
        lambda: sm4.sm4_ctr_sm3_hmac_decrypt_init(key48, b"short", aad),
    ):
        try:
            fn()
            assert False, "组合模式非法长度应抛出 ValueError"
        except ValueError:
            pass

    # sm2_z256_point_set_xy：与生成元坐标往返一致，非法点抛 NativeError
    one = sm2_z256.sm2_z256_one()
    gen = sm2_z256.sm2_z256_point_mul_generator(one)
    gx, gy = sm2_z256.sm2_z256_point_get_xy(gen)
    P = sm2_z256.sm2_z256_point_set_xy(gx, gy)
    assert sm2_z256.sm2_z256_point_equ(gen, P)
    try:
        sm2_z256.sm2_z256_point_set_xy((c_uint64 * 4)(), (c_uint64 * 4)())
        assert False, "不在曲线上的坐标应抛出 NativeError"
    except NativeError:
        pass

    # sm9_z256_prime：头文件声明名未导出，包装调用库实际导出的 sm9_256_prime
    p_hex = "b640000002a3a6f1d603ab4ff58ec74521f2934b1a7aeedbe56f9b27e351457d"
    p = sm9_z256.z256_prime()
    assert sm9_z256.z256_to_hex(p) == p_hex
    p[0] ^= 1
    assert sm9_z256.z256_to_hex(sm9_z256.z256_prime()) == p_hex, "z256_prime 应返回独立副本"

    # sm9_z256_get_booth：直接转发动态库结果，校验与公式一致（含 window_size=31 直接转发）
    def booth_ref(val, w, idx):
        x = sum(int(val[k]) << (64 * k) for k in range(4))
        mask = (1 << w) - 1
        if idx == 0:
            return ((x << 1) & mask) - (x & mask)
        j = idx * w - 1
        return ((x >> j) & mask) - ((x >> (j + 1)) & mask)
    val = sm9_z256.z256_from_hex("0123456789ABCDEF" * 4)
    for w in (1, 5, 31):
        nwin = (256 + w - 1) // w
        for idx in (0, 1, nwin - 1):
            assert sm9_z256.z256_get_booth(val, w, idx) == booth_ref(val, w, idx)
    for w, idx in ((0, 0), (32, 0), (5, -1), (True, 0)):
        try:
            sm9_z256.z256_get_booth(val, w, idx)
            assert False, "z256_get_booth 非法参数应抛出 ValueError"
        except ValueError:
            pass

    # sm9_z256_point_dbl_x5：等于连续5次倍点
    g1 = sm9_z256.z256_generator()
    expected = g1
    for _ in range(5):
        expected = sm9_z256.z256_point_dbl(expected)
    assert sm9_z256.z256_point_equ(sm9_z256.z256_point_dbl_x5(g1), expected)


@test("回归: 官方标准测试向量（SM3/SM4/ZUC）")
def test_reg_official_vectors():
    # SM3 标准向量（官方 tests/sm3test.c）
    def digest(data):
        return sm3.sm3_finish(_sm3_hash(data))
    assert digest(b"abc").hex() == (
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0")
    assert digest(b"abcd" * 16).hex() == (
        "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732")
    # SM4 单块标准向量（GB/T 32907 / 官方 tests/sm4test.c）
    key = bytes.fromhex("0123456789abcdeffedcba9876543210")
    enc = sm4.sm4_set_encrypt_key(key)
    dec = sm4.sm4_set_decrypt_key(key)
    ct = sm4.sm4_encrypt(enc, key)
    assert ct.hex() == "681edf34d206965e86b3e94f536e4246"
    assert sm4.sm4_encrypt(dec, ct) == key
    # ZUC-128 密钥流标准向量（官方 tests/zuctest.c）
    zuc_vectors = [
        ("00" * 16, "00" * 16, "27bede74018082da"),
        ("ff" * 16, "ff" * 16, "0657cfa07096398b"),
        ("3d4c4be96a82fdaeb58f641db17b455b",
         "84319aa8de6915ca1f6bda6bfbd8c766", "14f1c2723279c419"),
    ]
    for khex, ihex, expect in zuc_vectors:
        st = zuc.ZUC_STATE()
        zuc.zuc_init(st, bytes.fromhex(khex), bytes.fromhex(ihex))
        assert zuc.zuc_generate_keystream(st, 2).hex() == expect


@test("回归: SM2 OpenSSL 互操作向量")
def test_reg_sm2_openssl_vector():
    # 由 OpenSSL 3.0.13 生成：SM2 私钥、默认 ID "1234567812345678" 下的 SM3-with-SM2 签名
    priv = bytes.fromhex(
        "99ce5222b31afa57ddce511daa281a9fcf2df68d3ef44625c9bbd03830c10ec2")
    key = sm2.SM2_KEY()
    sm2.sm2_key_set_private_key(key, priv)
    x, y = sm2_z256.sm2_z256_point_get_xy(key.public_key)
    assert sm2_z256.sm2_z256_to_bytes(x).hex() == (
        "e4f6b59aa2974b06b9b07b09b3a0f8c3a21ded19833aa2d7390f4cdd7aa0be81")
    assert sm2_z256.sm2_z256_to_bytes(y).hex() == (
        "2479041f7da678534d4792440c2177a9b6ab8605e672780226c079f671040207")
    msg = b"GmLLC SM2 interoperability vector"
    sig = bytes.fromhex(
        "3045022100f59a7d5e412120a0e16a77d5b51ec4ab4b1bbbfe30c61187f3d82cfe521ce575"
        "02200e612b3116c15593f1dd01c9c0a48523008690970e6471b92ce769b8f999add6")
    ctx = sm2.sm2_verify_init(key)
    sm2.sm2_verify_update(ctx, msg)
    assert sm2.sm2_verify_finish(ctx, sig), "OpenSSL 生成的 SM2 签名应通过 GmLLC 验签"


@test("回归: SM9 标准向量（主密钥提取与签名验签）")
def test_reg_sm9_standard_vector():
    # GM/T 0044 / GmSSL tests/sm9test.c 中的签名主密钥与用户密钥标准示例
    import ctypes
    mpk = sm9.SM9_SIGN_MASTER_KEY()
    ks = sm9_z256.z256_from_hex(
        "000130E78459D78545CB54C587E02CF480CE0B66340F319F348A1D5B1F2DC5F4")
    for i in range(4):
        mpk.ks[i] = ks[i]
    ppubs = sm9_z256.z256_twist_point_mul_generator(ks)
    ctypes.memmove(ctypes.byref(mpk.Ppubs), ctypes.byref(ppubs),
                   ctypes.sizeof(ppubs))
    key = sm9.sm9_sign_master_key_extract_key(mpk, "Alice")
    ds_expected = sm9_z256.z256_point_from_hex(
        "A5702F05CF1315305E2D6EB64B0DEB923DB1A0BCF0CAFF90523AC8754AA69820\n"
        "78559A844411F9825C109F5EE3F52D720DD01785392A727BB1556952B2B013D3")
    assert sm9_z256.z256_point_equ(key.ds, ds_expected), "SM9 用户签名私钥与标准向量不一致"
    msg = b"Chinese IBS standard"
    sctx = sm9.sm9_sign_init()
    sm9.sm9_sign_update(sctx, msg)
    sig = sm9.sm9_sign_finish(sctx, key)
    vctx = sm9.sm9_verify_init()
    sm9.sm9_verify_update(vctx, msg)
    assert sm9.sm9_verify_finish(vctx, sig, mpk, "Alice"), "SM9 标准向量签名验签失败"


@test("回归: 固定种子随机化属性测试")
def test_reg_randomized_properties():
    import random
    rng = random.Random(0xC0FFEE)

    def rand_bytes(n):
        return bytes(rng.randrange(256) for _ in range(n))

    for _ in range(10):
        msg = rand_bytes(rng.randrange(0, 200))
        # SM3 随机分块流式与一次性一致
        ctx = sm3.sm3_init()
        pos = 0
        while pos < len(msg):
            step = rng.randrange(1, 20)
            sm3.sm3_update(ctx, msg[pos:pos + step])
            pos += step
        sm3.sm3_update(ctx, b"")
        msg_digest = sm3.sm3_finish(_sm3_hash(msg))
        assert sm3.sm3_finish(ctx) == msg_digest

        # SM4 CBC-Padding 与 GCM（随机 taglen、AAD、长度）往返
        key = rand_bytes(16)
        iv = rand_bytes(16)
        enc_k = sm4.sm4_set_encrypt_key(key)
        dec_k = sm4.sm4_set_decrypt_key(key)
        cbc_ct = sm4.sm4_cbc_padding_encrypt(enc_k, iv, msg)
        assert sm4.sm4_cbc_padding_decrypt(dec_k, iv, cbc_ct) == msg
        taglen = rng.choice((12, 13, 14, 15, 16))
        aad = rand_bytes(rng.randrange(0, 33))
        gcm_ct, gcm_tag = sm4.sm4_gcm_encrypt(enc_k, iv, aad, msg, taglen)
        assert sm4.sm4_gcm_decrypt(enc_k, iv, aad, gcm_ct, gcm_tag) == msg
        bad_tag = bytearray(gcm_tag)
        bad_tag[0] ^= 0x80
        try:
            sm4.sm4_gcm_decrypt(enc_k, iv, aad, gcm_ct, bytes(bad_tag))
            assert False, "GCM 被篡改标签应抛 NativeError"
        except NativeError:
            pass

        # SM4 CBC/CTR-SM3-HMAC 随机分块与篡改检测
        key48 = rand_bytes(48)
        aad2 = rand_bytes(rng.randrange(0, 20))
        for prefix in ("cbc", "ctr"):
            init_e = getattr(sm4, f"sm4_{prefix}_sm3_hmac_encrypt_init")
            upd_e = getattr(sm4, f"sm4_{prefix}_sm3_hmac_encrypt_update")
            fin_e = getattr(sm4, f"sm4_{prefix}_sm3_hmac_encrypt_finish")
            init_d = getattr(sm4, f"sm4_{prefix}_sm3_hmac_decrypt_init")
            upd_d = getattr(sm4, f"sm4_{prefix}_sm3_hmac_decrypt_update")
            fin_d = getattr(sm4, f"sm4_{prefix}_sm3_hmac_decrypt_finish")
            c = init_e(key48, iv, aad2)
            ct = b""
            pos = 0
            while pos < len(msg):
                step = rng.randrange(1, 23)
                ct += upd_e(c, msg[pos:pos + step])
                pos += step
            ct += fin_e(c)
            d = init_d(key48, iv, aad2)
            out = b""
            pos = 0
            while pos < len(ct):
                step = rng.randrange(1, 19)
                out += upd_d(d, ct[pos:pos + step])
                pos += step
            out += fin_d(d)
            assert out == msg, f"{prefix}-SM3-HMAC 随机分块解密不一致"
            bad = bytearray(ct)
            bad[-1] ^= 0x01
            try:
                d = init_d(key48, iv, aad2)
                upd_d(d, bytes(bad))
                fin_d(d)
                assert False, f"{prefix}-SM3-HMAC 篡改标签应抛 NativeError"
            except NativeError:
                pass

    # SM2 随机消息签名/验签与加解密
    keypair = sm2.sm2_key_generate()
    for _ in range(6):
        msg = rand_bytes(rng.randrange(1, 120))
        dgst = sm3.sm3_finish(_sm3_hash(msg))
        sig = sm2.sm2_sign(keypair, dgst)
        assert sm2.sm2_verify(keypair, dgst, sig)
        ct = sm2.sm2_encrypt(keypair, msg)
        assert sm2.sm2_decrypt(keypair, ct) == msg


@test("回归: SM4 其余流式/CTR32/GF128 导出接口")
def test_reg_sm4_all_exports():
    key = bytes(range(16))
    enc = sm4.sm4_set_encrypt_key(key)
    iv = bytes(range(16))
    msg = bytes(range(32))
    a = sm4.gf128_from_hex("00" * 15 + "01")
    b = sm4.gf128_mul_by_2(a)
    assert len(sm4.gf128_to_bytes(b)) == 16
    _, out1 = sm4.sm4_ctr_encrypt(enc, iv, msg)
    _, dec1 = sm4.sm4_ctr_encrypt(enc, iv, out1)
    assert dec1 == msg
    _, out2 = sm4.sm4_ctr32_encrypt(enc, iv, msg)
    _, dec2 = sm4.sm4_ctr32_encrypt(enc, iv, out2)
    assert dec2 == msg
    _, blocks1 = sm4.sm4_ctr_encrypt_blocks(enc, iv, msg)
    _, blocks2 = sm4.sm4_ctr32_encrypt_blocks(enc, iv, msg)
    assert len(blocks1) == len(msg) and len(blocks2) == len(msg)
    ctx = sm4.sm4_ofb_encrypt_init(key, iv)
    out = (sm4.sm4_ofb_encrypt_update(ctx, msg[:5]) +
           sm4.sm4_ofb_encrypt_update(ctx, msg[5:]) +
           sm4.sm4_ofb_encrypt_finish(ctx))
    assert out == sm4.sm4_ofb_encrypt(enc, iv, msg)[1]
    ctx = sm4.sm4_ofb_encrypt_init(key, iv)
    dec = (sm4.sm4_ofb_encrypt_update(ctx, out[:7]) +
           sm4.sm4_ofb_encrypt_update(ctx, out[7:]) +
           sm4.sm4_ofb_encrypt_finish(ctx))
    assert dec == msg
    ectx = sm4.sm4_cfb_encrypt_init(key, iv, 5)
    ct = (sm4.sm4_cfb_encrypt_update(ectx, msg[:6]) +
          sm4.sm4_cfb_encrypt_update(ectx, msg[6:]) +
          sm4.sm4_cfb_encrypt_finish(ectx))
    assert ct == sm4.sm4_cfb_encrypt(enc, 5, iv, msg)[1]
    dctx = sm4.sm4_cfb_decrypt_init(key, iv, 5)
    pt = (sm4.sm4_cfb_decrypt_update(dctx, ct[:4]) +
          sm4.sm4_cfb_decrypt_update(dctx, ct[4:]) +
          sm4.sm4_cfb_decrypt_finish(dctx))
    assert pt == msg


@test("回归: SM2 剩余导出接口")
def test_reg_sm2_all_exports():
    key = sm2.sm2_key_generate()
    key2 = sm2.SM2_KEY()
    sm2.sm2_key_set_public_key(key2, key.public_key)
    assert sm2.sm2_public_key_equ(key, key2)
    msg = b"reset verify test"
    sctx = sm2.sm2_sign_init(key)
    sm2.sm2_sign_update(sctx, msg)
    sig = sm2.sm2_sign_finish(sctx)
    vctx = sm2.sm2_verify_init(key)
    sm2.sm2_verify_update(vctx, b"wrong")
    sm2.sm2_verify_reset(vctx)
    sm2.sm2_verify_update(vctx, msg)
    assert sm2.sm2_verify_finish(vctx, sig)
    pt = b"decrypt reset test"
    ct = sm2.sm2_encrypt(key, pt)
    dctx = sm2.sm2_decrypt_init()
    sm2.sm2_decrypt_update(dctx, ct[:5])
    sm2.sm2_decrypt_reset(dctx)
    sm2.sm2_decrypt_update(dctx, ct)
    assert sm2.sm2_decrypt_finish(dctx, key) == pt
    ctx = sm3.sm3_init()
    sm3.sm3_update(ctx, b"fast verify")
    dgst = sm3.sm3_finish(ctx)
    fast_priv = sm2.sm2_fast_sign_compute_key(key)
    pre_comp = sm2.sm2_fast_sign_pre_compute()
    r, s = sm2.sm2_fast_sign(fast_priv, pre_comp, dgst)
    fast_vctx = sm2.sm2_verify_init(key)
    assert sm2.sm2_fast_verify(fast_vctx.public_point_table, dgst, r, s)


@test("回归: SM2 Z256 剩余算术导出接口")
def test_reg_sm2_z256_remaining_math():
    from ctypes import c_uint64
    h = sm2_z256.sm2_z256_from_hex
    a = h("00" * 31 + "03")
    b = h("00" * 31 + "05")
    assert sm2_z256.sm2_z256_cmp(a, b) < 0
    assert sm2_z256.sm2_z256_cmp(a, a) == 0
    assert sm2_z256.sm2_z256_equ(sm2_z256.sm2_z256_copy(a), a)
    r, carry = sm2_z256.sm2_z256_add(a, b)
    assert sm2_z256.sm2_z256_equ_hex(r, "00" * 31 + "08") and carry == 0
    r, borrow = sm2_z256.sm2_z256_sub(b, a)
    assert sm2_z256.sm2_z256_equ_hex(r, "00" * 31 + "02") and borrow == 0
    prod = sm2_z256.sm2_z256_mul(a, b)
    low = (c_uint64 * 4)(*prod[:4])
    assert sm2_z256.sm2_z256_equ_hex(low, "00" * 31 + "0f")
    assert sm2_z256.sm2_z256_equ_hex(sm2_z256.sm2_z256_modp_dbl(a), "00" * 31 + "06")
    assert sm2_z256.sm2_z256_equ_hex(sm2_z256.sm2_z256_modp_tri(a), "00" * 31 + "09")
    assert sm2_z256.sm2_z256_equ_hex(
        sm2_z256.sm2_z256_modp_haf(sm2_z256.sm2_z256_modp_dbl(a)), "00" * 31 + "03")
    assert sm2_z256.sm2_z256_equ_hex(sm2_z256.sm2_z256_modp_sub(b, a), "00" * 31 + "02")
    ma = sm2_z256.sm2_z256_modp_to_mont(a)
    mb = sm2_z256.sm2_z256_modp_to_mont(b)
    assert sm2_z256.sm2_z256_equ_hex(sm2_z256.sm2_z256_modp_from_mont(ma), "00" * 31 + "03")
    assert sm2_z256.sm2_z256_equ_hex(
        sm2_z256.sm2_z256_modp_from_mont(sm2_z256.sm2_z256_modp_mont_mul(ma, mb)),
        "00" * 31 + "0f")
    assert sm2_z256.sm2_z256_equ_hex(
        sm2_z256.sm2_z256_modp_from_mont(sm2_z256.sm2_z256_modp_mont_sqr(ma)),
        "00" * 31 + "09")
    assert sm2_z256.sm2_z256_equ_hex(
        sm2_z256.sm2_z256_modp_from_mont(sm2_z256.sm2_z256_modp_mont_exp(ma, b)),
        "00" * 31 + "f3")
    inv = sm2_z256.sm2_z256_modp_mont_inv(ma)
    assert sm2_z256.sm2_z256_equ_hex(
        sm2_z256.sm2_z256_modp_from_mont(sm2_z256.sm2_z256_modp_mont_mul(ma, inv)),
        "00" * 31 + "01")
    m4 = sm2_z256.sm2_z256_modp_to_mont(h("00" * 31 + "04"))
    assert sm2_z256.sm2_z256_equ_hex(
        sm2_z256.sm2_z256_modp_from_mont(sm2_z256.sm2_z256_modp_mont_sqrt(m4)),
        "00" * 31 + "02")
    assert sm2_z256.sm2_z256_equ_hex(sm2_z256.sm2_z256_modn_add(a, b), "00" * 31 + "08")
    assert sm2_z256.sm2_z256_equ_hex(sm2_z256.sm2_z256_modn_sub(b, a), "00" * 31 + "02")
    assert sm2_z256.sm2_z256_equ_hex(sm2_z256.sm2_z256_modn_mul(a, b), "00" * 31 + "0f")
    assert sm2_z256.sm2_z256_equ_hex(sm2_z256.sm2_z256_modn_sqr(a), "00" * 31 + "09")
    assert sm2_z256.sm2_z256_equ_hex(sm2_z256.sm2_z256_modn_exp(a, b), "00" * 31 + "f3")
    na = sm2_z256.sm2_z256_modn_to_mont(a)
    nb = sm2_z256.sm2_z256_modn_to_mont(b)
    assert sm2_z256.sm2_z256_equ_hex(sm2_z256.sm2_z256_modn_from_mont(na), "00" * 31 + "03")
    assert sm2_z256.sm2_z256_equ_hex(
        sm2_z256.sm2_z256_modn_from_mont(sm2_z256.sm2_z256_modn_mont_mul(na, nb)),
        "00" * 31 + "0f")
    assert sm2_z256.sm2_z256_equ_hex(
        sm2_z256.sm2_z256_modn_from_mont(sm2_z256.sm2_z256_modn_mont_sqr(na)),
        "00" * 31 + "09")
    assert sm2_z256.sm2_z256_equ_hex(
        sm2_z256.sm2_z256_modn_from_mont(sm2_z256.sm2_z256_modn_mont_exp(na, b)),
        "00" * 31 + "f3")
    ninv = sm2_z256.sm2_z256_modn_from_mont(sm2_z256.sm2_z256_modn_mont_inv(na))
    assert sm2_z256.sm2_z256_equ_hex(sm2_z256.sm2_z256_modn_mul(a, ninv), "00" * 31 + "01")


@test("回归: SM2 Z256 剩余点运算导出接口")
def test_reg_sm2_z256_remaining_points():
    h = sm2_z256.sm2_z256_from_hex
    k1 = h("00" * 31 + "01")
    k2 = h("00" * 31 + "02")
    k3 = h("00" * 31 + "03")
    k5 = h("00" * 31 + "05")
    gen = sm2_z256.sm2_z256_point_mul_generator(k1)
    p2 = sm2_z256.sm2_z256_point_mul_generator(k2)
    assert sm2_z256.sm2_z256_point_equ(sm2_z256.sm2_z256_point_dbl(gen), p2)
    raw = sm2_z256.sm2_z256_point_to_bytes(gen)
    assert len(raw) == 64
    assert sm2_z256.sm2_z256_point_equ(gen, sm2_z256.sm2_z256_point_from_bytes(raw))
    x, y = sm2_z256.sm2_z256_point_get_xy(gen)
    xb = sm2_z256.sm2_z256_to_bytes(x)
    yb = sm2_z256.sm2_z256_to_bytes(y)
    assert sm2_z256.sm2_z256_point_equ(
        gen, sm2_z256.sm2_z256_point_from_x_bytes(xb, yb[-1] & 1))
    ph = sm2_z256.sm2_z256_point_from_hash(b"hash-to-point-test", 0)
    assert sm2_z256.sm2_z256_point_is_on_curve(ph)
    aff = sm2_z256.SM2_Z256_AFFINE_POINT()
    aff.x = sm2_z256.sm2_z256_modp_to_mont(x)
    aff.y = sm2_z256.sm2_z256_modp_to_mont(y)
    assert sm2_z256.sm2_z256_point_equ(sm2_z256.sm2_z256_point_copy_affine(aff), gen)
    x2, y2 = sm2_z256.sm2_z256_point_get_xy(p2)
    aff2 = sm2_z256.SM2_Z256_AFFINE_POINT()
    aff2.x = sm2_z256.sm2_z256_modp_to_mont(x2)
    aff2.y = sm2_z256.sm2_z256_modp_to_mont(y2)
    assert sm2_z256.sm2_z256_point_equ(
        sm2_z256.sm2_z256_point_add_affine(gen, aff2),
        sm2_z256.sm2_z256_point_mul_generator(k3))
    assert sm2_z256.sm2_z256_point_equ(
        sm2_z256.sm2_z256_point_sub_affine(gen, aff2),
        sm2_z256.sm2_z256_point_neg(gen))
    assert sm2_z256.sm2_z256_point_equ(
        sm2_z256.sm2_z256_point_sub(gen, p2),
        sm2_z256.sm2_z256_point_neg(gen))
    assert sm2_z256.sm2_z256_point_equ(
        sm2_z256.sm2_z256_point_mul_sum(k2, gen, k3),
        sm2_z256.sm2_z256_point_mul_generator(k5))


@test("回归: SM9 加密密钥 DER/PEM 剩余导出接口")
def test_reg_sm9_enc_der_pem_exports():
    passwd = "pass123"
    master = sm9.sm9_enc_master_key_generate()
    key = sm9.sm9_enc_master_key_extract_key(master, "bob@test.com")
    der = sm9.sm9_enc_master_key_info_encrypt_to_der(master, passwd)
    m2 = sm9.sm9_enc_master_key_info_decrypt_from_der(passwd, der)
    assert (sm9.sm9_enc_master_public_key_to_bytes(master) ==
            sm9.sm9_enc_master_public_key_to_bytes(m2))
    pem = sm9.sm9_enc_master_key_info_encrypt_to_pem(master, passwd)
    m3 = sm9.sm9_enc_master_key_info_decrypt_from_pem(passwd, pem)
    assert (sm9.sm9_enc_master_public_key_to_bytes(master) ==
            sm9.sm9_enc_master_public_key_to_bytes(m3))
    mpk_der = sm9.sm9_enc_master_public_key_to_der(master)
    mpk2 = sm9.SM9_ENC_MASTER_KEY()
    sm9.sm9_enc_master_public_key_from_der(mpk2, mpk_der)
    assert (sm9.sm9_enc_master_public_key_to_bytes(master) ==
            sm9.sm9_enc_master_public_key_to_bytes(mpk2))
    kder = sm9.sm9_enc_key_info_encrypt_to_der(key, passwd)
    k2 = sm9.sm9_enc_key_info_decrypt_from_der(passwd, kder)
    ct = sm9.sm9_encrypt(master, "bob@test.com", b"hello sm9 enc der")
    assert sm9.sm9_decrypt(k2, "bob@test.com", ct) == b"hello sm9 enc der"


def _quiet_c_stdout(func):
    """临时重定向 fd 1，屏蔽直接写 C stdout 的调试打印。"""
    import ctypes
    sys.stdout.flush()
    saved = os.dup(1)
    flush = None
    try:
        libc = ctypes.CDLL("ucrtbase") if os.name == "nt" else ctypes.CDLL(None)
        flush = libc.fflush
        flush.argtypes = [ctypes.c_void_p]
        flush.restype = ctypes.c_int
    except Exception:
        flush = None
    try:
        with open(os.devnull, "w") as null:
            os.dup2(null.fileno(), 1)
            func()
            if flush is not None:
                flush(None)
            sys.stdout.flush()
    finally:
        os.dup2(saved, 1)
        os.close(saved)


@test("回归: SM9 Z256 其余算术导出接口")
def test_reg_sm9_z256_remaining_math():
    z = sm9_z256
    h = z.z256_from_hex
    a = h("00" * 31 + "03")
    b = h("00" * 31 + "05")
    assert z.z256_equ(z.z256_copy(a), a)
    r, carry = z.z256_add(a, b)
    assert z.z256_equ_hex(r, "00" * 31 + "08") and carry == 0
    r, borrow = z.z256_sub(b, a)
    assert z.z256_equ_hex(r, "00" * 31 + "02") and borrow == 0
    prod = z.z256_mul(a, b)
    assert len(prod) == 8 and prod[0] == 15 and all(v == 0 for v in prod[1:])
    assert z.z256_equ_hex(z.z256_from_bytes(z.z256_to_bytes(a)), "00" * 31 + "03")
    limit = h("7f" + "00" * 31)
    assert z.z256_cmp(z.z256_rand_range(limit), limit) < 0
    assert z.z256_equ_hex(z.z256_modp_dbl(a), "00" * 31 + "06")
    assert z.z256_equ_hex(z.z256_modp_tri(a), "00" * 31 + "09")
    assert z.z256_equ_hex(z.z256_modp_haf(z.z256_modp_dbl(a)), "00" * 31 + "03")
    assert z.z256_equ_hex(z.z256_modp_sub(b, a), "00" * 31 + "02")
    ma = z.z256_modp_to_mont(a)
    mb = z.z256_modp_to_mont(b)
    assert z.z256_equ_hex(z.z256_modp_from_mont(ma), "00" * 31 + "03")
    assert z.z256_equ_hex(
        z.z256_modp_from_mont(z.z256_modp_mont_mul(ma, mb)), "00" * 31 + "0f")
    assert z.z256_equ_hex(
        z.z256_modp_from_mont(z.z256_modp_mont_sqr(ma)), "00" * 31 + "09")
    assert z.z256_equ_hex(
        z.z256_modp_from_mont(z.z256_modp_mont_pow(ma, b)), "00" * 31 + "f3")
    minv = z.z256_modp_mont_inv(ma)
    assert z.z256_equ_hex(
        z.z256_modp_from_mont(z.z256_modp_mont_mul(ma, minv)), "00" * 31 + "01")
    assert z.z256_equ_hex(z.z256_modn_add(a, b), "00" * 31 + "08")
    assert z.z256_equ_hex(z.z256_modn_mul(a, b), "00" * 31 + "0f")
    assert z.z256_equ_hex(z.z256_modn_pow(a, h("00" * 31 + "02")), "00" * 31 + "09")
    ninv = z.z256_modn_inv(a)
    assert z.z256_equ_hex(z.z256_modn_mul(a, ninv), "00" * 31 + "01")
    assert len(z.z256_to_bytes(z.z256_modn_from_hash(b"\x01" * 40))) == 32
    _quiet_c_stdout(lambda: z.z256_print_bn("bn", a))

    fa = z.fp2_rand()
    fb = z.fp2_rand()
    fone = z.fp2_set_one()
    fzero = z.fp2_set_zero()
    assert z.fp2_equ(z.fp2_copy(fa), fa)
    assert z.fp2_is_zero(fzero) and not z.fp2_is_zero(fa)
    assert z.fp2_equ(z.fp2_from_bytes(z.fp2_to_bytes(fa)), fa)
    assert not z.fp2_is_zero(z.fp2_a_mul_u(fa))
    assert z.fp2_equ(z.fp2_sub(z.fp2_add(fa, fb), fb), fa)
    assert z.fp2_equ(z.fp2_tri(fa), z.fp2_add(z.fp2_add(fa, fa), fa))
    assert z.fp2_equ(z.fp2_haf(z.fp2_add(fa, fa)), fa)
    assert z.fp2_equ(z.fp2_div(fa, fb), z.fp2_mul(fa, z.fp2_inv(fb)))
    assert z.fp2_equ(z.fp2_sqr_u(fa), z.fp2_mul(z.fp2_sqr(fa), z.fp2_a_mul_u(fone)))
    assert z.fp2_equ(z.fp2_frobenius(z.fp2_frobenius(fa)), fa)

    qa = z.fp4_rand()
    qb = z.fp4_rand()
    mont_one = z.z256_modp_to_mont(z.z256_set_one())
    assert z.fp4_equ(z.fp4_copy(qa), qa)
    assert z.fp4_equ(z.fp4_from_bytes(z.fp4_to_bytes(qa)), qa)
    assert z.fp4_equ(z.fp4_sub(z.fp4_add(qa, qb), qb), qa)
    assert z.fp4_equ(z.fp4_dbl(qa), z.fp4_add(qa, qa))
    assert z.fp4_equ(z.fp4_haf(z.fp4_dbl(qa)), qa)
    assert z.fp4_equ(z.fp4_mul_fp(qa, mont_one), qa)
    assert z.fp4_equ(z.fp4_sqr(qa), z.fp4_mul(qa, qa))
    assert z.fp4_equ(z.fp4_mul(z.fp4_mul(qa, z.fp4_inv(qa)), qa), qa)
    assert not z.fp4_is_zero(z.fp4_a_mul_v(qa))
    assert not z.fp4_is_zero(z.fp4_mul_v(qa, qb))
    assert not z.fp4_is_zero(z.fp4_sqr_v(qa))
    assert not z.fp4_is_zero(z.fp4_mul_fp2(qa, z.fp2_rand()))
    assert not z.fp4_is_zero(z.fp4_frobenius(qa))
    assert not z.fp4_is_zero(z.fp4_frobenius2(qa))
    assert not z.fp4_is_zero(z.fp4_frobenius3(qa))

    ta = z.fp12_rand()
    tb = z.fp12_rand()
    tone = z.fp12_set_one()
    tzero = z.fp12_set_zero()
    assert z.fp12_equ(z.fp12_copy(ta), ta)
    assert z.fp12_equ(z.fp12_sub(z.fp12_add(ta, tb), tb), ta)
    assert z.fp12_equ(z.fp12_dbl(ta), z.fp12_add(ta, ta))
    assert z.fp12_equ(z.fp12_tri(ta), z.fp12_add(z.fp12_add(ta, ta), ta))
    assert z.fp12_equ(z.fp12_sqr(ta), z.fp12_mul(ta, ta))
    assert z.fp12_equ(z.fp12_mul(ta, z.fp12_inv(ta)), tone)
    assert z.fp12_equ(z.fp12_pow(ta, h("00" * 31 + "02")), z.fp12_sqr(ta))
    zero4 = z.Fp4()
    assert z.fp12_equ(z.fp12_set(zero4, zero4, zero4), tzero)
    three4 = (z.fp4_rand(), z.fp4_rand(), z.fp4_rand())
    assert not z.fp12_equ(z.fp12_set(*three4), tzero)
    _quiet_c_stdout(lambda: z.fp12_print_bn("fp12", ta))


@test("回归: SM9 Z256 其余点与配对导出接口")
def test_reg_sm9_z256_remaining_points():
    z = sm9_z256
    p1 = z.z256_generator()
    p1b = z.z256_point_dbl(p1)
    k3 = z.z256_from_hex("00" * 31 + "03")
    p3 = z.z256_point_mul(k3, p1)
    aff = z.z256_point_to_affine(p1)
    assert z.z256_point_equ(z.z256_point_copy_affine(aff), p1)
    aff2 = z.z256_point_to_affine(p1b)
    assert z.z256_point_equ(z.z256_point_add_affine(p1, aff2), p3)
    assert z.z256_point_equ(
        z.z256_point_sub_affine(p1, aff2), z.z256_point_neg(p1))
    assert z.z256_point_equ(z.z256_point_sub(p1, p1b), z.z256_point_neg(p1))
    p2 = z.z256_twist_generator()
    assert not z.z256_twist_point_is_at_infinity(p2)
    assert z.z256_twist_point_is_on_curve(z.z256_twist_point_neg(p2))
    assert z.z256_twist_point_is_on_curve(z.z256_twist_point_pi1(p2))
    assert z.z256_twist_point_is_on_curve(z.z256_twist_point_pi2(p2))
    assert z.z256_twist_point_is_on_curve(z.z256_twist_point_neg_pi2(p2))
    octets = z.z256_twist_point_to_uncompressed_octets(p2)
    q = z.z256_twist_point_from_uncompressed_octets(octets)
    assert z.z256_twist_point_to_uncompressed_octets(q) == octets
    r, lw = z.z256_eval_g_tangent(p2, aff)
    assert z.z256_twist_point_is_on_curve(r)
    l = z.z256_fp12_line_mul(z.fp12_set_one(), lw)
    assert l is not None
    assert z.z256_final_exponent_hard_part(z.fp12_rand()) is not None


# 运行时函数覆盖跟踪：确保 DECLS 中每个动态库函数都至少被测试调用一次。
NATIVE_CALLS = set()
_COVERAGE_INSTALLED = False


def _install_native_coverage():
    global _COVERAGE_INSTALLED
    if _COVERAGE_INSTALLED:
        return
    from GmLLC import _ctypes_decls

    def wrap(name):
        fn = getattr(gmssl, name)
        def wrapped(*args, **kwargs):
            NATIVE_CALLS.add(name)
            return fn(*args, **kwargs)
        wrapped.__name__ = name
        wrapped.__doc__ = getattr(fn, "__doc__", None)
        wrapped.restype = fn.restype
        wrapped.argtypes = fn.argtypes
        if hasattr(fn, "errcheck"):
            wrapped.errcheck = fn.errcheck
        return wrapped

    for _name in _ctypes_decls.DECLS:
        setattr(gmssl, _name, wrap(_name))
    _COVERAGE_INSTALLED = True


@test("回归: 全部动态库导出函数均被测试运行时触达")
def test_reg_all_native_functions_covered():
    from GmLLC import _ctypes_decls
    missing = sorted(set(_ctypes_decls.DECLS) - NATIVE_CALLS)
    assert not missing, f"未被测试触达的动态库函数({len(missing)}): {', '.join(missing)}"


@test("回归: 集中式 ctypes 声明已应用")
def test_reg_ctypes_declarations():
    from ctypes import c_uint32, c_uint64, c_void_p
    from GmLLC import _ctypes_decls
    assert len(_ctypes_decls.DECLS) >= 500
    for name, (restype, argtypes) in _ctypes_decls.DECLS.items():
        fn = getattr(gmssl, name)
        assert fn.restype == restype, f"{name} restype 未按集中声明设置"
        assert fn.argtypes == list(argtypes), f"{name} argtypes 未按集中声明设置"
    # 关键指针返回与 uint32/uint64 返回函数
    assert gmssl.sm2_z256_one.restype is c_void_p
    assert gmssl.sm9_z256_generator.restype is c_void_p
    assert gmssl.zuc_generate_keyword.restype is c_uint32
    assert gmssl.sm2_z256_add.restype is c_uint64
    assert gmssl.sm3_init.argtypes == [c_void_p]


def _sm3_hash(data):
    ctx = sm3.sm3_init()
    sm3.sm3_update(ctx, data)
    return ctx


# ============================================================
# 主函数
# ============================================================
def main():
    global PASS_COUNT, FAIL_COUNT, SKIP_COUNT

    _install_native_coverage()
    print("=" * 70)
    print("GmLLC 库全面功能测试")
    print("=" * 70)
    sys.stdout.flush()

    # 基础信息
    print("\n[基础信息]")
    test_version()
    test_rand_bytes()

    # SM3
    print("\n[SM3 密码杂凑算法]")
    test_sm3_basic()
    test_sm3_empty()
    test_sm3_streaming()
    test_sm3_class()
    test_sm3_reset()
    test_sm3_copy()
    test_sm3_hmac()
    test_sm3_hmac_diff_key()
    test_sm3_hmac_class()
    test_sm3_kdf()
    test_sm3_kdf_len()
    test_sm3_pbkdf2()
    test_sm3_pbkdf2_deterministic()
    test_sm3_digest()
    test_sm3_compress_blocks()

    # SM4
    print("\n[SM4 分组密码]")
    test_sm4_basic()
    test_sm4_ecb_blocks()
    test_sm4_cbc_padding()
    test_sm4_cbc_blocks()
    test_sm4_cbc_streaming()
    test_sm4_ctr()
    test_sm4_ctr_blocks()
    test_sm4_ctr32()
    test_sm4_gcm()
    test_sm4_gcm_wrong_tag()
    test_sm4_gcm_streaming()
    test_sm4_ecb_class()
    test_sm4_key_len()

    # SM2
    print("\n[SM2 椭圆曲线公钥密码]")
    test_sm2_keygen()
    test_sm2_set_private()
    test_sm2_pubkey_digest()
    test_sm2_compute_z()
    test_sm2_do_sign_verify()
    test_sm2_sign_verify()
    test_sm2_streaming_sign()
    test_sm2_fast_sign()
    test_sm2_fixlen_sign()
    test_sm2_do_encrypt_decrypt()
    test_sm2_encrypt_decrypt()
    test_sm2_pre_comp_encrypt()
    test_sm2_streaming_encrypt()
    test_sm2_ecdh()
    test_sm2_ecdh_uncompressed()
    test_sm2_sign_reset()
    test_sm2_encrypt_reset()
    test_sm2_wrong_signature()
    test_sm2_plaintext_limit()
    test_sm2_digest_len()

    # SM2 Z256
    print("\n[SM2 Z256 低层数学]")
    test_sm2_z256_basic()
    test_sm2_z256_mul_sub()
    test_sm2_z256_bytes()
    test_sm2_z256_cmp()
    test_sm2_z256_params()
    test_sm2_z256_points()
    test_sm2_z256_infinity()
    test_sm2_z256_point_encoding()
    test_sm2_z256_point_from_bytes()
    test_sm2_z256_mul_pre_compute()
    test_sm2_z256_point_add()
    test_sm2_z256_point_neg()
    test_sm2_z256_rand()
    test_sm2_z256_mod_inv()

    # SM9
    print("\n[SM9 标识密码]")
    test_sm9_sign_master_key_gen()
    test_sm9_sign_key_extract()
    test_sm9_sign_verify()
    test_sm9_sign_verify_cn()
    test_sm9_do_sign_verify()
    test_sm9_enc_master_key_gen()
    test_sm9_enc_key_extract()
    test_sm9_encrypt_decrypt()
    test_sm9_do_encrypt_decrypt()
    test_sm9_kem()
    test_sm9_kem_len()
    test_sm9_exchange()
    test_sm9_wrong_id_verify()
    test_sm9_hash1()
    test_sm9_oid()

    # SM9 Z256
    print("\n[SM9 Z256 低层数学]")
    test_sm9_z256_basic()
    test_sm9_z256_bytes()
    test_sm9_z256_hex()
    test_sm9_z256_cmp()
    test_sm9_z256_mod()
    test_sm9_fp2()
    test_sm9_fp4()
    test_sm9_fp12()
    test_sm9_g1_generator()
    test_sm9_g2_generator()
    test_sm9_g1_ops()
    test_sm9_g2_ops()
    test_sm9_g1_scalar_mul()
    test_sm9_g2_scalar_mul()
    test_sm9_pairing()
    test_sm9_g1_encoding()
    test_sm9_g2_encoding()
    test_sm9_final_exponent()
    test_sm9_fp12_serialize()

    # ZUC
    print("\n[ZUC 祖冲之序列密码]")
    test_zuc_basic()
    test_zuc_keystream()
    test_zuc_keyword()
    test_zuc_streaming()
    test_zuc_mac()
    test_zuc_mac_class()
    test_zuc_eea()
    test_zuc_eia()
    test_zuc256_keystream()
    test_zuc256_keyword()
    test_zuc256_mac32()
    test_zuc256_mac64()
    test_zuc256_mac128()
    test_zuc256_mac_class()
    test_zuc_key_len()
    test_zuc_iv_len()

    # 回归测试
    print("\n[回归测试]")
    test_reg_z256_to_hex_bits()
    test_reg_sm2_ciphertext_layout()
    test_reg_point_to_der()
    test_reg_copy_conditional()
    test_reg_zuc_unsigned()
    test_reg_struct_field_types()
    test_reg_zuc256_mac_size_guard()
    test_reg_sm4_iv_validation()
    test_reg_sm4_alignment_gcm_key()
    test_reg_sm3_compress_tuple()
    test_reg_sm2_set_private_key_bytes()
    test_reg_sm2_z256_from_hex_validation()
    test_reg_sm9_exchange_klen()
    test_reg_error_valueerror_alias()
    test_reg_sm2_der_pem_print()
    test_reg_sm3_hkdf()
    test_reg_sm4_new_modes()
    test_reg_sm9_der_pem_print()
    test_reg_z256_extended_print()
    test_reg_hex_bounds()
    test_reg_sm9_bounds_and_empty()
    test_reg_zuc_bounds()
    test_reg_sm4_xts_empty()
    test_reg_sm2_bounds()
    test_reg_zuc_extra()
    test_reg_sm9_z256_eval_g_line()
    test_reg_unicode_temp_path()
    test_reg_dll_error_root_cause()
    test_reg_der_trailing_bytes()
    test_reg_sm2_fixlen_validation()
    test_reg_lowlevel_bounds()
    test_reg_xts_context_cleanup()
    test_reg_sm9_aliases_docs()
    test_reg_z256_zero_negation()
    test_reg_sm9_z256_twist_point_add_general()
    test_reg_sm2_fixlen_encrypt_validation()
    test_reg_parameter_bounds()
    test_reg_rshift_booth()
    test_reg_zuc_mac_streaming_semantics()
    test_reg_boundary_checks()
    test_reg_type_and_digest_checks()
    test_reg_constants_and_text_params()
    test_reg_combined_modes_and_extra_exports()
    test_reg_official_vectors()
    test_reg_sm2_openssl_vector()
    test_reg_sm9_standard_vector()
    test_reg_randomized_properties()
    test_reg_sm4_all_exports()
    test_reg_sm2_all_exports()
    test_reg_sm2_z256_remaining_math()
    test_reg_sm2_z256_remaining_points()
    test_reg_sm9_enc_der_pem_exports()
    test_reg_sm9_z256_remaining_math()
    test_reg_sm9_z256_remaining_points()
    test_reg_ctypes_declarations()
    test_reg_all_native_functions_covered()

    # 结果汇总
    print("\n" + "=" * 70)
    total = PASS_COUNT + FAIL_COUNT + SKIP_COUNT
    print(f"测试结果: {total} 项测试")
    print(f"  通过: {PASS_COUNT}")
    print(f"  失败: {FAIL_COUNT}")
    if FAIL_DETAILS:
        print("\n失败详情:")
        for i, detail in enumerate(FAIL_DETAILS, 1):
            print(f"\n--- 失败 #{i} ---")
            print(detail)
    print("=" * 70)

    return FAIL_COUNT == 0


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
