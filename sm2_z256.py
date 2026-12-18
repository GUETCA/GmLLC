# Copyright 2024-2026 The GmLLC Project.
# Licensed under the Apache License, Version 2.0 (see LICENSE).
#
# sm2_z256.py - SM2 Z256 低层数学接口
# 封装 sm2_z256.h 中的大整数、模运算与椭圆曲线点运算

from ctypes import *
from . import gmssl, _check, _check_consumed
from .error import NativeError

# === 类型定义 ===
# sm2_z256_t = uint64_t[4]
# sm2_z512_t = uint64_t[8]

_HEX_CHARS = set("0123456789abcdefABCDEF")

def _is_valid_hex(hex_str, nchars):
    """校验是否为指定长度的十六进制字符串"""
    return (isinstance(hex_str, str) and len(hex_str) == nchars
            and all(ch in _HEX_CHARS for ch in hex_str))

def _validate_hex(hex_str, nchars, what):
    """校验十六进制字符串长度与字符集，非法时抛出 ValueError"""
    if not isinstance(hex_str, str) or len(hex_str) != nchars:
        raise ValueError(f"{what}必须为{nchars}个字符")
    if any(ch not in _HEX_CHARS for ch in hex_str):
        raise ValueError(f"{what}包含非法字符")

# === SM2 Z256 基础运算 ===

def sm2_z256_set_one():
    """返回值为1的z256"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_set_one(r)
    return r

def sm2_z256_set_zero():
    """返回值为0的z256"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_set_zero(r)
    return r

def sm2_z256_rand_range(range_val):
    """生成[0, range)范围内的随机z256"""
    r = (c_uint64 * 4)()
    ret = gmssl.sm2_z256_rand_range(r, range_val)
    _check(ret, "sm2_z256_rand_range失败")
    return r

def sm2_z256_copy(a):
    """复制z256值"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_copy(r, a)
    return r

def sm2_z256_copy_conditional(dst, src, move):
    """条件复制：move非0时 dst = src，否则 dst 保持不变（原地修改 dst）"""
    gmssl.sm2_z256_copy_conditional(dst, src, c_uint64(move))
    return dst

def sm2_z256_from_bytes(data):
    """从32字节大端序数据转换为z256"""
    if len(data) != 32:
        raise ValueError(f"需要32字节，实际{len(data)}字节")
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_from_bytes(r, (c_uint8 * 32)(*data))
    return r

def sm2_z256_to_bytes(a):
    """将z256转换为32字节大端序数据"""
    out = (c_uint8 * 32)()
    gmssl.sm2_z256_to_bytes(a, out)
    return bytes(out)

def sm2_z256_cmp(a, b):
    """比较两个z256值"""
    return gmssl.sm2_z256_cmp(a, b)

def sm2_z256_is_zero(a):
    """判断是否为0"""
    return gmssl.sm2_z256_is_zero(a) != 0

def sm2_z256_equ(a, b):
    """判断两值是否相等"""
    return gmssl.sm2_z256_equ(a, b) != 0

def sm2_z256_rshift(a, nbits):
    """右移nbits位（仅支持整数 0..63；GmSSL C 实现按 nbits & 0x3f 处理，
    超出范围会静默回绕，因此在这里显式拒绝）"""
    if (not isinstance(nbits, int) or isinstance(nbits, bool)
            or not (0 <= nbits <= 63)):
        raise ValueError("nbits必须为0到63之间的整数")
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_rshift(r, a, c_uint(nbits))
    return r

def sm2_z256_add(a, b):
    """加法，返回进位"""
    r = (c_uint64 * 4)()
    carry = gmssl.sm2_z256_add(r, a, b)
    return r, carry

def sm2_z256_sub(a, b):
    """减法，返回借位"""
    r = (c_uint64 * 4)()
    borrow = gmssl.sm2_z256_sub(r, a, b)
    return r, borrow

def sm2_z256_mul(a, b):
    """乘法 r[8] = a * b"""
    r = (c_uint64 * 8)()
    gmssl.sm2_z256_mul(r, a, b)
    return r

def sm2_z256_get_booth(a, window_size, i):
    """获取Booth编码值（直接调用动态库 sm2_z256_get_booth）。
    参数校验：window_size 为 1..31 的整数，i 为 0..ceil(256/window_size)-1；
    注意 GmSSL 3.2.0 C 实现中 window_size=31 存在 `1 << 31` 有符号移位未定义行为，
    封装层不做 Python 侧重新计算，直接转发给动态库。"""
    if (not isinstance(window_size, int) or isinstance(window_size, bool)
            or not (1 <= window_size <= 31)):
        raise ValueError("window_size必须为1到31之间的整数")
    nwindows = (256 + window_size - 1) // window_size
    if not isinstance(i, int) or isinstance(i, bool) or not (0 <= i < nwindows):
        raise ValueError(f"i必须为0到{nwindows - 1}之间的整数")
    return gmssl.sm2_z256_get_booth(a, c_uint(window_size), c_int(i))

def sm2_z256_from_hex(hex_str):
    """从64字符十六进制字符串转换为z256"""
    _validate_hex(hex_str, 64, "SM2 z256十六进制串")
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_from_hex(r, hex_str.encode('ascii'))
    return r

def sm2_z256_equ_hex(a, hex_str):
    """判断z256值是否等于十六进制字符串表示的值；非法格式返回False"""
    if not _is_valid_hex(hex_str, 64):
        return False
    return gmssl.sm2_z256_equ_hex(a, hex_str.encode('ascii')) != 0

# === Fp 模p运算 ===

def sm2_z256_modp_add(a, b):
    """Fp 模 p 加法 r = a + b"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modp_add(r, a, b)
    return r

def sm2_z256_modp_dbl(a):
    """Fp 模 p 倍乘 r = 2a"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modp_dbl(r, a)
    return r

def sm2_z256_modp_tri(a):
    """Fp 模 p 三倍运算 r = 3a"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modp_tri(r, a)
    return r

def sm2_z256_modp_sub(a, b):
    """Fp 模 p 减法 r = a - b"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modp_sub(r, a, b)
    return r

def sm2_z256_modp_neg(a):
    """Fp 模 p 取负 r = -a（直接调用动态库，结果保持 GmSSL 原始行为）"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modp_neg(r, a)
    return r

def sm2_z256_modp_haf(a):
    """Fp 模 p 减半运算 r = a / 2"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modp_haf(r, a)
    return r

def sm2_z256_modp_to_mont(a):
    """转换为 Fp 的 Montgomery 表示"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modp_to_mont(a, r)
    return r

def sm2_z256_modp_from_mont(a):
    """从 Fp 的 Montgomery 表示转出"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modp_from_mont(r, a)
    return r

def sm2_z256_modp_mont_mul(a, b):
    """Fp Montgomery 域乘法"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modp_mont_mul(r, a, b)
    return r

def sm2_z256_modp_mont_sqr(a):
    """Fp Montgomery 域平方"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modp_mont_sqr(r, a)
    return r

def sm2_z256_modp_mont_exp(a, e):
    """Fp Montgomery 域幂运算"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modp_mont_exp(r, a, e)
    return r

def sm2_z256_modp_mont_inv(a):
    """Fp Montgomery 域求逆"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modp_mont_inv(r, a)
    return r

def sm2_z256_modp_mont_sqrt(a):
    """Fp Montgomery 域求平方根"""
    r = (c_uint64 * 4)()
    ret = gmssl.sm2_z256_modp_mont_sqrt(r, a)
    _check(ret, "sm2_z256_modp_mont_sqrt失败")
    return r

# === Fn 模n运算 ===

def sm2_z256_modn_add(a, b):
    """Fn 模 n 加法 r = a + b"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modn_add(r, a, b)
    return r

def sm2_z256_modn_sub(a, b):
    """Fn 模 n 减法 r = a - b"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modn_sub(r, a, b)
    return r

def sm2_z256_modn_neg(a):
    """Fn 模 n 取负 r = -a（直接调用动态库，结果保持 GmSSL 原始行为）"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modn_neg(r, a)
    return r

def sm2_z256_modn_mul(a, b):
    """Fn 模 n 乘法 r = a * b"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modn_mul(r, a, b)
    return r

def sm2_z256_modn_sqr(a):
    """Fn 模 n 平方 r = a^2"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modn_sqr(r, a)
    return r

def sm2_z256_modn_exp(a, e):
    """Fn 模 n 幂运算 r = a^e"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modn_exp(r, a, e)
    return r

def sm2_z256_modn_inv(a):
    """Fn 模 n 求逆"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modn_inv(r, a)
    return r

def sm2_z256_modn_to_mont(a):
    """转换为 Fn 的 Montgomery 表示"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modn_to_mont(a, r)
    return r

def sm2_z256_modn_from_mont(a):
    """从 Fn 的 Montgomery 表示转出"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modn_from_mont(r, a)
    return r

def sm2_z256_modn_mont_mul(a, b):
    """Fn Montgomery 域乘法"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modn_mont_mul(r, a, b)
    return r

def sm2_z256_modn_mont_sqr(a):
    """Fn Montgomery 域平方"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modn_mont_sqr(r, a)
    return r

def sm2_z256_modn_mont_exp(a, e):
    """Fn Montgomery 域幂运算"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modn_mont_exp(r, a, e)
    return r

def sm2_z256_modn_mont_inv(a):
    """Fn Montgomery 域求逆"""
    r = (c_uint64 * 4)()
    gmssl.sm2_z256_modn_mont_inv(r, a)
    return r

# === SM2 椭圆曲线点 (Jacobian坐标) ===

class SM2_Z256_POINT(Structure):
    """SM2 椭圆曲线点（Jacobian 坐标，字段为 z256）"""
    _fields_ = [
        ("X", c_uint64 * 4),
        ("Y", c_uint64 * 4),
        ("Z", c_uint64 * 4),
    ]

class SM2_Z256_AFFINE_POINT(Structure):
    """SM2 椭圆曲线仿射点（x/y 为 z256，且须为 Montgomery 表示）"""
    _fields_ = [
        ("x", c_uint64 * 4),
        ("y", c_uint64 * 4),
    ]

def sm2_z256_point_set_infinity():
    """获取无穷远点"""
    P = SM2_Z256_POINT()
    gmssl.sm2_z256_point_set_infinity(byref(P))
    return P

def sm2_z256_point_is_at_infinity(P):
    """判断是否为无穷远点"""
    return gmssl.sm2_z256_point_is_at_infinity(byref(P)) != 0

def sm2_z256_point_to_bytes(P):
    """G1点转64字节(X||Y)，坐标为普通（非 Montgomery）表示"""
    out = (c_uint8 * 64)()
    ret = gmssl.sm2_z256_point_to_bytes(byref(P), out)
    _check(ret, "sm2_z256_point_to_bytes失败")
    return bytes(out)

def sm2_z256_point_from_bytes(data):
    """从64字节(X||Y)构造G1点"""
    if len(data) != 64:
        raise ValueError(f"需要64字节，实际{len(data)}字节")
    P = SM2_Z256_POINT()
    ret = gmssl.sm2_z256_point_from_bytes(byref(P), (c_uint8 * 64)(*data))
    _check(ret, "sm2_z256_point_from_bytes失败")
    return P

def sm2_z256_point_from_hex(hex_str):
    """从128字符十六进制字符串构造G1点"""
    _validate_hex(hex_str, 128, "SM2 G1点十六进制串")
    P = SM2_Z256_POINT()
    ret = gmssl.sm2_z256_point_from_hex(byref(P), hex_str.encode('ascii'))
    _check(ret, "sm2_z256_point_from_hex失败")
    return P

def sm2_z256_point_set_xy(x, y):
    """按普通（非 Montgomery）坐标 x、y 构造G1仿射点（Z=1），并校验点在曲线上；
    坐标越界或不在曲线上抛出 NativeError。该函数未在官方公开头文件声明，但动态库已导出。"""
    R = SM2_Z256_POINT()
    ret = gmssl.sm2_z256_point_set_xy(byref(R), x, y)
    _check(ret, "sm2_z256_point_set_xy失败")
    return R

def sm2_z256_point_equ_hex(P, hex_str):
    """判断点是否等于十六进制字符串表示的点；非法格式返回False"""
    if not _is_valid_hex(hex_str, 128):
        return False
    return gmssl.sm2_z256_point_equ_hex(byref(P), hex_str.encode('ascii')) != 0

def sm2_z256_point_is_on_curve(P):
    """判断点是否在SM2曲线上"""
    return gmssl.sm2_z256_point_is_on_curve(byref(P)) != 0

def sm2_z256_point_equ(P, Q):
    """判断两个Jacobian点是否等价"""
    return gmssl.sm2_z256_point_equ(byref(P), byref(Q)) != 0

def sm2_z256_point_get_xy(P):
    """获取点的仿射坐标 (x, y)，返回普通（非 Montgomery）表示的 z256；
    无穷远点无仿射坐标，底层返回失败并抛出 NativeError。"""
    x = (c_uint64 * 4)()
    y = (c_uint64 * 4)()
    ret = gmssl.sm2_z256_point_get_xy(byref(P), x, y)
    _check(ret, "sm2_z256_point_get_xy失败")
    return x, y

def sm2_z256_point_get_affine(P):
    """兼容别名：返回点的仿射坐标 (x, y)。
    GmSSL 动态库未导出 sm2_z256_point_get_affine 符号，本函数仅转调官方
    sm2_z256_point_get_xy，不进行 Python 侧计算。"""
    return sm2_z256_point_get_xy(P)

def sm2_z256_point_dbl(P):
    """倍点 R = 2P"""
    R = SM2_Z256_POINT()
    gmssl.sm2_z256_point_dbl(byref(R), byref(P))
    return R

def sm2_z256_point_add(P, Q):
    """点加法 R = P + Q"""
    R = SM2_Z256_POINT()
    gmssl.sm2_z256_point_add(byref(R), byref(P), byref(Q))
    return R

def sm2_z256_point_neg(P):
    """点取负 R = -P"""
    R = SM2_Z256_POINT()
    gmssl.sm2_z256_point_neg(byref(R), byref(P))
    return R

def sm2_z256_point_sub(P, Q):
    """点减法 R = P - Q"""
    R = SM2_Z256_POINT()
    gmssl.sm2_z256_point_sub(byref(R), byref(P), byref(Q))
    return R

# -- 仿射点运算 --
def sm2_z256_point_copy_affine(P_affine):
    """仿射点复制为Jacobian点（输入 x/y 须为 Montgomery 形式）"""
    R = SM2_Z256_POINT()
    gmssl.sm2_z256_point_copy_affine(byref(R), byref(P_affine))
    return R

def sm2_z256_point_add_affine(P, Q_affine):
    """Jacobian点 + 仿射点（Q_affine x/y 须为 Montgomery 形式）"""
    R = SM2_Z256_POINT()
    gmssl.sm2_z256_point_add_affine(byref(R), byref(P), byref(Q_affine))
    return R

def sm2_z256_point_sub_affine(P, Q_affine):
    """Jacobian点 - 仿射点（Q_affine x/y 须为 Montgomery 形式）"""
    R = SM2_Z256_POINT()
    gmssl.sm2_z256_point_sub_affine(byref(R), byref(P), byref(Q_affine))
    return R

# -- 标量乘 --
def sm2_z256_point_mul_generator(k):
    """生成元标量乘 R = k * G"""
    R = SM2_Z256_POINT()
    gmssl.sm2_z256_point_mul_generator(byref(R), k)
    return R

def sm2_z256_point_mul_pre_compute(P):
    """预计算点表 P, 2P, ..., 16P"""
    T = (SM2_Z256_POINT * 16)()
    gmssl.sm2_z256_point_mul_pre_compute(byref(P), T)
    return T

def sm2_z256_point_mul_ex(k, P_table):
    """使用预计算表加速标量乘（P_table 须为16项点的预计算表）"""
    try:
        npoints = len(P_table)
    except TypeError:
        raise TypeError("P_table必须为长度为16的ctypes点数组")
    if npoints != 16:
        raise ValueError(f"P_table必须包含16个点，实际{npoints}个")
    if not isinstance(P_table, Array) or getattr(P_table, "_type_", None) is not SM2_Z256_POINT:
        raise TypeError("P_table必须为(SM2_Z256_POINT * 16)类型的ctypes数组")
    R = SM2_Z256_POINT()
    gmssl.sm2_z256_point_mul_ex(byref(R), k, P_table)
    return R

def sm2_z256_point_mul(k, P):
    """标量乘 R = k * P"""
    R = SM2_Z256_POINT()
    gmssl.sm2_z256_point_mul(byref(R), k, byref(P))
    return R

def sm2_z256_point_mul_sum(t, P, s):
    """R = t * P + s * G"""
    R = SM2_Z256_POINT()
    gmssl.sm2_z256_point_mul_sum(byref(R), t, byref(P), s)
    return R

# === 常量 ===
def _copy_u64x4_constant(func, what):
    """复制 C 返回的静态常量数组，避免暴露动态库只读内存或修改全局参数"""
    raw = func()
    if not raw:
        raise NativeError(f"{what}失败")
    ptr = cast(raw, POINTER(c_uint64 * 4))
    return (c_uint64 * 4)(*ptr.contents)

def sm2_z256_prime():
    """获取SM2素数p（返回独立副本）"""
    return _copy_u64x4_constant(gmssl.sm2_z256_prime, "sm2_z256_prime")

def sm2_z256_order():
    """获取SM2阶n（返回独立副本）"""
    return _copy_u64x4_constant(gmssl.sm2_z256_order, "sm2_z256_order")

def sm2_z256_order_minus_one():
    """获取 n-1（返回独立副本）"""
    return _copy_u64x4_constant(gmssl.sm2_z256_order_minus_one, "sm2_z256_order_minus_one")

def sm2_z256_one():
    """获取SM2的1值（返回独立副本）"""
    return _copy_u64x4_constant(gmssl.sm2_z256_one, "sm2_z256_one")

# === 点编码 ===
def sm2_z256_point_from_x_bytes(x_bytes, y_is_odd):
    """从x坐标和y奇偶性构造点"""
    if len(x_bytes) != 32:
        raise ValueError(f"需要32字节，实际{len(x_bytes)}字节")
    P = SM2_Z256_POINT()
    ret = gmssl.sm2_z256_point_from_x_bytes(byref(P), (c_uint8 * 32)(*x_bytes), c_int(y_is_odd))
    _check(ret, "sm2_z256_point_from_x_bytes失败")
    return P

def sm2_z256_point_from_hash(data, y_is_odd):
    """从哈希值构造点(Hash-to-Point)"""
    P = SM2_Z256_POINT()
    ret = gmssl.sm2_z256_point_from_hash(byref(P), data, c_size_t(len(data)), c_int(y_is_odd))
    _check(ret, "sm2_z256_point_from_hash失败")
    return P

def sm2_z256_point_from_octets(data):
    """从压缩/非压缩字节串构造点（长度须为1、33或65字节）"""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data必须为字节串")
    data = bytes(data)
    if len(data) not in (1, 33, 65):
        raise ValueError("点编码长度必须为1、33或65字节")
    P = SM2_Z256_POINT()
    ret = gmssl.sm2_z256_point_from_octets(byref(P), data, c_size_t(len(data)))
    _check(ret, "sm2_z256_point_from_octets失败")
    return P

def sm2_z256_point_to_uncompressed_octets(P):
    """点转非压缩字节串(65字节: 0x04||X||Y)"""
    out = (c_uint8 * 65)()
    ret = gmssl.sm2_z256_point_to_uncompressed_octets(byref(P), out)
    _check(ret, "sm2_z256_point_to_uncompressed_octets失败")
    return bytes(out)

def sm2_z256_point_to_compressed_octets(P):
    """点转压缩字节串(33字节)"""
    out = (c_uint8 * 33)()
    ret = gmssl.sm2_z256_point_to_compressed_octets(byref(P), out)
    _check(ret, "sm2_z256_point_to_compressed_octets失败")
    return bytes(out)

def sm2_z256_point_to_der(P):
    """点 DER 编码（GmSSL 约定调用方提供输出缓冲区，函数不分配内存）"""
    buf = (c_uint8 * 80)()  # DER 最大 67 字节（SM2_POINT_MAX_SIZE）
    out_ptr = c_void_p(addressof(buf))
    outlen = c_size_t()
    ret = gmssl.sm2_z256_point_to_der(byref(P), byref(out_ptr), byref(outlen))
    _check(ret, "sm2_z256_point_to_der失败")
    return bytes(buf[:outlen.value])

def sm2_z256_point_from_der(data):
    """从 DER 解码点"""
    P = SM2_Z256_POINT()
    in_ptr = c_char_p(data)
    inlen = c_size_t(len(data))
    ret = gmssl.sm2_z256_point_from_der(byref(P), byref(in_ptr), byref(inlen))
    _check(ret, "sm2_z256_point_from_der失败")
    _check_consumed(inlen, "sm2_z256_point_from_der")
    return P

def sm2_z256_is_odd(a):
    """判断z256值是否为奇数"""
    return gmssl.sm2_z256_is_odd(a) != 0

def sm2_z256_print(a, fmt=16, ind=0, label="a"):
    """返回z256值的可读文本（注意底层参数顺序为 ind, fmt）"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(gmssl.sm2_z256_print, c_int(ind), c_int(fmt),
                              label.encode('utf-8'), a)

def sm2_z256_point_print(P, fmt=16, ind=0, label="P"):
    """返回SM2_Z256_POINT的可读文本"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(gmssl.sm2_z256_point_print, c_int(fmt), c_int(ind),
                              label.encode('utf-8'), byref(P))

def sm2_z256_point_affine_print(P, fmt=16, ind=0, label="P"):
    """返回SM2_Z256_AFFINE_POINT的可读文本"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(gmssl.sm2_z256_point_affine_print, c_int(fmt), c_int(ind),
                              label.encode('utf-8'), byref(P))
