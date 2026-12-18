# Copyright 2024-2026 The GmLLC Project.
# Licensed under the Apache License, Version 2.0 (see LICENSE).
#
# sm9_z256.py - SM9 Z256 低层数学接口
# 封装 sm9_z256.h 中的大整数、扩域、椭圆曲线点与配对运算函数
# 包括：Z256 大整数、Fp、Fp2、Fp4、Fp12、G1/G2 点与配对运算
# 约定：多分量十六进制串采用 GmSSL 格式，各 64 字符分量之间以换行符 '\n' 分隔，
# 且按逆序输出/解析（Fp2 先第二分量后第一分量，Fp4/Fp12 同理从高下标到低下标）。

from ctypes import *
from . import gmssl, _check
from .error import NativeError

# === 类型定义 ===
# sm9_z256_t = uint64_t[4]
# 注意: 在ctypes中，数组参数可以直接传 c_uint64 * 4

SM9_Z256_SIZE = 32  # bytes

_HEX_CHARS = set("0123456789abcdefABCDEF")

def _is_valid_z256_hex(hex_str, nfields):
    """校验 nfields 个 64 位十六进制字段，字段间以换行符分隔"""
    if not isinstance(hex_str, str):
        return False
    expected = 64 * nfields + (nfields - 1)
    if len(hex_str) != expected:
        return False
    for k in range(1, nfields):
        if hex_str[65 * k - 1] != '\n':
            return False
    return all(ch in _HEX_CHARS for i, ch in enumerate(hex_str) if (i + 1) % 65 != 0)

def _validate_z256_hex(hex_str, nfields, what):
    """校验换行分隔的十六进制字段格式，非法时抛出 ValueError"""
    if not _is_valid_z256_hex(hex_str, nfields):
        raise ValueError(f"{what}格式错误：需要{nfields * 64 + nfields - 1}个十六进制字符（字段间以换行符分隔）")

# === Z256 基础运算 (sm9_z256_t) ===

def z256_set_one():
    """返回值为1的z256"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_set_one(r)
    return r

def z256_set_zero():
    """返回值为0的z256"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_set_zero(r)
    return r

def z256_copy(a):
    """复制z256值 r = a"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_copy(r, a)
    return r

def z256_copy_conditional(r=None, a=None, move=None):
    """条件复制：move非0时复制，否则保持目标不变。
    支持两种调用形式：
    - 原地形式：z256_copy_conditional(r, a, move)，返回 r；
    - 两参数形式：z256_copy_conditional(a, move) 或
      z256_copy_conditional(a=..., move=...)，分配新结果并返回。"""
    if r is None and move is not None:
        # 两参数关键字形式 (a=..., move=...)
        r = (c_uint64 * 4)()
        gmssl.sm9_z256_copy_conditional(r, a, c_uint64(move))
        return r
    if move is None:
        if a is None:
            raise TypeError("z256_copy_conditional() 缺少 move 参数")
        # 两参数位置形式 (a, move)
        src, mv = r, a
        r = (c_uint64 * 4)()
        gmssl.sm9_z256_copy_conditional(r, src, c_uint64(mv))
        return r
    gmssl.sm9_z256_copy_conditional(r, a, c_uint64(move))
    return r

def z256_cmp(a, b):
    """比较两个z256值: a<b返回-1, a==b返回0, a>b返回1"""
    return gmssl.sm9_z256_cmp(a, b)

def z256_is_zero(a):
    """判断是否为0"""
    return gmssl.sm9_z256_is_zero(a) != 0

def z256_equ(a, b):
    """判断两值是否相等"""
    return gmssl.sm9_z256_equ(a, b) != 0

def z256_add(a, b):
    """加法 r = a + b, 返回进位"""
    r = (c_uint64 * 4)()
    carry = gmssl.sm9_z256_add(r, a, b)
    return r, carry

def z256_sub(a, b):
    """减法 r = a - b, 返回借位"""
    r = (c_uint64 * 4)()
    borrow = gmssl.sm9_z256_sub(r, a, b)
    return r, borrow

def z256_mul(a, b):
    """乘法 r[8] = a * b"""
    r = (c_uint64 * 8)()
    gmssl.sm9_z256_mul(r, a, b)
    return r

def z256_from_bytes(data):
    """从32字节大端序数据转换为z256"""
    if len(data) != 32:
        raise ValueError(f"需要32字节，实际{len(data)}字节")
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_from_bytes(r, (c_uint8 * 32)(*data))
    return r

def z256_to_bytes(a):
    """将z256转换为32字节大端序数据"""
    out = (c_uint8 * 32)()
    gmssl.sm9_z256_to_bytes(a, out)
    return bytes(out)

def z256_from_hex(hex_str):
    """从64字符十六进制字符串转换为z256"""
    _validate_z256_hex(hex_str, 1, "SM9 z256十六进制串")
    r = (c_uint64 * 4)()
    ret = gmssl.sm9_z256_from_hex(r, hex_str.encode('ascii'))
    _check(ret, "sm9_z256_from_hex失败")
    return r

def z256_get_booth(a, window_size, i):
    """获取 Booth 编码值（直接调用动态库 sm9_z256_get_booth）。
    参数校验：window_size 为 1..31 的整数，i 为 0..ceil(256/window_size)-1；
    注意 GmSSL 3.2.0 C 实现中 window_size=31 存在 `1 << 31` 未定义行为，
    封装层不做 Python 侧重新计算，直接转发给动态库。"""
    if (not isinstance(window_size, int) or isinstance(window_size, bool)
            or not (1 <= window_size <= 31)):
        raise ValueError("window_size必须为1到31之间的整数")
    nwindows = (256 + window_size - 1) // window_size
    if not isinstance(i, int) or isinstance(i, bool) or not (0 <= i < nwindows):
        raise ValueError(f"i必须为0到{nwindows - 1}之间的整数")
    return gmssl.sm9_z256_get_booth(a, c_uint64(window_size), c_int(i))

def z256_to_hex(a):
    """将z256转换为十六进制字符串"""
    # GmSSL 写入 64 个十六进制字符 + 结尾 NUL，共 65 字节
    buf = create_string_buffer(65)
    gmssl.sm9_z256_to_hex(a, buf)
    return buf.value.decode('ascii')

def z256_equ_hex(a, hex_str):
    """判断z256值是否等于十六进制字符串表示的值；非法格式返回False"""
    if not _is_valid_z256_hex(hex_str, 1):
        return False
    return gmssl.sm9_z256_equ_hex(a, hex_str.encode('ascii')) != 0

def z256_to_bits(a):
    """将z256转换为256位二进制字符串"""
    # GmSSL 写入 256 个字符 + 结尾 NUL，共 257 字节
    buf = create_string_buffer(257)
    gmssl.sm9_z256_to_bits(a, buf)
    return buf.value.decode('ascii')

def z256_rand_range(range_val):
    """生成[0, range)范围内的随机z256"""
    r = (c_uint64 * 4)()
    ret = gmssl.sm9_z256_rand_range(r, range_val)
    _check(ret, "sm9_z256_rand_range失败")
    return r

def z256_print_bn(prefix, a):
    """向标准输出打印 z256 值（调试用，无返回值）"""
    gmssl.sm9_z256_print_bn(prefix.encode('ascii'), a)

def z256_prime():
    """获取SM9素数p（返回独立副本）。官方头文件声明的 sm9_z256_prime 因拼写差异未导出，
    本函数调用动态库实际导出的 sm9_256_prime 获取素数。"""
    raw = gmssl.sm9_256_prime()
    if not raw:
        raise NativeError("sm9_256_prime失败")
    ptr = cast(raw, POINTER(c_uint64 * 4))
    return (c_uint64 * 4)(*ptr.contents)

# === Fp 模p运算 ===

def z256_modp_add(a, b):
    """模p加法 r = (a + b) mod p"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modp_add(r, a, b)
    return r

def z256_modp_sub(a, b):
    """模p减法 r = (a - b) mod p"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modp_sub(r, a, b)
    return r

def z256_modp_dbl(a):
    """模p倍乘 r = 2a mod p"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modp_dbl(r, a)
    return r

def z256_modp_tri(a):
    """模p三倍 r = 3a mod p"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modp_tri(r, a)
    return r

def z256_modp_haf(a):
    """模p减半 r = a/2 mod p"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modp_haf(r, a)
    return r

def z256_modp_neg(a):
    """模p取负 r = -a mod p（直接调用动态库，结果保持 GmSSL 原始行为）"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modp_neg(r, a)
    return r

def z256_modp_to_mont(a):
    """转换为Montgomery域表示"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modp_to_mont(r, a)
    return r

def z256_modp_from_mont(a):
    """从Montgomery域转换回普通表示"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modp_from_mont(r, a)
    return r

def z256_modp_mont_mul(a, b):
    """Montgomery域乘法 r = a * b * R^{-1} mod p"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modp_mont_mul(r, a, b)
    return r

def z256_modp_mont_sqr(a):
    """Montgomery域平方 r = a^2 * R^{-1} mod p"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modp_mont_sqr(r, a)
    return r

def z256_modp_mont_pow(a, e):
    """Montgomery域幂运算 r = a^e * R^{-(e-1)} mod p"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modp_mont_pow(r, a, e)
    return r

def z256_modp_mont_inv(a):
    """Montgomery域求逆 r = a^{-1} * R^2 mod p（输入输出均为 Montgomery 形式）"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modp_mont_inv(r, a)
    return r

# === Fn 模n运算 (群阶) ===

def z256_order():
    """获取SM9群阶n（返回独立副本）"""
    raw = gmssl.sm9_z256_order()
    if not raw:
        raise NativeError("z256_order失败")
    ptr = cast(raw, POINTER(c_uint64 * 4))
    return (c_uint64 * 4)(*ptr.contents)

def z256_modn_add(a, b):
    """模n加法"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modn_add(r, a, b)
    return r

def z256_modn_sub(a, b):
    """模n减法"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modn_sub(r, a, b)
    return r

def z256_modn_mul(a, b):
    """模n乘法"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modn_mul(r, a, b)
    return r

def z256_modn_pow(a, e):
    """模n幂运算"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modn_pow(r, a, e)
    return r

def z256_modn_inv(a):
    """模n求逆"""
    r = (c_uint64 * 4)()
    gmssl.sm9_z256_modn_inv(r, a)
    return r

def z256_modn_from_hash(Ha):
    """从40字节哈希值转换为模n的整数"""
    if len(Ha) != 40:
        raise ValueError(f"需要40字节，实际{len(Ha)}字节")
    h = (c_uint64 * 4)()
    gmssl.sm9_z256_modn_from_hash(h, (c_uint8 * 40)(*Ha))
    return h

# === Fp2 二次扩域运算 ===
# sm9_z256_fp2_t = sm9_z256_t[2] = uint64_t[2][4]

Fp2 = c_uint64 * 8  # 2 * 4 = 8个uint64
Fp2.__doc__ = "Fp2 二次扩域元素：uint64[8]，对应 C 的 sm9_z256_fp2_t（两个 256 位分量；内部为 Montgomery 表示）。"

def fp2_set_one():
    """Fp2单位元"""
    r = Fp2()
    gmssl.sm9_z256_fp2_set_one(r)
    return r

def fp2_set_zero():
    """Fp2零元"""
    r = Fp2()
    gmssl.sm9_z256_fp2_set_zero(r)
    return r

def fp2_is_one(a):
    """判断是否为Fp2单位元"""
    return gmssl.sm9_z256_fp2_is_one(a) != 0

def fp2_is_zero(a):
    """判断是否为Fp2零元"""
    return gmssl.sm9_z256_fp2_is_zero(a) != 0

def fp2_equ(a, b):
    """判断Fp2两元素相等"""
    return gmssl.sm9_z256_fp2_equ(a, b) != 0

def fp2_copy(a):
    """复制Fp2元素"""
    r = Fp2()
    gmssl.sm9_z256_fp2_copy(r, a)
    return r

def fp2_rand():
    """生成随机Fp2元素"""
    r = Fp2()
    ret = gmssl.sm9_z256_fp2_rand(r)
    _check(ret, "sm9_z256_fp2_rand失败")
    return r

def fp2_to_bytes(a):
    """Fp2转64字节"""
    buf = (c_uint8 * 64)()
    gmssl.sm9_z256_fp2_to_bytes(a, buf)
    return bytes(buf)

def fp2_from_bytes(data):
    """从64字节转Fp2"""
    if len(data) != 64:
        raise ValueError(f"需要64字节，实际{len(data)}字节")
    r = Fp2()
    ret = gmssl.sm9_z256_fp2_from_bytes(r, (c_uint8 * 64)(*data))
    _check(ret, "sm9_z256_fp2_from_bytes失败")
    return r

def fp2_to_hex(a):
    """Fp2转十六进制字符串(129字符，两个分量间以换行符分隔，按 GmSSL 约定逆序输出)"""
    # C 写入 129 个字符 + 结尾 NUL，共 130 字节
    buf = create_string_buffer(130)
    gmssl.sm9_z256_fp2_to_hex(a, buf)
    return buf.value.decode('ascii')

def fp2_from_hex(hex_str):
    """从十六进制字符串(129字符)转Fp2；两分量以换行符分隔并按 GmSSL 约定逆序解析"""
    _validate_z256_hex(hex_str, 2, "Fp2十六进制串")
    r = Fp2()
    ret = gmssl.sm9_z256_fp2_from_hex(r, hex_str.encode('ascii'))
    _check(ret, "sm9_z256_fp2_from_hex失败")
    return r

def fp2_add(a, b):
    """Fp2加法"""
    r = Fp2()
    gmssl.sm9_z256_fp2_add(r, a, b)
    return r

def fp2_dbl(a):
    """Fp2倍乘"""
    r = Fp2()
    gmssl.sm9_z256_fp2_dbl(r, a)
    return r

def fp2_tri(a):
    """Fp2三倍"""
    r = Fp2()
    gmssl.sm9_z256_fp2_tri(r, a)
    return r

def fp2_sub(a, b):
    """Fp2减法"""
    r = Fp2()
    gmssl.sm9_z256_fp2_sub(r, a, b)
    return r

def fp2_neg(a):
    """Fp2取负"""
    r = Fp2()
    gmssl.sm9_z256_fp2_neg(r, a)
    return r

def fp2_a_mul_u(a):
    """Fp2乘以 u：r = a * u"""
    r = Fp2()
    gmssl.sm9_z256_fp2_a_mul_u(r, a)
    return r

def fp2_mul(a, b):
    """Fp2乘法"""
    r = Fp2()
    gmssl.sm9_z256_fp2_mul(r, a, b)
    return r

def fp2_mul_u(a, b):
    """Fp2乘法并乘以 u：r = a * b * u（u^2 = -2）"""
    r = Fp2()
    gmssl.sm9_z256_fp2_mul_u(r, a, b)
    return r

def fp2_mul_fp(a, k):
    """Fp2乘Fp标量"""
    r = Fp2()
    gmssl.sm9_z256_fp2_mul_fp(r, a, k)
    return r

def fp2_sqr(a):
    """Fp2平方"""
    r = Fp2()
    gmssl.sm9_z256_fp2_sqr(r, a)
    return r

def fp2_sqr_u(a):
    """Fp2平方并乘以 u：r = a^2 * u"""
    r = Fp2()
    gmssl.sm9_z256_fp2_sqr_u(r, a)
    return r

def fp2_inv(a):
    """Fp2求逆"""
    r = Fp2()
    gmssl.sm9_z256_fp2_inv(r, a)
    return r

def fp2_div(a, b):
    """Fp2除法 r = a / b"""
    r = Fp2()
    gmssl.sm9_z256_fp2_div(r, a, b)
    return r

def fp2_haf(a):
    """Fp2减半"""
    r = Fp2()
    gmssl.sm9_z256_fp2_haf(r, a)
    return r

def fp2_conjugate(a):
    """Fp2共轭"""
    r = Fp2()
    gmssl.sm9_z256_fp2_conjugate(r, a)
    return r

def fp2_frobenius(a):
    """Fp2 Frobenius映射"""
    r = Fp2()
    gmssl.sm9_z256_fp2_frobenius(r, a)
    return r

# === Fp4 四次扩域 ===
# sm9_z256_fp4_t = sm9_z256_fp2_t[2]

Fp4 = c_uint64 * 16  # 2 * 2 * 4 = 16
Fp4.__doc__ = "Fp4 四次扩域元素：uint64[16]，对应 C 的 sm9_z256_fp4_t（两个 Fp2 分量；内部为 Montgomery 表示）。"

def fp4_is_zero(a):
    """判断 Fp4 元素是否为零"""
    return gmssl.sm9_z256_fp4_is_zero(a) != 0

def fp4_equ(a, b):
    """判断两个 Fp4 元素是否相等"""
    return gmssl.sm9_z256_fp4_equ(a, b) != 0

def fp4_rand():
    """生成随机 Fp4 元素"""
    r = Fp4()
    ret = gmssl.sm9_z256_fp4_rand(r)
    _check(ret, "sm9_z256_fp4_rand失败")
    return r

def fp4_copy(a):
    """复制 Fp4 元素"""
    r = Fp4()
    gmssl.sm9_z256_fp4_copy(r, a)
    return r

def fp4_to_bytes(a):
    """Fp4 转 128 字节序列"""
    buf = (c_uint8 * 128)()
    gmssl.sm9_z256_fp4_to_bytes(a, buf)
    return bytes(buf)

def fp4_from_bytes(data):
    """从 128 字节序列解析 Fp4"""
    if len(data) != 128:
        raise ValueError(f"需要128字节，实际{len(data)}字节")
    r = Fp4()
    ret = gmssl.sm9_z256_fp4_from_bytes(r, (c_uint8 * 128)(*data))
    _check(ret, "sm9_z256_fp4_from_bytes失败")
    return r

def fp4_from_hex(hex_str):
    """从十六进制字符串(259字符)转Fp4；四分量以换行符分隔并按 GmSSL 约定逆序解析"""
    _validate_z256_hex(hex_str, 4, "Fp4十六进制串")
    r = Fp4()
    ret = gmssl.sm9_z256_fp4_from_hex(r, hex_str.encode('ascii'))
    _check(ret, "sm9_z256_fp4_from_hex失败")
    return r

def fp4_to_hex(a):
    """Fp4转十六进制字符串(259字符，四分量以换行符分隔并按 GmSSL 约定逆序输出)"""
    # C 写入 259 个字符 + 结尾 NUL，共 260 字节
    buf = create_string_buffer(260)
    gmssl.sm9_z256_fp4_to_hex(a, buf)
    return buf.value.decode('ascii')

def fp4_add(a, b):
    """Fp4 加法 r = a + b"""
    r = Fp4()
    gmssl.sm9_z256_fp4_add(r, a, b)
    return r

def fp4_dbl(a):
    """Fp4 倍乘 r = 2a"""
    r = Fp4()
    gmssl.sm9_z256_fp4_dbl(r, a)
    return r

def fp4_sub(a, b):
    """Fp4 减法 r = a - b"""
    r = Fp4()
    gmssl.sm9_z256_fp4_sub(r, a, b)
    return r

def fp4_neg(a):
    """Fp4 取负 r = -a"""
    r = Fp4()
    gmssl.sm9_z256_fp4_neg(r, a)
    return r

def fp4_haf(a):
    """Fp4 减半运算 r = a / 2"""
    r = Fp4()
    gmssl.sm9_z256_fp4_haf(r, a)
    return r

def fp4_a_mul_v(a):
    """Fp4 乘以 v：r = a * v（v^2 = u）"""
    r = Fp4()
    gmssl.sm9_z256_fp4_a_mul_v(r, a)
    return r

def fp4_mul(a, b):
    """Fp4 乘法 r = a * b"""
    r = Fp4()
    gmssl.sm9_z256_fp4_mul(r, a, b)
    return r

def fp4_mul_fp(a, k):
    """Fp4 与 Fp 元素相乘"""
    r = Fp4()
    gmssl.sm9_z256_fp4_mul_fp(r, a, k)
    return r

def fp4_mul_fp2(a, b0):
    """Fp4 与 Fp2 元素相乘"""
    r = Fp4()
    gmssl.sm9_z256_fp4_mul_fp2(r, a, b0)
    return r

def fp4_mul_v(a, b):
    """Fp4 乘法并乘以 v：r = a * b * v"""
    r = Fp4()
    gmssl.sm9_z256_fp4_mul_v(r, a, b)
    return r

def fp4_sqr(a):
    """Fp4 平方 r = a^2"""
    r = Fp4()
    gmssl.sm9_z256_fp4_sqr(r, a)
    return r

def fp4_sqr_v(a):
    """Fp4 平方并乘以 v：r = a^2 * v"""
    r = Fp4()
    gmssl.sm9_z256_fp4_sqr_v(r, a)
    return r

def fp4_inv(a):
    """Fp4 求逆 r = a^-1"""
    r = Fp4()
    gmssl.sm9_z256_fp4_inv(r, a)
    return r

def fp4_frobenius(a):
    """Fp4 Frobenius 映射"""
    r = Fp4()
    gmssl.sm9_z256_fp4_frobenius(r, a)
    return r

def fp4_conjugate(a):
    """Fp4 共轭"""
    r = Fp4()
    gmssl.sm9_z256_fp4_conjugate(r, a)
    return r

def fp4_frobenius2(a):
    """Fp4 二次 Frobenius 映射"""
    r = Fp4()
    gmssl.sm9_z256_fp4_frobenius2(r, a)
    return r

def fp4_frobenius3(a):
    """Fp4 三次 Frobenius 映射"""
    r = Fp4()
    gmssl.sm9_z256_fp4_frobenius3(r, a)
    return r

# === Fp12 十二次扩域 ===
# sm9_z256_fp12_t = sm9_z256_fp4_t[3]

Fp12 = c_uint64 * 48  # 3 * 4 * 4 = 48
Fp12.__doc__ = "Fp12 十二次扩域元素：uint64[48]，对应 C 的 sm9_z256_fp12_t（三个 Fp4 分量；内部为 Montgomery 表示）。"

def fp12_set_one():
    """返回 Fp12 单位元"""
    r = Fp12()
    gmssl.sm9_z256_fp12_set_one(r)
    return r

def fp12_set_zero():
    """返回 Fp12 零元"""
    r = Fp12()
    gmssl.sm9_z256_fp12_set_zero(r)
    return r

def fp12_copy(a):
    """复制 Fp12 元素"""
    r = Fp12()
    gmssl.sm9_z256_fp12_copy(r, a)
    return r

def fp12_rand():
    """生成随机 Fp12 元素"""
    r = Fp12()
    ret = gmssl.sm9_z256_fp12_rand(r)
    _check(ret, "sm9_z256_fp12_rand失败")
    return r

def fp12_from_hex(hex_str):
    """从十六进制字符串(779字符)转Fp12；12分量以换行符分隔并按 GmSSL 约定逆序解析"""
    _validate_z256_hex(hex_str, 12, "Fp12十六进制串")
    r = Fp12()
    ret = gmssl.sm9_z256_fp12_from_hex(r, hex_str.encode('ascii'))
    _check(ret, "sm9_z256_fp12_from_hex失败")
    return r

def fp12_to_hex(a):
    """Fp12转十六进制字符串(779字符，12分量以换行符分隔并按 GmSSL 约定逆序输出)"""
    # C 写入 779 个字符 + 结尾 NUL，共 780 字节
    buf = create_string_buffer(780)
    gmssl.sm9_z256_fp12_to_hex(a, buf)
    return buf.value.decode('ascii')

def fp12_to_bytes(a):
    """Fp12 转 384 字节序列"""
    buf = (c_uint8 * 384)()
    gmssl.sm9_z256_fp12_to_bytes(a, buf)
    return bytes(buf)

def fp12_from_bytes(data):
    """从 384 字节序列解析 Fp12"""
    if len(data) != 384:
        raise ValueError(f"需要384字节，实际{len(data)}字节")
    r = Fp12()
    ret = gmssl.sm9_z256_fp12_from_bytes(r, (c_uint8 * 384)(*data))
    _check(ret, "sm9_z256_fp12_from_bytes失败")
    return r

def fp12_print_bn(prefix, a):
    """向 C stdout 直接打印 Fp12 十六进制串（前缀 + 内容，无返回值；对应 C 符号 sm9_z256_fp12_print）"""
    gmssl.sm9_z256_fp12_print(prefix.encode('ascii'), a)

def fp12_set(a0, a1, a2):
    """从三个Fp4元素构造Fp12"""
    r = Fp12()
    gmssl.sm9_z256_fp12_set(r, a0, a1, a2)
    return r

def fp12_equ(a, b):
    """判断两个 Fp12 元素是否相等"""
    return gmssl.sm9_z256_fp12_equ(a, b) != 0

def fp12_add(a, b):
    """Fp12 加法 r = a + b"""
    r = Fp12()
    gmssl.sm9_z256_fp12_add(r, a, b)
    return r

def fp12_dbl(a):
    """Fp12 倍乘 r = 2a"""
    r = Fp12()
    gmssl.sm9_z256_fp12_dbl(r, a)
    return r

def fp12_tri(a):
    """Fp12 三倍运算 r = 3a"""
    r = Fp12()
    gmssl.sm9_z256_fp12_tri(r, a)
    return r

def fp12_sub(a, b):
    """Fp12 减法 r = a - b"""
    r = Fp12()
    gmssl.sm9_z256_fp12_sub(r, a, b)
    return r

def fp12_neg(a):
    """Fp12 取负 r = -a"""
    r = Fp12()
    gmssl.sm9_z256_fp12_neg(r, a)
    return r

def fp12_mul(a, b):
    """Fp12 乘法 r = a * b"""
    r = Fp12()
    gmssl.sm9_z256_fp12_mul(r, a, b)
    return r

def fp12_sqr(a):
    """Fp12 平方 r = a^2"""
    r = Fp12()
    gmssl.sm9_z256_fp12_sqr(r, a)
    return r

def fp12_inv(a):
    """Fp12 求逆 r = a^-1"""
    r = Fp12()
    gmssl.sm9_z256_fp12_inv(r, a)
    return r

def fp12_pow(a, k):
    """Fp12 幂运算 r = a^k"""
    r = Fp12()
    gmssl.sm9_z256_fp12_pow(r, a, k)
    return r

def fp12_frobenius(a):
    """Fp12 Frobenius 映射"""
    r = Fp12()
    gmssl.sm9_z256_fp12_frobenius(r, a)
    return r

def fp12_frobenius2(a):
    """Fp12 二次 Frobenius 映射"""
    r = Fp12()
    gmssl.sm9_z256_fp12_frobenius2(r, a)
    return r

def fp12_frobenius3(a):
    """Fp12 三次 Frobenius 映射"""
    r = Fp12()
    gmssl.sm9_z256_fp12_frobenius3(r, a)
    return r

def fp12_frobenius6(a):
    """Fp12 六次 Frobenius 映射"""
    r = Fp12()
    gmssl.sm9_z256_fp12_frobenius6(r, a)
    return r

# === E(F_p) 椭圆曲线点 (G1群) ===
# SM9_Z256_POINT: { X, Y, Z } 各为 sm9_z256_t

class Sm9Point(Structure):
    """SM9 G1 群点（Jacobian 坐标，坐标为内部 Montgomery 表示）"""
    _fields_ = [
        ("X", c_uint64 * 4),
        ("Y", c_uint64 * 4),
        ("Z", c_uint64 * 4),
    ]

def z256_generator():
    """获取G1群生成元P1（返回独立副本，避免暴露动态库静态只读内存）"""
    raw = gmssl.sm9_z256_generator()
    if not raw:
        raise NativeError("z256_generator失败")
    ptr = cast(raw, POINTER(Sm9Point))
    return Sm9Point.from_buffer_copy(ptr.contents)

def z256_point_from_hex(hex_str):
    """从十六进制字符串(129字符，X/Y间以换行符分隔)构造G1点"""
    _validate_z256_hex(hex_str, 2, "SM9 G1点十六进制串")
    R = Sm9Point()
    ret = gmssl.sm9_z256_point_from_hex(byref(R), hex_str.encode('ascii'))
    _check(ret, "sm9_z256_point_from_hex失败")
    return R

def z256_point_is_at_infinity(P):
    """判断G1点是否为无穷远点"""
    return gmssl.sm9_z256_point_is_at_infinity(byref(P)) != 0

def z256_point_set_infinity():
    """返回G1群无穷远点"""
    R = Sm9Point()
    gmssl.sm9_z256_point_set_infinity(byref(R))
    return R

def z256_point_get_xy(P):
    """获取G1点的仿射坐标(X, Y)，返回普通（非 Montgomery）表示；
    直接调用动态库 sm9_z256_point_get_xy（要求 P 不是无穷远点）。"""
    x = (c_uint64 * 4)()
    y = (c_uint64 * 4)()
    gmssl.sm9_z256_point_get_xy(byref(P), x, y)
    return x, y

def z256_point_equ(P, Q):
    """判断两个G1点是否相等"""
    return gmssl.sm9_z256_point_equ(byref(P), byref(Q)) != 0

def z256_point_is_on_curve(P):
    """判断G1点是否在曲线上"""
    return gmssl.sm9_z256_point_is_on_curve(byref(P)) != 0

def z256_point_dbl(P):
    """G1点倍点 R = 2P"""
    R = Sm9Point()
    gmssl.sm9_z256_point_dbl(byref(R), byref(P))
    return R

def z256_point_dbl_x5(P):
    """G1点连续5次倍点 R = 32P（动态库导出但未在公开头文件声明的内部辅助函数）"""
    R = Sm9Point()
    gmssl.sm9_z256_point_dbl_x5(byref(R), byref(P))
    return R

def z256_point_neg(P):
    """G1点取负 R = -P"""
    R = Sm9Point()
    gmssl.sm9_z256_point_neg(byref(R), byref(P))
    return R

def z256_point_add(P, Q):
    """G1点加法 R = P + Q"""
    R = Sm9Point()
    gmssl.sm9_z256_point_add(byref(R), byref(P), byref(Q))
    return R

def z256_point_sub(P, Q):
    """G1点减法 R = P - Q"""
    R = Sm9Point()
    gmssl.sm9_z256_point_sub(byref(R), byref(P), byref(Q))
    return R

def z256_point_mul(k, P):
    """G1点标量乘 R = k * P"""
    R = Sm9Point()
    gmssl.sm9_z256_point_mul(byref(R), k, byref(P))
    return R

def z256_point_mul_generator(k):
    """G1点生成元标量乘 R = k * P1"""
    R = Sm9Point()
    gmssl.sm9_z256_point_mul_generator(byref(R), k)
    return R

def z256_point_to_uncompressed_octets(P):
    """G1点转非压缩字节串(65字节)"""
    out = (c_uint8 * 65)()
    ret = gmssl.sm9_z256_point_to_uncompressed_octets(byref(P), out)
    _check(ret, "sm9_z256_point_to_uncompressed_octets失败")
    return bytes(out)

def z256_point_from_uncompressed_octets(data):
    """从非压缩字节串(65字节)构造G1点"""
    if len(data) != 65:
        raise ValueError(f"需要65字节，实际{len(data)}字节")
    P = Sm9Point()
    ret = gmssl.sm9_z256_point_from_uncompressed_octets(byref(P), (c_uint8 * 65)(*data))
    _check(ret, "sm9_z256_point_from_uncompressed_octets失败")
    return P

# === G1 仿射点 ===

class Sm9AffinePoint(Structure):
    """SM9 G1 群仿射点（x/y 坐标为内部 Montgomery 表示）"""
    _fields_ = [
        ("X", c_uint64 * 4),
        ("Y", c_uint64 * 4),
    ]

def z256_point_copy_affine(P_affine):
    """将仿射点复制为Jacobian点"""
    R = Sm9Point()
    gmssl.sm9_z256_point_copy_affine(byref(R), byref(P_affine))
    return R

def z256_point_add_affine(P, Q_affine):
    """Jacobian点 + 仿射点"""
    R = Sm9Point()
    gmssl.sm9_z256_point_add_affine(byref(R), byref(P), byref(Q_affine))
    return R

def z256_point_sub_affine(P, Q_affine):
    """Jacobian点 - 仿射点"""
    R = Sm9Point()
    gmssl.sm9_z256_point_sub_affine(byref(R), byref(P), byref(Q_affine))
    return R

def z256_point_to_affine(P):
    """Jacobian点转仿射点（返回的 x/y 为内部 Montgomery 表示；无穷远点抛出 ValueError）"""
    if gmssl.sm9_z256_point_is_at_infinity(byref(P)) != 0:
        raise ValueError("无穷远点没有仿射坐标")
    Q = Sm9AffinePoint()
    gmssl.sm9_z256_point_to_affine(byref(Q), byref(P))
    return Q

# === E'(F_p^2) 扭曲曲线点 (G2群) ===

class Sm9TwistPoint(Structure):
    """SM9 G2 群扭曲曲线点（Fp2 Jacobian 坐标，坐标为内部 Montgomery 表示）"""
    _fields_ = [
        ("X", c_uint64 * 8),   # Fp2 = 2 * 4
        ("Y", c_uint64 * 8),
        ("Z", c_uint64 * 8),
    ]

def z256_twist_generator():
    """获取G2群生成元P2（返回独立副本，避免暴露动态库静态只读内存）"""
    raw = gmssl.sm9_z256_twist_generator()
    if not raw:
        raise NativeError("z256_twist_generator失败")
    ptr = cast(raw, POINTER(Sm9TwistPoint))
    return Sm9TwistPoint.from_buffer_copy(ptr.contents)

def z256_twist_point_to_uncompressed_octets(P):
    """G2点转非压缩字节串(129字节)"""
    out = (c_uint8 * 129)()
    ret = gmssl.sm9_z256_twist_point_to_uncompressed_octets(byref(P), out)
    _check(ret, "sm9_z256_twist_point_to_uncompressed_octets失败")
    return bytes(out)

def z256_twist_point_from_uncompressed_octets(data):
    """从非压缩字节串(129字节)构造G2点"""
    if len(data) != 129:
        raise ValueError(f"需要129字节，实际{len(data)}字节")
    P = Sm9TwistPoint()
    ret = gmssl.sm9_z256_twist_point_from_uncompressed_octets(byref(P), (c_uint8 * 129)(*data))
    _check(ret, "sm9_z256_twist_point_from_uncompressed_octets失败")
    return P

def z256_twist_point_from_hex(hex_str):
    """从十六进制字符串(259字符，四个分量间以换行符分隔)构造G2点"""
    _validate_z256_hex(hex_str, 4, "SM9 G2点十六进制串")
    # C 接口无返回值且会忽略解析错误，先校验坐标可解析，避免得到残缺的点
    fp2_from_hex(hex_str[:129])
    fp2_from_hex(hex_str[130:])
    R = Sm9TwistPoint()
    gmssl.sm9_z256_twist_point_from_hex(byref(R), hex_str.encode('ascii'))
    return R

def z256_twist_point_is_at_infinity(P):
    """判断G2点是否为无穷远点"""
    return gmssl.sm9_z256_twist_point_is_at_infinity(byref(P)) != 0

def z256_twist_point_set_infinity():
    """返回G2群无穷远点"""
    R = Sm9TwistPoint()
    gmssl.sm9_z256_twist_point_set_infinity(byref(R))
    return R

def z256_twist_point_get_xy(P):
    """获取G2点的仿射坐标（返回内部 Montgomery 表示的 Fp2；
    直接调用动态库 sm9_z256_twist_point_get_xy，要求 P 不是无穷远点）"""
    x = Fp2()
    y = Fp2()
    gmssl.sm9_z256_twist_point_get_xy(byref(P), x, y)
    return x, y

def z256_twist_point_equ(P, Q):
    """判断两个G2点是否相等"""
    return gmssl.sm9_z256_twist_point_equ(byref(P), byref(Q)) != 0

def z256_twist_point_is_on_curve(P):
    """判断G2点是否在曲线上"""
    return gmssl.sm9_z256_twist_point_is_on_curve(byref(P)) != 0

def z256_twist_point_neg(P):
    """G2点取负"""
    R = Sm9TwistPoint()
    gmssl.sm9_z256_twist_point_neg(byref(R), byref(P))
    return R

def z256_twist_point_dbl(P):
    """G2点倍点"""
    R = Sm9TwistPoint()
    gmssl.sm9_z256_twist_point_dbl(byref(R), byref(P))
    return R

def z256_twist_point_add(P, Q):
    """G2点加法 R = P + Q（直接调用动态库 sm9_z256_twist_point_add）。

    注意：GmSSL 3.2.0 C 实现 sm9_z256_twist_point_add 假设 Q 为仿射点（Z=1）；
    如需支持任意 Jacobian 点，请调用 z256_twist_point_add_full。
    """
    R = Sm9TwistPoint()
    gmssl.sm9_z256_twist_point_add(byref(R), byref(P), byref(Q))
    return R

def z256_twist_point_sub(P, Q):
    """G2点减法"""
    R = Sm9TwistPoint()
    gmssl.sm9_z256_twist_point_sub(byref(R), byref(P), byref(Q))
    return R

def z256_twist_point_add_full(P, Q):
    """G2点完全加法（支持任意 Jacobian 点，z256_twist_point_add 也使用此实现）"""
    R = Sm9TwistPoint()
    gmssl.sm9_z256_twist_point_add_full(byref(R), byref(P), byref(Q))
    return R

def z256_twist_point_mul(k, P):
    """G2点标量乘"""
    R = Sm9TwistPoint()
    gmssl.sm9_z256_twist_point_mul(byref(R), k, byref(P))
    return R

def z256_twist_point_mul_generator(k):
    """G2点生成元标量乘"""
    R = Sm9TwistPoint()
    gmssl.sm9_z256_twist_point_mul_generator(byref(R), k)
    return R

# === 配对运算相关 ===

def z256_eval_g_tangent(P, Q):
    """计算切线：R = 2P（P为G2扭曲点，Q为G1仿射点Sm9AffinePoint）
    返回 (R, lw)，lw 为 3 个 Fp2 组成的直线函数值数组，供 z256_fp12_line_mul 使用"""
    R = Sm9TwistPoint()
    lw = (Fp2 * 3)()
    gmssl.sm9_z256_eval_g_tangent(byref(R), lw, byref(P), byref(Q))
    return R, lw

def z256_eval_g_line(P, T, Q, pre=None):
    """计算直线：R = P + T（P/T为G2扭曲点，Q为G1仿射点Sm9AffinePoint）。
    pre 为调用方提供的 5 项 Fp2 预计算表（(Fp2 * 5)），直接调用动态库
    sm9_z256_eval_g_line。pre=None 时转调官方
    z256_eval_g_line_no_pre(P, T, Q)，计算仍全部由动态库完成。"""
    if pre is None:
        return z256_eval_g_line_no_pre(P, T, Q)
    R = Sm9TwistPoint()
    lw = (Fp2 * 3)()
    gmssl.sm9_z256_eval_g_line(byref(R), lw, pre, byref(P), byref(T), byref(Q))
    return R, lw

def z256_eval_g_line_no_pre(P, T, Q):
    """计算直线（无预计算）：R = P + T（P/T为G2扭曲点，Q为G1仿射点Sm9AffinePoint）
    返回 (R, lw)，lw 为 3 个 Fp2 组成的直线函数值数组，供 z256_fp12_line_mul 使用"""
    R = Sm9TwistPoint()
    lw = (Fp2 * 3)()
    gmssl.sm9_z256_eval_g_line_no_pre(byref(R), lw, byref(P), byref(T), byref(Q))
    return R, lw

def z256_fp12_line_mul(a, lw):
    """Fp12乘直线函数值：r = a * lw
    lw 必须是 z256_eval_g_tangent / z256_eval_g_line / z256_eval_g_line_no_pre
    返回的 3 个 Fp2 数组（ctypes (Fp2 * 3)），不可传单个 Fp2
    注意：sm9_z256_fp12_line_mul 返回 void，无失败检查"""
    r = Fp12()
    gmssl.sm9_z256_fp12_line_mul(r, a, lw)
    return r

def z256_twist_point_pi1(P):
    """扭曲点pi1映射"""
    R = Sm9TwistPoint()
    gmssl.sm9_z256_twist_point_pi1(byref(R), byref(P))
    return R

def z256_twist_point_pi2(P):
    """扭曲点pi2映射"""
    R = Sm9TwistPoint()
    gmssl.sm9_z256_twist_point_pi2(byref(R), byref(P))
    return R

def z256_twist_point_neg_pi2(P):
    """扭曲点负pi2映射"""
    R = Sm9TwistPoint()
    gmssl.sm9_z256_twist_point_neg_pi2(byref(R), byref(P))
    return R

def z256_final_exponent_hard_part(f):
    """最终求幂的困难部分"""
    r = Fp12()
    gmssl.sm9_z256_final_exponent_hard_part(r, f)
    return r

def z256_final_exponent(f):
    """最终求幂"""
    r = Fp12()
    gmssl.sm9_z256_final_exponent(r, f)
    return r

def z256_pairing(Q, P):
    """计算配对 e(Q, P)，Q∈G2, P∈G1"""
    r = Fp12()
    gmssl.sm9_z256_pairing(r, byref(Q), byref(P))
    return r

def z256_print(a, fmt=16, ind=0, label="a"):
    """返回sm9_z256_t可读文本（底层参数顺序为 ind, fmt）"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(gmssl.sm9_z256_print, c_int(ind), c_int(fmt),
                              label.encode('utf-8'), a)

def z256_point_print(P, fmt=16, ind=0, label="P"):
    """返回SM9_Z256_POINT可读文本"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(gmssl.sm9_z256_point_print, c_int(fmt), c_int(ind),
                              label.encode('utf-8'), byref(P))

def z256_twist_point_print(P, fmt=16, ind=0, label="P"):
    """返回SM9_Z256_TWIST_POINT可读文本"""
    from . import _print_via_tmpfile
    return _print_via_tmpfile(gmssl.sm9_z256_twist_point_print, c_int(fmt), c_int(ind),
                              label.encode('utf-8'), byref(P))
