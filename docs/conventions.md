# 使用约定与注意事项

本页汇总 GmLLC 的通用调用约定、参数边界和 GmSSL 3.2.0 官方动态库的已知行为。各模块手册中的示例默认已遵守这些约定。

## 1. 数据类型与输入校验

- **二进制数据**统一使用 `bytes`（部分接口也接受 `bytearray`/`memoryview` 等 bytes-like 对象）；返回值中的字节串通常为 `bytes`。
- **文本参数**（`identity`、`passwd`、`signer_id`，以及 SM3 的 `key`/`salt`/`ikm`/`opt_info` 等）同时支持 `str`（UTF-8 编码）和 bytes-like：
  - SM9 的 `identity`（签名/验签/加解密/KEM/密钥交换/HASH1）与 `passwd`；
  - SM2 的 `passwd` 与 `signer_id`（`sm2_compute_z`、`sm2_sign_init`、`sm2_verify_init`），`signer_id` 长度须为 1..8191 字节；
  - SM3 的 `sm3_hmac_init`/`Sm3Hmac.reset` 的 `key`、`sm3_pbkdf2` 的 `passwd`/`salt`、`sm3_hkdf_extract` 的 `salt`/`ikm`、`sm3_hkdf_expand` 的 `opt_info`。
  传入其他类型抛出 `TypeError`。
- **整数参数**（长度、位宽、迭代次数、计数器、taglen 等）要求严格整数，不接受 `bool`、`float` 等隐式转换；超出范围的参数在调用底层动态库前抛出 `ValueError`。
- **十六进制字符串解析**会严格校验字符集与长度，非法时抛出 `ValueError`。例外：`*_equ_hex` 比较接口（`sm2_z256_equ_hex`、`sm2_z256_point_equ_hex`、`sm9_z256.z256_equ_hex`、`sm9_z256.z256_point_equ_hex`、`sm4.gf128_equ_hex`）遇到非法格式时返回 `False`。
- **DER/bytes 严格解析**：`*_from_der` 与 `*_from_bytes` 要求输入被完整消费；末尾有多余字节时抛出 `ValueError`，避免静默忽略尾随数据。

## 2. 异常与返回约定

- 参数长度/格式/范围问题 → `ValueError`；参数类型问题 → `TypeError`；
- 动态库函数返回非 1 → `NativeError`（例如验签失败、GCM/CCM/组合模式标签不匹配、点不在曲线上等）；
- 上下文状态错误（未初始化、状态不匹配）→ `StateError`；
- 动态库加载失败 → `RuntimeError`（保留 `__cause__` 根因）；
- `NativeError` 与 `StateError` 均继承自 `GmLLCError`；
- 布尔语义接口按各自文档字符串返回 `bool` 或 `int`（0/1），请以对应 API 参考和示例中的真值判断为准。

## 3. ctypes 声明与上下文

- 所有已封装 GmSSL 动态库函数的 `argtypes`/`restype` 集中在 `gmllc._ctypes_decls`，在包导入加载动态库后由 `apply_declarations()` 一次性应用；各算法模块不另行设置 `restype`。
- 指针参数统一声明为 `c_void_p`，整数参数使用 `FlexInt`（兼容 Python int 与 ctypes 整数对象）。目标平台为 64 位（Windows x64 / Linux x86_64）。`FlexInt.from_param` 会按 `value & 0xFFFFFFFFFFFFFFFF` 截断为低 64 位，因此负数或超过 64 位范围的 Python int 不会在 ctypes 层报错；高层 Python 封装会在调用前对长度、计数、枚举等做范围校验，若直接调用 `GmLLC.gmssl.<name>` 底层函数，调用方须自行保证整数入参在目标 C 形参范围内。
- 流式接口遵循 `*_init()` / `*_update()` / `*_finish()` 模式。`finish()` 通常会使上下文失效，需重新 `init` 或调用对应的 `reset` 后再使用；`finish` 的输出需与各次 `update` 的输出按顺序拼接。
- `sm3.sm3_compress_blocks` 的 `digest` 仅接受长度为 8 的 `list`/`tuple` 或 `(c_uint32 * 8)` 数组（如 `SM3_CTX.digest`），其他类型抛出 `TypeError`；`list` 与 ctypes 数组原地修改并返回 `None`，`tuple` 返回新 tuple。
- **结构体布局**必须与 GmSSL 3.2.0 头文件一致，请勿自行改动字段宽度或顺序。例如 `SM2_CIPHERTEXT` 为 352 字节（`ciphertext_size` 为单字节 `c_uint8`），`SM3_DIGEST_CTX` 为 184 字节。
- 动态库额外导出但未在公开头文件声明的 `sm2_z256_point_set_xy`、`sm9_z256.z256_get_booth`、`sm9_z256.z256_point_dbl_x5` 也已封装（`z256_get_booth` 直接转发动态库，不在 Python 侧重新计算）。

## 4. SM2 约定

- **签名输入**：`sm2_do_sign` / `sm2_do_verify` / `sm2_sign` / `sm2_verify` 接收 32 字节消息摘要 `dgst`（通常由 SM3 计算），不是原始消息；需要直接对消息签名的接口是 `sm2_sign_init`/`sm2_verify_init` 流式接口，它们内部计算 ZA 和消息摘要。
- **明文长度**：SM2 加密接口的明文长度须为 1..255 字节，空明文和超长明文在调用底层前抛出 `ValueError`。
- **定长参数**：`sm2_sign_fixlen` / `sm2_sign_finish_fixlen` 的 `siglen` 只接受整数 70、71 或 72；`sm2_do_encrypt_fixlen` / `sm2_encrypt_fixlen` 的 `point_size` 只接受整数 68、69 或 70。
- **预计算表长度**：`sm2_z256_point_mul_ex`、`sm2_fast_verify`、`sm2_fast_sign`、`sm2_do_encrypt_ex` 会校验预计算表/点表长度（分别为 16、16、32、8 项）。
- **KDF**：`sm2_kdf` 的 `outlen` 必须为非负整数，允许为 0。
- **导入接口差异**：`sm2_public_key_from_der(key, data)` 等接口原地写入传入的 `SM2_KEY` 并返回 `None`；`sm2_public_key_info_from_pem(data)`、`sm2_private_key_from_pem(data)` 等接口直接返回新的 `SM2_KEY`。

## 5. SM3 约定

- `sm3_kdf_init(outlen)` 的 `outlen` 必须为非负整数，并在初始化时校验。
- `sm3_pbkdf2`：`salt` 编码后长度须为 1..64 字节（空 salt 抛出 `ValueError`）；`iterator` 须为 10000..16777215 的整数；`keylen` 须为非负整数。
- `sm3_hkdf_expand(prk, opt_info, outlen)`：`outlen` 须为 0..8160 的整数；`prk` 为 32 字节。
- `sm3_digest_init(key=None)`：`key=None` 为普通哈希模式；传入 `str`/bytes-like（长度 12..64 字节）进入 HMAC 模式。`sm3_digest_update` 对空数据为空操作（底层 C 接口会拒绝空输入）。
- `sm3_hmac_init` / `Sm3Hmac.reset` 的 `key` 支持 `str` 或 bytes-like，长度任意。

## 6. SM4 约定

- **密钥对象**：一次性低层接口接收的 `SM4_KEY` 须先用 `sm4_set_encrypt_key` 或 `sm4_set_decrypt_key` 设置（便捷类 `Sm4*` 会内部处理）：
  - CBC/ECB 解密使用**解密轮密钥**；
  - XTS 解密的 `key1` 使用解密轮密钥、`key2` 使用加密轮密钥；
  - CTR/CTR32/OFB/CFB/GCM/CCM 加解密及 XTS 加密均使用**加密轮密钥**。
- **GCM**：IV 长度 1..64 字节；`taglen` 为 12..16 的整数（一次性与 `*_init` 均在 Python 层校验）；`*_init` 的 `keylen` 仅支持整数 16；支持空明文。流式加密 `finish` 返回剩余密文并追加 `taglen` 字节标签；流式解密输入流末尾须包含完整 `taglen` 字节标签（可与其他密文一起或分段传入），由 `finish` 验证。
- **CCM**：IV 长度 7..13 字节；`taglen` 为 4..16 之间的偶整数；消息长度须小于 `2^(8*(15-IV长度))` 字节（IV 长度 8..13 时在 Python 层校验）；支持空明文。
- **CFB**：`sbytes` 为 1..16 的整数。
- **XTS**：一次性接口支持长度 ≥16 且允许非 16 倍数（密文窃取）；流式接口输入总长度须为 `data_unit_size` 的整数倍，且 `data_unit_size` 须为 ≥16 的整数（拒绝 bool/float）。XTS 流式上下文在 `finish` 时释放内部缓冲区，也可显式调用 `ctx.close()`；对象回收时未释放的缓冲区会自动释放。
- **SM4-CBC-MAC**：初始 IV 为全零；`finish` 对末尾不足一块的部分按零填充后加密，返回 16 字节 MAC。
- **SM4-CBC-SM3-HMAC / SM4-CTR-SM3-HMAC**：密钥均为 48 字节（前 16 字节 SM4 密钥、后 32 字节 HMAC 密钥），IV 为 16 字节；流式加密 `finish` 返回剩余密文并追加 32 字节 HMAC 标签；解密输入流末尾保留 32 字节标签并由 `finish` 校验，不匹配抛出 `NativeError`。CBC-HMAC 使用 PKCS#7 填充，CTR-HMAC 无填充。

## 7. SM9 约定

- **HASH2 前缀**：底层 `sm9_do_sign` / `sm9_do_verify` 要求调用方先在 SM3 上下文中依次 update `SM9_HASH2_PREFIX`（`0x02`）和消息，且上下文尚未 finish；流式 `sm9_sign_init`/`sm9_sign_update` 与 `sm9_verify_init`/`sm9_verify_update` 已自动处理该前缀。
- **klen 与边界**：`sm9_kem_encrypt`、`sm9_kem_decrypt`、`sm9_exch_step_1B`、`sm9_exch_step_2A` 的 `klen` 必须为正整数（底层 `klen=0` 会死循环）；`sm9_ciphertext_to_der` 的 `c2` 最长 255 字节，`sm9_ciphertext_from_der` 解析出 `c2len>255` 时会在分配缓冲区前抛出 `ValueError`；`sm9_do_decrypt` 的 `c3` 必须为 32 字节；`sm9_z256_hash1` 的 `hid` 必须为 0..255 的整数；支持空明文加解密。
- **密钥交换第 2 步 B**：GmSSL 3.2.0 的 `sm9_exch_step_2B()` 为无参数占位声明（源码标注 To be continued），调用仅返回占位成功值 1，不产生共享密钥；`sm9_exch_step_1B` 与 `sm9_exch_step_2A` 可正常完成双方共享密钥计算。
- **身份长度**：`identity` 编码后长度须为 1..8191 字节。
- **总长度**：SM9 明文最大 255 字节（`SM9_MAX_PLAINTEXT_SIZE`）。

## 8. ZUC 约定

- **字节序**：`zuc_generate_keystream` / `zuc256_generate_keystream` 按大端序逐字输出密钥流（与 `zuc_encrypt` 及单字接口一致）；`nwords` 必须为非负整数。
- **EEA/EIA 输入字数**：`zuc_eea_encrypt` / `zuc_eia_generate_mac` 的输入字个数必须等于 `ceil(nbits / 32)`，不足或多余抛出 `ValueError`，不会由 ctypes 自动补零。
- **EEA/EIA 参数**：`count` 须为 32 位无符号整数（0..0xFFFFFFFF），`bearer` 为 0..31，`direction` 为 0/1；进入底层前做严格整数校验，避免 ctypes 截断造成静默错误。
- **ZUC-256 MAC**：`zuc256_mac_init` 的 `macbits` 只接受整数 32/64/128（拒绝 `32.0`、`True` 等）；`zuc256_mac_finish` 的 `mac_size` 若指定必须是不小于实际输出长度的整数。
- 若消息已全部通过 `update` 送入，`zuc_mac_finish`/`zuc256_mac_finish` 可传 `b"", 0` 作为最后一段参数。

## 9. SM9 Z256 表示与官方行为

- **多分量 hex 格式**：`sm9_z256` 的扩域与点十六进制串采用 GmSSL 约定，各 64 字符分量之间以换行符 `\n` 分隔，长度分别为 Z256=64、Fp2/G1 点=129、Fp4/G2 点=259、Fp12=779；对应 `*_to_hex` 输出缓冲已预留结尾 NUL。多分量字段按 GmSSL 逆序输出/解析（Fp2 先第二分量后第一分量，Fp4/Fp12 同理从高下标到低下标）。
- **Montgomery 表示**：`sm9_z256` 的 Fp2/Fp4/Fp12 以及点坐标内部使用 Montgomery 表示（`fp2_set_one()` 等得到的不是字面 1）；SM2 Z256 的 `SM2_Z256_AFFINE_POINT` 坐标同样要求 Montgomery 形式。
- **纯封装原则**：封装层只做参数校验、ctypes 类型转换、结果拷贝与输入输出编解码，不在 Python 侧实现密码/数学计算，也不修正动态库自身的运算结果：
  - `modp_neg(0)`（SM2 Z256 的 `modp_neg`/`modn_neg`、SM9 Z256 的 `modp_neg` 及扩域运算）会返回字面模数而非规范零，封装层原样返回；
  - `sm9_z256.z256_twist_point_add` 直接调用同名导出函数（官方 C 实现要求第二操作数为仿射点），任意 Jacobian 点加法请使用 `z256_twist_point_add_full`；
  - `sm2_z256_point_get_xy` 返回普通（非 Montgomery）坐标，对无穷远点底层返回失败并抛出 `NativeError`；`sm2_z256_point_get_affine` 作为兼容别名保留，仅转调官方 `sm2_z256_point_get_xy`，不进行 Python 侧计算；
  - `sm9_z256.z256_point_get_xy` 返回普通（非 Montgomery）坐标，`z256_twist_point_get_xy` 返回内部 Montgomery 表示的 Fp2，两者直接调用动态库同名函数并要求点非无穷远点；`z256_point_to_affine` 对无穷远点抛出 `ValueError`；
  - `sm9_z256.z256_eval_g_line` 可传入 5 项 Fp2 预计算表 `pre` 调用官方 `sm9_z256_eval_g_line`；省略 `pre` 时转调官方 `z256_eval_g_line_no_pre`（计算仍由动态库完成）；`sm9_z256.z256_copy_conditional` 同时支持原地形式 `(r, a, move)` 和两参数形式 `(a, move)`；
  - `sm2_z256_prime`/`order`/`order_minus_one`/`one` 与 `sm9_z256.z256_prime`/`z256_order`/`z256_generator`/`z256_twist_generator` 返回独立副本，不暴露动态库静态只读内存；其中 `sm9_z256.z256_prime` 调用动态库实际导出的 `sm9_256_prime`（官方头文件声明的 `sm9_z256_prime` 因拼写问题未导出）；
  - `sm2_z256_rshift` 仅支持整数 0..63 位（GmSSL C 实现按 `nbits & 0x3f` 处理，超范围会静默回绕，封装层显式抛出 `ValueError`）；
  - `sm2_z256_get_booth`/`sm9_z256.z256_get_booth` 直接转发动态库，官方 C 在 `window_size=31` 时存在 `(1 << 31)` 移位未定义行为，封装层不做 Python 侧重新计算。

## 10. PEM 与 print 辅助

- PEM 导入导出与返回文本的 `*_print` 接口通过系统临时文件桥接 C `FILE*`，调用结束自动删除临时文件；
- Windows 下优先使用 `ucrtbase` 并采用宽字符 `_wfopen` 打开临时文件，以支持 Unicode 路径并与 GmSSL Windows 动态库共享同一 UCRT 堆；
- `sm9_z256.fp12_print_bn` 直接调用 C 侧 `printf` 输出到 stdout，无返回值。
