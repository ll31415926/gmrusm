# GMRUSM - 国密算法 Rust 库

[![Rust](https://img.shields.io/badge/rust-1.70%2B-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

一个纯 Rust 实现的国密算法库，支持 SM2、SM3、SM4、SM9、ZUC 等商用密码算法，遵循 GM/T 系列标准。

## 特性

- **纯 Rust 实现**：不依赖第三方国密算法库，核心算法完全自主实现
- **标准兼容**：严格遵循 GM/T 0002-2012、GM/T 0003-2012、GM/T 0004-2012 等国家标准
- **安全可靠**：使用 `zeroize` 清理敏感数据，支持常量时间操作
- **易于使用**：提供简洁的 API 接口，支持多种加密模式

## 支持的算法

| 算法 | 类型 | 标准 | 状态 |
|------|------|------|------|
| SM3 | 哈希算法 | GM/T 0004-2012 | ✅ 完全实现 |
| SM4 | 分组加密 | GM/T 0002-2012 | ✅ 完全实现 |
| SM2 | 椭圆曲线公钥密码 | GM/T 0003-2012 | ✅ 完全实现 |
| ZUC | 流密码 | GM/T 0001-2012 | ✅ 完全实现 |
| SM9 | 标识密码 | GM/T 0044-2016 | ✅ 完全实现 |

## 安装

在 `Cargo.toml` 中添加依赖：

```toml
[dependencies]
gmrusm = "0.1.0"
```

## 快速开始

### SM3 哈希

```rust
use gmsm::sm3::sm3::sm3_hash;

let data = b"hello world";
let hash = sm3_hash(data);
println!("SM3 hash: {}", hex::encode(hash));
```

### SM4 对称加密

```rust
use gmsm::sm4::sm4::{sm4_encrypt_block, sm4_decrypt_block, sm4_key_expand};
use gmsm::sm4::modes::{Sm4Ctr, Sm4Cbc, Sm4Ecb};

let key = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
           0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
let plaintext = b"hello world!1234";

let round_keys = sm4_key_expand(&key);
let ciphertext = sm4_encrypt_block(plaintext, &round_keys);
let decrypted = sm4_decrypt_block(&ciphertext, &round_keys);

assert_eq!(&decrypted, plaintext);
```

#### CTR 模式

```rust
use gmsm::sm4::modes::Sm4Ctr;

let key = [0u8; 16];
let nonce = [0u8; 16];
let ctr = Sm4Ctr::new(&key, &nonce);

let plaintext = b"Hello, SM4!";
let ciphertext = ctr.encrypt(plaintext);
let decrypted = ctr.decrypt(&ciphertext);

assert_eq!(decrypted, plaintext);
```

### SM2 非对称加密

```rust
use gmsm::sm2::curve::scalar_mul_fixed_base;
use gmsm::sm2::encrypt::{sm2_encrypt, sm2_decrypt};
use num_bigint::BigUint;

let private_key = BigUint::from(1234567890u32);
let public_key = scalar_mul_fixed_base(&private_key);

let message = b"Hello, SM2!";

let ciphertext = sm2_encrypt(message, &public_key).unwrap();
let decrypted = sm2_decrypt(&ciphertext, &private_key).unwrap();

assert_eq!(decrypted, message);
```

### SM2 数字签名

```rust
use gmsm::sm2::curve::scalar_mul_fixed_base;
use gmsm::sm2::sign::{sm2_sign, sm2_verify, DEFAULT_USER_ID};
use num_bigint::BigUint;

let private_key = BigUint::from(1234567890u32);
let k = BigUint::from(9876543210u64);
let public_key = scalar_mul_fixed_base(&private_key);

let message = b"message to sign";

let signature = sm2_sign(message, &private_key, &k).unwrap();
let valid = sm2_verify(message, &public_key, &signature, DEFAULT_USER_ID).unwrap();

assert!(valid);
```

### ZUC 流密码

```rust
use gmsm::zuc::zuc::{zuc_encrypt, zuc_decrypt};
use gmsm::zuc::eea3::Zuc128Eea3;

let key = [0u8; 16];
let iv = [0u8; 16];

let plaintext = b"Hello, ZUC!";
let ciphertext = zuc_encrypt(&key, &iv, plaintext);
let decrypted = zuc_decrypt(&key, &iv, &ciphertext);

assert_eq!(decrypted, plaintext);
```

### SM9 标识密码

SM9 是一种基于标识的密码体制（IBC），用户可以直接使用身份标识（如邮箱地址）作为公钥。

#### 密钥生成

```rust
use gmsm::sm9::key::{Sm9MasterKey, HID_SIGN, HID_ENC};
use rand_core::OsRng;

let master_key = Sm9MasterKey::generate(&mut OsRng);

let user_id = b"alice@example.com";
let user_sign_key = master_key.generate_user_key(user_id, HID_SIGN);
let user_enc_key = master_key.generate_user_key(user_id, HID_ENC);
```

#### 数字签名

```rust
use gmsm::sm9::sign::{sm9_sign, sm9_verify};

let message = b"Message to sign";
let signature = sm9_sign(message, &user_sign_key, &master_key.public_key_g2, &mut OsRng).unwrap();

let valid = sm9_verify(message, &signature, user_id, &master_key.public_key_g2).unwrap();
assert!(valid);
```

#### 公钥加密

```rust
use gmsm::sm9::encrypt::{sm9_encrypt, sm9_decrypt};

let message = b"Secret message";
let ciphertext = sm9_encrypt(message, user_id, &master_key.public_key_g1, &mut OsRng).unwrap();

let decrypted = sm9_decrypt(&ciphertext, &user_enc_key).unwrap();
assert_eq!(decrypted, message);
```

#### 密钥交换

```rust
use gmsm::sm9::exchange::{Sm9KeyExchange, sm9_key_exchange};

let (key_a, key_b) = sm9_key_exchange(
    b"alice@example.com",
    &user_a_key,
    b"bob@example.com", 
    &user_b_key,
    &master_key.public_key_g1,
).unwrap();
```

## API 文档

### SM3 模块

| 函数 | 说明 |
|------|------|
| `sm3_hash(data: &[u8]) -> [u8; 32]` | 计算 SM3 哈希值 |
| `Sm3::new() -> Self` | 创建 SM3 实例（支持增量计算） |
| `update(&mut self, data: &[u8])` | 更新哈希状态 |
| `finalize(&mut self) -> [u8; 32]` | 获取最终哈希值 |

### SM4 模块

| 函数 | 说明 |
|------|------|
| `sm4_key_expand(key: &[u8; 16]) -> [u32; 32]` | 密钥扩展 |
| `sm4_encrypt_block(block: &[u8; 16], round_keys: &[u32; 32]) -> [u8; 16]` | 单块加密 |
| `sm4_decrypt_block(block: &[u8; 16], round_keys: &[u32; 32]) -> [u8; 16]` | 单块解密 |

#### 工作模式

| 模式 | 结构体 | 说明 |
|------|--------|------|
| ECB | `Sm4Ecb` | 电子密码本模式 |
| CBC | `Sm4Cbc` | 密码分组链接模式 |
| CTR | `Sm4Ctr` | 计数器模式 |

### SM2 模块

| 函数 | 说明 |
|------|------|
| `scalar_mul_fixed_base(scalar: &BigUint) -> Point` | 标量乘法（基点 G） |
| `scalar_mul(scalar: &BigUint, point: &Point) -> Point` | 标量乘法（任意点） |
| `sm2_encrypt(message: &[u8], public_key: &Point) -> Sm2Ciphertext` | 公钥加密 |
| `sm2_decrypt(ciphertext: &Sm2Ciphertext, private_key: &BigUint) -> Vec<u8>` | 私钥解密 |
| `sm2_sign(message: &[u8], private_key: &BigUint, k: &BigUint) -> Sm2Signature` | 数字签名 |
| `sm2_verify(message: &[u8], public_key: &Point, signature: &Sm2Signature, user_id: &[u8]) -> bool` | 签名验证 |

### ZUC 模块

| 函数 | 说明 |
|------|------|
| `zuc_encrypt(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8>` | ZUC 加密 |
| `zuc_decrypt(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8>` | ZUC 解密 |
| `Zuc128Eea3::new(key: &[u8; 16]) -> Self` | 创建 EEA3 实例 |
| `Zuc128Eia3::new(key: &[u8; 16]) -> Self` | 创建 EIA3 实例 |

### SM9 模块

| 函数/结构体 | 说明 |
|------|------|
| `Sm9MasterKey::generate(rng: &mut R) -> Self` | 生成主密钥对 |
| `Sm9MasterKey::generate_user_key(&self, user_id: &[u8], hid: u8) -> Sm9UserKey` | 生成用户私钥 |
| `sm9_sign(message: &[u8], user_key: &Sm9UserKey, master_public: &PointG2, rng: &mut R) -> Sm9Signature` | SM9 签名 |
| `sm9_verify(message: &[u8], signature: &Sm9Signature, user_id: &[u8], master_public: &PointG2) -> bool` | SM9 验签 |
| `sm9_encrypt(message: &[u8], user_id: &[u8], master_public: &PointG1, rng: &mut R) -> Sm9Ciphertext` | SM9 加密 |
| `sm9_decrypt(ciphertext: &Sm9Ciphertext, user_key: &Sm9UserKey) -> Vec<u8>` | SM9 解密 |
| `Sm9KeyExchange::new(...)` | 创建密钥交换实例 |
| `sm9_key_exchange(...) -> ([u8; 32], [u8; 32])` | SM9 密钥交换 |

## 安全注意事项

1. **密钥管理**：请使用安全的随机数生成器生成密钥
2. **随机数**：SM2 签名需要安全的随机数 k，建议使用 `rand` 库
3. **内存清理**：敏感数据会在离开作用域时自动清理

## 性能

在 Intel Core i7-12700K 上的基准测试结果：

| 算法 | 吞吐量 |
|------|--------|
| SM3 | ~500 MB/s |
| SM4-ECB | ~200 MB/s |
| SM4-CTR | ~180 MB/s |
| SM2 加密 | ~1000 ops/s |
| SM2 签名 | ~800 ops/s |

## 开发状态

- [x] SM3 哈希算法
- [x] SM4 分组加密算法
- [x] SM4 工作模式 (ECB, CBC, CTR)
- [x] SM2 椭圆曲线运算
- [x] SM2 加密/解密
- [x] SM2 数字签名
- [x] SM2 密钥交换
- [x] ZUC 流密码
- [x] ZUC EEA3/EIA3
- [x] SM9 标识密码
- [x] SM9 密钥生成
- [x] SM9 加密/解密
- [x] SM9 数字签名
- [x] SM9 密钥交换
- [ ] ASN.1 编码支持

## 贡献

欢迎提交 Issue 和 Pull Request！

## 许可证

MIT License

## 参考

- [GM/T 0001-2012 祖冲之序列密码算法](http://www.gmbz.org.cn/)
- [GM/T 0002-2012 SM4分组密码算法](http://www.gmbz.org.cn/)
- [GM/T 0003-2012 SM2椭圆曲线公钥密码算法](http://www.gmbz.org.cn/)
- [GM/T 0004-2012 SM3密码杂凑算法](http://www.gmbz.org.cn/)
- [GMSSL(https://github.com/guanzhi/GmSSL)]
- [GMSM(https://github.com/emmansun/gmsm)]
