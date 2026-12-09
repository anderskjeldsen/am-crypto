# am-crypto

Cryptographic primitives for the Am programming language.

## Overview

`am-crypto` is a focused crypto package extracted from `am-ssl`.

It provides:

- `Sha1`, `Md5`, `Sha256`: digests (`digest(input)`, and streaming `update`/`finish`)
- `Hmac`: HMAC-SHA-256 and HMAC-SHA-1, and a constant-time `verify`
- `Pbkdf2`: PBKDF2-HMAC-SHA-256 and -SHA-1
- `Aes256Gcm`: authenticated encryption (`encrypt(key, nonce, plaintext, aad)`, `decrypt(...)`)
- `SecureRandom`: `bytes(count)` from the system CSPRNG, for keys and nonces

This split lets projects that only need hashing (for legacy protocol compatibility) avoid pulling in the full SSL/TLS socket layer from `am-ssl`.

## Why this package exists

Some protocols still require SHA-1 for interoperability (for example, `mysql_native_password` and Git object IDs), even though SHA-1 should not be used for new password storage or signature designs. `am-crypto` keeps this use case isolated and explicit.

## Installation

Add `am-crypto` to your `package.yml` dependencies:

```yaml
dependencies:
  - id: am-crypto
		realm: github
		type: git-repo
		tag: latest
		url: https://github.com/anderskjeldsen/am-crypto.git
```

## API

Namespace:

- `Am.Crypto`

Class:

- `Sha1`

Method:

- `static native fun digest(input: UByte[]): UByte[]`

Behavior:

- Returns a new 20-byte SHA-1 digest (`UByte[]`) for the input bytes.

Example:

```am
namespace Example {
	class Program {
		import Am.Lang
		import Am.Crypto

		static fun main() {
			var bytes: UByte[] = "abc".toBytes("UTF-8")
			var digest: UByte[] = Sha1.digest(bytes)
			("digest length = " + digest.length().toString()).println() // 20
		}
	}
}
```

### Aes256Gcm

```am
var key = SecureRandom.bytes(32UI)
var nonce = SecureRandom.bytes(12UI)       // unique per key: never reuse one
var sealed = Aes256Gcm.encrypt(key, nonce, "secret".toBytes("UTF-8"), new UByte[0UI])
var plain = Aes256Gcm.decrypt(key, nonce, sealed, new UByte[0UI])
```

The key is 32 bytes and the nonce 12; the 16-byte tag follows the
ciphertext. `aad` is authenticated but not encrypted (empty when unused).
`decrypt` throws when the key, nonce, aad or any byte is wrong.

## Platform implementation notes

- `libc` platforms (`linux-x64`, `macos`, `macos-arm`, `morphos-ppc`) use OpenSSL/libcrypto.
- `amigaos` (m68k) uses AmiSSL with explicit init support files.
- This package links only crypto functionality (`libcrypto`/AmiSSL) and does not provide SSL socket streams.

## Build

From project root:

```bash
make build
```

Useful targets:

- `make build` (host platform)
- `make build-linux-x64`
- `make build-macos-arm`
- `make build-amigaos`

## Test

Run package tests:

```bash
make test
```

## Examples

Available examples:

- `examples/sha1-test` (AmLang usage)
- `examples/sha1-c-test` (native C SHA-1 check for comparison)

To build an example, for instance:

```bash
cd examples/sha1-test
make build
```

## Repository

GitHub: https://github.com/anderskjeldsen/am-crypto.git
