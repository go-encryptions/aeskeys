# aeskeys

Constant-time FIPS 197 AES key schedules as flat round-key arrays, for assembly
kernels built on the AES instructions. It is the one schedule shared by
[cbc](https://github.com/go-encryptions/cbc),
[ctr](https://github.com/go-encryptions/ctr) and
[xts](https://github.com/go-encryptions/xts). Pure Go, no dependencies.

```go
var enc, dec [aeskeys.MaxSize]byte
rounds := aeskeys.Expand(&enc, key)        // key: 16, 24 or 32 bytes
rounds = aeskeys.ExpandDecrypt(&dec, key)  // for AESD / AESDEC
```

A schedule is `16*(rounds+1)` bytes. The decryption schedule is that of the
equivalent inverse cipher (FIPS 197 section 5.3.5): round keys reversed, with
InvMixColumns applied to the inner ones. The arrays belong to the caller, who
can wipe them; `crypto/aes` keeps its own out of reach.

## Security

The S-box is computed in GF(2^8), never looked up, so no memory address or
branch depends on a key byte. A wrong key length panics with
`crypto/aes.KeySizeError`; validate untrusted lengths first.

## Performance

Set-up runs once per key. Computing the S-box instead of using the AES
instructions makes it much slower than `crypto/aes.NewCipher`, about 7 µs
against 0.13 µs for AES-256 on an EPYC 7702. Workloads that change key on every
message should measure it.
