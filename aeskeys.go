// Package aeskeys expands AES keys into the flat round-key arrays that assembly
// kernels built on the AES instructions consume (arm64 AESE/AESD, amd64
// AESENC/AESDEC). crypto/aes keeps its own schedule out of reach; these arrays
// belong to the caller, who can also wipe them.
//
// A schedule is 16*(rounds+1) bytes, one 16-byte round key after the other, in
// the order the round loop uses them, where rounds is 10, 12 or 14.
//
// The key schedule is the only place where secret key bytes could index a
// memory table. A 256-byte S-box lookup indexed by a key byte leaves a
// cache-line footprint an attacker sharing the core can observe, once per key.
// The S-box is therefore computed, not looked up: the multiplicative inverse in
// GF(2^8) followed by the FIPS 197 section 5.1.1 affine transform, with no
// secret-dependent branch or index. Key set-up runs once per key, so the cost
// matters less than the round loop, which uses the AES instructions.
package aeskeys

import (
	"crypto/aes"
	"encoding/binary"
	"math/bits"
)

// MaxSize is the size of the largest schedule, that of AES-256.
const MaxSize = 16 * (14 + 1)

// powx holds the round constants of FIPS 197 section 5.2.
var powx = [10]byte{0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36}

// Expand writes the encryption schedule of key (FIPS 197 section 5.2) to the
// start of dst, zeroes the rest of dst and returns the round count. key must be
// 16, 24 or 32 bytes; any other length panics with a crypto/aes.KeySizeError.
func Expand(dst *[MaxSize]byte, key []byte) (rounds int) {
	switch len(key) {
	case 16, 24, 32:
	default:
		panic(aes.KeySizeError(len(key)))
	}
	nk := len(key) / 4
	rounds = nk + 6
	n := (rounds + 1) * 4
	var w [MaxSize / 4]uint32
	for i := range nk {
		w[i] = binary.BigEndian.Uint32(key[4*i:])
	}
	for i := nk; i < n; i++ {
		t := w[i-1]
		if i%nk == 0 {
			t = subw(bits.RotateLeft32(t, 8)) ^ uint32(powx[i/nk-1])<<24
		} else if nk > 6 && i%nk == 4 {
			t = subw(t)
		}
		w[i] = w[i-nk] ^ t
	}
	for j := range n {
		binary.BigEndian.PutUint32(dst[4*j:], w[j])
	}
	clear(dst[4*n:])
	clear(w[:])
	return rounds
}

// ExpandDecrypt writes the decryption schedule of key to the start of dst,
// zeroes the rest of dst and returns the round count. It is the schedule of the equivalent inverse cipher
// (FIPS 197 section 5.3.5): the encryption round keys in reverse order, with
// InvMixColumns applied to all but the first and the last, which is what AESD
// and AESDEC consume. key is as for Expand.
func ExpandDecrypt(dst *[MaxSize]byte, key []byte) (rounds int) {
	var enc [MaxSize]byte
	rounds = Expand(&enc, key)
	clear(dst[16*(rounds+1):])
	for i := range rounds + 1 {
		rk := dst[16*i : 16*i+16]
		copy(rk, enc[16*(rounds-i):])
		if i > 0 && i < rounds {
			for c := 0; c < 16; c += 4 {
				binary.BigEndian.PutUint32(rk[c:], invMixWord(binary.BigEndian.Uint32(rk[c:])))
			}
		}
	}
	clear(enc[:])
	return rounds
}

// sbox is the AES S-box of FIPS 197 figure 7, computed in constant time.
func sbox(x byte) byte {
	// x^254 is the inverse of x in GF(2^8), and 0 for x == 0: the product of
	// x^2, x^4, ..., x^128.
	r, p := byte(1), x
	for range 7 {
		p = gmul(p, p)
		r = gmul(r, p)
	}
	return r ^ bits.RotateLeft8(r, 1) ^ bits.RotateLeft8(r, 2) ^
		bits.RotateLeft8(r, 3) ^ bits.RotateLeft8(r, 4) ^ 0x63
}

func subw(w uint32) uint32 {
	return uint32(sbox(byte(w>>24)))<<24 | uint32(sbox(byte(w>>16)))<<16 |
		uint32(sbox(byte(w>>8)))<<8 | uint32(sbox(byte(w)))
}

// xtime multiplies by x in GF(2^8), without a branch on the high bit.
func xtime(b byte) byte {
	return b<<1 ^ 0x1b&-(b>>7)
}

// gmul multiplies in GF(2^8) without a branch or index depending on a or b.
func gmul(a, b byte) byte {
	var p byte
	for range 8 {
		p ^= a & -(b & 1)
		b >>= 1
		a = xtime(a)
	}
	return p
}

// invMixWord applies InvMixColumns to one column.
func invMixWord(w uint32) uint32 {
	b0 := byte(w >> 24)
	b1 := byte(w >> 16)
	b2 := byte(w >> 8)
	b3 := byte(w)
	o0 := gmul(b0, 0x0e) ^ gmul(b1, 0x0b) ^ gmul(b2, 0x0d) ^ gmul(b3, 0x09)
	o1 := gmul(b0, 0x09) ^ gmul(b1, 0x0e) ^ gmul(b2, 0x0b) ^ gmul(b3, 0x0d)
	o2 := gmul(b0, 0x0d) ^ gmul(b1, 0x09) ^ gmul(b2, 0x0e) ^ gmul(b3, 0x0b)
	o3 := gmul(b0, 0x0b) ^ gmul(b1, 0x0d) ^ gmul(b2, 0x09) ^ gmul(b3, 0x0e)
	return uint32(o0)<<24 | uint32(o1)<<16 | uint32(o2)<<8 | uint32(o3)
}
