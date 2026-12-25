package aeskeys

import (
	"bytes"
	"crypto/aes"
	"encoding/hex"
	"testing"
)

// refSbox computes the AES S-box a second way, from the definition with
// discrete logarithms to the generator 3 (a lookup-based, variable-time
// oracle: tests only).
func refSbox() [256]byte {
	var exp, log [256]int
	x := 1
	for i := range 255 {
		exp[i] = x
		log[x] = i
		x ^= x<<1 ^ (x>>7)*0x11b // x*3 in GF(2^8)
		x &= 0xff
	}
	var s [256]byte
	for b := range 256 {
		inv := 0
		if b != 0 {
			inv = exp[(255-log[b])%255]
		}
		r := inv
		for k := 1; k <= 4; k++ {
			r ^= (inv<<k | inv>>(8-k)) & 0xff
		}
		s[b] = byte(r ^ 0x63)
	}
	return s
}

func TestSbox(t *testing.T) {
	ref := refSbox()
	for b := range 256 {
		if got := sbox(byte(b)); got != ref[b] {
			t.Fatalf("sbox(%#02x) = %#02x, want %#02x", b, got, ref[b])
		}
	}
	// FIPS 197 section 5.1.1 examples.
	for in, want := range map[byte]byte{0x00: 0x63, 0x01: 0x7c, 0x53: 0xed, 0xff: 0x16} {
		if got := sbox(in); got != want {
			t.Errorf("sbox(%#02x) = %#02x, want %#02x", in, got, want)
		}
	}
}

// TestGmul: gmul and xtime agree with the textbook branching forms on all
// inputs.
func TestGmul(t *testing.T) {
	xt := func(b byte) byte {
		if b&0x80 != 0 {
			return b<<1 ^ 0x1b
		}
		return b << 1
	}
	gm := func(a, b byte) byte {
		var p byte
		for range 8 {
			if b&1 != 0 {
				p ^= a
			}
			b >>= 1
			a = xt(a)
		}
		return p
	}
	for a := range 256 {
		if xtime(byte(a)) != xt(byte(a)) {
			t.Fatalf("xtime(%#02x) differs", a)
		}
		for b := range 256 {
			if gmul(byte(a), byte(b)) != gm(byte(a), byte(b)) {
				t.Fatalf("gmul(%#02x,%#02x) differs", a, b)
			}
		}
	}
}

func unhex(t testing.TB, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestFIPS197 checks the last round key of FIPS 197 appendix A.1 (AES-128),
// A.2 (AES-192) and A.3 (AES-256).
func TestFIPS197(t *testing.T) {
	for _, c := range []struct{ key, last string }{
		{"2b7e151628aed2a6abf7158809cf4f3c", "d014f9a8c9ee2589e13f0cc8b6630ca6"},
		{"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "e98ba06f448c773c8ecc720401002202"},
		{"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "fe4890d1e6188d0b046df344706c631e"},
	} {
		key := unhex(t, c.key)
		var out [MaxSize]byte
		rounds := Expand(&out, key)
		if rounds != len(key)/4+6 {
			t.Fatalf("AES-%d: %d rounds", len(key)*8, rounds)
		}
		if got := out[16*rounds : 16*rounds+16]; !bytes.Equal(got, unhex(t, c.last)) {
			t.Errorf("AES-%d: last round key %x, want %s", len(key)*8, got, c.last)
		}
	}
}

func TestKeySize(t *testing.T) {
	for _, f := range []func(*[MaxSize]byte, []byte) int{Expand, ExpandDecrypt} {
		for _, n := range []int{0, 8, 15, 20, 28, 33, 40} {
			func() {
				defer func() {
					if r := recover(); r != aes.KeySizeError(n) {
						t.Errorf("key of %d bytes: recovered %v", n, r)
					}
				}()
				var out [MaxSize]byte
				f(&out, make([]byte, n))
			}()
		}
	}
}

// TestReuse: nothing of a longer key is left behind a shorter one's schedule.
func TestReuse(t *testing.T) {
	for _, f := range []func(*[MaxSize]byte, []byte) int{Expand, ExpandDecrypt} {
		var out [MaxSize]byte
		for i := range out {
			out[i] = 0xaa
		}
		rounds := f(&out, make([]byte, 16))
		if tail := out[16*(rounds+1):]; !bytes.Equal(tail, make([]byte, len(tail))) {
			t.Errorf("bytes past the schedule: %x", tail)
		}
	}
}

// The reference rounds below are a variable-time AES used as an oracle for the
// two schedules. The state is in byte order, as the instructions see it.

func shift(s []byte, sub *[256]byte, dir int) {
	var t [16]byte
	for c := range 4 {
		for r := range 4 {
			t[4*c+r] = sub[s[4*((c+dir*r+4)%4)+r]]
		}
	}
	copy(s, t[:])
}

func mix(s []byte, m [4]byte) {
	for c := 0; c < 16; c += 4 {
		var t [4]byte
		for r := range 4 {
			for k := range 4 {
				t[r] ^= gmul(s[c+k], m[(k-r+4)%4])
			}
		}
		copy(s[c:], t[:])
	}
}

func addKey(s, rk []byte) {
	for i := range 16 {
		s[i] ^= rk[i]
	}
}

// refCrypt runs the cipher, or the equivalent inverse cipher, over a schedule.
func refCrypt(sched []byte, rounds int, in []byte, sub *[256]byte, dir int, m [4]byte) []byte {
	s := bytes.Clone(in)
	addKey(s, sched)
	for r := 1; r <= rounds; r++ {
		shift(s, sub, dir)
		if r < rounds {
			mix(s, m)
		}
		addKey(s, sched[16*r:])
	}
	return s
}

// FuzzExpand: a block run through the reference rounds with these schedules
// gives what crypto/aes gives, in both directions.
func FuzzExpand(f *testing.F) {
	for _, n := range []int{16, 24, 32} {
		f.Add(bytes.Repeat([]byte{byte(n)}, n), []byte("0123456789abcdef"))
	}
	// The FIPS 197 appendix A keys. InvMixColumns leaves a column of equal
	// bytes unchanged, so the repeated-byte keys above cannot tell which round
	// keys of the decryption schedule went through it; these can.
	for _, k := range []string{
		"2b7e151628aed2a6abf7158809cf4f3c",
		"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
		"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
	} {
		f.Add(unhex(f, k), []byte("0123456789abcdef"))
	}
	sub := refSbox()
	var inv [256]byte
	for i, v := range sub {
		inv[v] = byte(i)
	}
	f.Fuzz(func(t *testing.T, key, block []byte) {
		ref, err := aes.NewCipher(key)
		if err != nil || len(block) < 16 {
			return
		}
		block = block[:16]
		var enc, dec [MaxSize]byte
		n := Expand(&enc, key)
		if m := ExpandDecrypt(&dec, key); m != n {
			t.Fatalf("rounds %d and %d", n, m)
		}
		want := make([]byte, 16)
		ref.Encrypt(want, block)
		if got := refCrypt(enc[:], n, block, &sub, 1, [4]byte{2, 3, 1, 1}); !bytes.Equal(got, want) {
			t.Fatalf("encrypt %x: %x, want %x", block, got, want)
		}
		ref.Decrypt(want, block)
		if got := refCrypt(dec[:], n, block, &inv, -1, [4]byte{0x0e, 0x0b, 0x0d, 0x09}); !bytes.Equal(got, want) {
			t.Fatalf("decrypt %x: %x, want %x", block, got, want)
		}
	})
}

func benchmark(b *testing.B, size int, expand func(*[MaxSize]byte, []byte) int) {
	key := make([]byte, size)
	var out [MaxSize]byte
	b.ReportAllocs()
	for b.Loop() {
		expand(&out, key)
	}
}

func BenchmarkExpand128(b *testing.B)        { benchmark(b, 16, Expand) }
func BenchmarkExpand256(b *testing.B)        { benchmark(b, 32, Expand) }
func BenchmarkExpandDecrypt256(b *testing.B) { benchmark(b, 32, ExpandDecrypt) }

func BenchmarkStdNewCipher256(b *testing.B) {
	key := make([]byte, 32)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := aes.NewCipher(key); err != nil {
			b.Fatal(err)
		}
	}
}
