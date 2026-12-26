package mieru

import (
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLowEntropySpecVector(t *testing.T) {
	src, err := hex.DecodeString("12345678")
	require.NoError(t, err)
	wantPad0, err := hex.DecodeString("0102030405060708")
	require.NoError(t, err)
	wantPad1, err := hex.DecodeString("f1f2f3f4f5f6f7f8")
	require.NoError(t, err)

	enc0, err := encodeLowEntropy(nil, src, LowEntropyMode32, 0x0f0f0f0f, 0, 0)
	require.NoError(t, err)
	require.Equal(t, wantPad0, enc0)

	dec0, err := decodeLowEntropy(nil, enc0, len(src), LowEntropyMode32, 0x0f0f0f0f, 0)
	require.NoError(t, err)
	require.Equal(t, src, dec0)

	enc1, err := encodeLowEntropy(nil, src, LowEntropyMode32, 0x0f0f0f0f, 0, 1)
	require.NoError(t, err)
	require.Equal(t, wantPad1, enc1)

	dec1, err := decodeLowEntropy(nil, enc1, len(src), LowEntropyMode32, 0x0f0f0f0f, 0)
	require.NoError(t, err)
	require.Equal(t, src, dec1)
}

func TestLowEntropyAllModesRotationsAndPartialChunks(t *testing.T) {
	modes := []LowEntropyMode{
		LowEntropyMode32,
		LowEntropyMode40,
		LowEntropyMode48,
		LowEntropyMode56,
	}
	rotations := []uint8{
		0,
		uint8(LowEntropyRotateRight(1)),
		uint8(LowEntropyRotateRight(7)),
		uint8(LowEntropyRotateRight(15)),
		uint8(LowEntropyRotateLeft(1)),
		uint8(LowEntropyRotateLeft(7)),
		uint8(LowEntropyRotateLeft(15)),
	}
	lengths := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 13, 31, 64, 513}

	for _, mode := range modes {
		for _, rot := range rotations {
			for _, padBit := range []uint8{0, 1} {
				halfMask, err := randomLowEntropyHalfMask(mode)
				require.NoError(t, err, "mode=%v", mode)

				for _, n := range lengths {
					plain := make([]byte, n)
					_, _ = rand.Read(plain)

					enc, err := encodeLowEntropy(nil, plain, mode, halfMask, rot, padBit)
					require.NoError(t, err, "encode mode=%v rot=%d pad=%d len=%d", mode, rot, padBit, n)

					dec, err := decodeLowEntropy(nil, enc, n, mode, halfMask, rot)
					require.NoError(t, err, "decode mode=%v rot=%d pad=%d len=%d", mode, rot, padBit, n)
					if n == 0 {
						require.Empty(t, dec, "mode=%v rot=%d pad=%d", mode, rot, padBit)
					} else {
						require.Equal(t, plain, dec, "mode=%v rot=%d pad=%d len=%d", mode, rot, padBit, n)
					}
				}
			}
		}
	}

	// Boundary max fragment lengths: 32764 for Mode32, 32768 for Mode40/48/56.
	for _, tc := range []struct {
		mode LowEntropyMode
		size int
	}{
		{LowEntropyMode32, maxLowEntropy32Len},
		{LowEntropyMode40, maxTCPFragmentLen},
		{LowEntropyMode48, maxTCPFragmentLen},
		{LowEntropyMode56, maxTCPFragmentLen},
	} {
		halfMask, err := randomLowEntropyHalfMask(tc.mode)
		require.NoError(t, err)

		plain := make([]byte, tc.size)
		_, _ = rand.Read(plain)

		enc, err := encodeLowEntropy(nil, plain, tc.mode, halfMask, uint8(LowEntropyRotateRight(5)), 1)
		require.NoError(t, err, "encode boundary mode=%v size=%d", tc.mode, tc.size)

		dec, err := decodeLowEntropy(nil, enc, tc.size, tc.mode, halfMask, uint8(LowEntropyRotateRight(5)))
		require.NoError(t, err, "decode boundary mode=%v size=%d", tc.mode, tc.size)
		require.Equal(t, plain, dec, "mode=%v size=%d", tc.mode, tc.size)
	}
}

func TestLowEntropyValidationRejections(t *testing.T) {
	halfMask := uint32(0x0f0f0f0f)
	src := []byte{0x12, 0x34, 0x56, 0x78, 0x9a} // 2 chunks in Mode32 (second is partial)
	enc, err := encodeLowEntropy(nil, src, LowEntropyMode32, halfMask, 0, 0)
	require.NoError(t, err)

	// Mixed padding bit in first chunk.
	bad1 := append([]byte(nil), enc...)
	bad1[0] |= 0x80 // flip a padding bit in chunk 0
	_, err = decodeLowEntropy(nil, bad1, len(src), LowEntropyMode32, halfMask, 0)
	require.Error(t, err, "expected error on mixed padding in chunk 0")

	// Mismatched padding bit in second (partial) chunk, including unused mask bit.
	bad2 := append([]byte(nil), enc...)
	bad2[8] |= 0x01 // unused high mask bit in partial final chunk (only 1 byte = low 8 bits of source)
	_, err = decodeLowEntropy(nil, bad2, len(src), LowEntropyMode32, halfMask, 0)
	require.Error(t, err, "expected error on non-zero unused mask bit in partial final chunk")

	// Wrong mask popcount.
	_, err = decodeLowEntropy(nil, enc, len(src), LowEntropyMode32, 0x0f0f0f0e, 0)
	require.Error(t, err, "expected error on wrong mask popcount")

	// Invalid rotation (both nibbles non-zero).
	_, err = decodeLowEntropy(nil, enc, len(src), LowEntropyMode32, halfMask, 0x11)
	require.Error(t, err, "expected error on invalid rotation 0x11")

	// Mode32 with 32768 exceeds uint16 encoded length (65536).
	_, err = lowEntropyEncodedLen(LowEntropyMode32, 32768)
	require.Error(t, err, "expected error for Mode32 with 32768 bytes")
}
