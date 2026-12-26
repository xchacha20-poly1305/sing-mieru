package mieru

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"math/bits"

	E "github.com/sagernet/sing/common/exceptions"
)

// LowEntropyMode selects how many ciphertext bits are carried per 64-bit chunk.
type LowEntropyMode uint8

const (
	LowEntropyModeOff LowEntropyMode = 0
	LowEntropyMode32  LowEntropyMode = 1
	LowEntropyMode40  LowEntropyMode = 2
	LowEntropyMode48  LowEntropyMode = 3
	LowEntropyMode56  LowEntropyMode = 4
)

// LowEntropyMaskRotation controls per-chunk 64-bit mask rotation.
// 0 = no rotation; 1..15 = rotate right by R bits;
// 16*L (L in 1..15, low nibble 0) = rotate left by L bits.
type LowEntropyMaskRotation uint8

const (
	LowEntropyMaskNoRotation LowEntropyMaskRotation = 0
)

// LowEntropyRotateRight returns the wire rotation value for rotating right by n (1..15) bits.
func LowEntropyRotateRight(n int) LowEntropyMaskRotation {
	if n < 1 || n > 15 {
		return 0
	}
	return LowEntropyMaskRotation(n)
}

// LowEntropyRotateLeft returns the wire rotation value for rotating left by n (1..15) bits.
func LowEntropyRotateLeft(n int) LowEntropyMaskRotation {
	if n < 1 || n > 15 {
		return 0
	}
	return LowEntropyMaskRotation(n << 4)
}

var ErrInvalidLowEntropy = E.New("mieru: invalid low entropy data")

func (m LowEntropyMode) sourceBytesPerChunk() (int, bool) {
	switch m {
	case LowEntropyMode32:
		return 4, true
	case LowEntropyMode40:
		return 5, true
	case LowEntropyMode48:
		return 6, true
	case LowEntropyMode56:
		return 7, true
	default:
		return 0, false
	}
}

func (m LowEntropyMode) halfMaskOnes() (int, bool) {
	switch m {
	case LowEntropyMode32:
		return 16, true
	case LowEntropyMode40:
		return 20, true
	case LowEntropyMode48:
		return 24, true
	case LowEntropyMode56:
		return 28, true
	default:
		return 0, false
	}
}

func (m LowEntropyMode) maxTCPFragmentLen() int {
	if m == LowEntropyMode32 {
		return maxLowEntropy32Len
	}
	return maxTCPFragmentLen
}

func isValidLowEntropyRotation(rotation uint8) bool {
	if rotation == 0 {
		return true
	}
	low := rotation & 0x0f
	high := rotation >> 4
	return (low != 0) != (high != 0)
}

func lowEntropyEncodedLen(mode LowEntropyMode, extractedLen int) (int, error) {
	c, ok := mode.sourceBytesPerChunk()
	if !ok {
		return 0, E.Cause(ErrInvalidLowEntropy, "invalid mode ", mode)
	}
	if extractedLen < 0 || extractedLen > maxTCPFragmentLen {
		return 0, E.Cause(ErrInvalidLowEntropy, "extracted length out of range")
	}
	if extractedLen == 0 {
		return 0, nil
	}
	chunks := (extractedLen + c - 1) / c
	encodedLen := chunks * 8
	if encodedLen > 65535 {
		return 0, E.Cause(ErrInvalidLowEntropy, "encoded length exceeds uint16")
	}
	return encodedLen, nil
}

func validateLowEntropyMeta(mode LowEntropyMode, halfMask uint32, rotation uint8, payloadLen, extractedLen int) error {
	ones, loaded := mode.halfMaskOnes()
	if !loaded {
		return E.Cause(ErrInvalidLowEntropy, "invalid low entropy mode ", mode)
	}
	if !isValidLowEntropyRotation(rotation) {
		return E.Cause(ErrInvalidLowEntropy, "invalid mask rotation ", rotation)
	}
	if bits.OnesCount32(halfMask) != ones {
		return E.Cause(ErrInvalidLowEntropy, "mask popcount mismatch")
	}
	if extractedLen < 0 || extractedLen > maxTCPFragmentLen {
		return E.Cause(ErrInvalidLowEntropy, "extracted payload length exceeds 32768")
	}
	if payloadLen%8 != 0 {
		return E.Cause(ErrInvalidLowEntropy, "encoded payload length not multiple of 8")
	}
	expectedLen, err := lowEntropyEncodedLen(mode, extractedLen)
	if err != nil {
		return err
	}
	if payloadLen != expectedLen {
		return E.Cause(ErrInvalidLowEntropy, "encoded payload length mismatch")
	}
	return nil
}

func rotateChunkMask(initialMask uint64, rotation uint8, chunkIdx int) uint64 {
	if rotation == 0 || chunkIdx == 0 {
		return initialMask
	}
	if rotation <= 15 {
		shift := ((chunkIdx % 64) * int(rotation)) % 64
		return bits.RotateLeft64(initialMask, -shift)
	}
	shift := ((chunkIdx % 64) * int(rotation>>4)) % 64
	return bits.RotateLeft64(initialMask, shift)
}

// pdep64 deposits consecutive bits of x starting at bit 0 into the 1-bit
// positions of mask from LSB to MSB.
func pdep64(x, mask uint64) uint64 {
	var res uint64
	for mask != 0 {
		lsb := mask & -mask
		if x&1 != 0 {
			res |= lsb
		}
		x >>= 1
		mask &^= lsb
	}
	return res
}

// pext64 extracts bits of x at the 1-bit positions of mask from LSB to MSB
// into consecutive low-order bits of the result.
func pext64(x, mask uint64) uint64 {
	var res uint64
	var outBit uint64 = 1
	for mask != 0 {
		lsb := mask & -mask
		if x&lsb != 0 {
			res |= outBit
		}
		outBit <<= 1
		mask &^= lsb
	}
	return res
}

// encodeLowEntropy expands ciphertextBody (excluding the 16-byte AEAD tag)
// into 8-byte chunks using the specified mode, half-mask, rotation, and
// uniform padding bit (0 or 1).
func encodeLowEntropy(dst, ciphertextBody []byte, mode LowEntropyMode, halfMask uint32, rotation uint8, paddingBit uint8) ([]byte, error) {
	c, loaded := mode.sourceBytesPerChunk()
	if !loaded {
		return nil, E.Cause(ErrInvalidLowEntropy, "invalid mode ", mode)
	}
	encodedLen, err := lowEntropyEncodedLen(mode, len(ciphertextBody))
	if err != nil {
		return nil, err
	}
	if err := validateLowEntropyMeta(mode, halfMask, rotation, encodedLen, len(ciphertextBody)); err != nil {
		return nil, err
	}
	if paddingBit > 1 {
		return nil, E.Cause(ErrInvalidLowEntropy, "invalid padding bit")
	}
	if len(ciphertextBody) == 0 {
		return dst, nil
	}

	start := len(dst)
	if cap(dst)-start >= encodedLen {
		dst = dst[:start+encodedLen]
	} else {
		grown := make([]byte, start+encodedLen)
		copy(grown, dst)
		dst = grown
	}
	out := dst[start:]

	initialMask := (uint64(halfMask) << 32) | uint64(halfMask)
	n := len(ciphertextBody)
	chunkIdx := 0
	for off := 0; off < n; off += c {
		sourceLen := min(c, n-off)
		var scratch [8]byte
		copy(scratch[8-sourceLen:], ciphertextBody[off:off+sourceLen])
		source := binary.BigEndian.Uint64(scratch[:])

		chunkMask := rotateChunkMask(initialMask, rotation, chunkIdx)
		lowBitsMask := (uint64(1) << (sourceLen * 8)) - 1
		dataMask := pdep64(lowBitsMask, chunkMask)

		chunk := pdep64(source, chunkMask)
		if paddingBit == 1 {
			chunk |= ^dataMask
		}
		binary.BigEndian.PutUint64(out[chunkIdx*8:], chunk)
		chunkIdx++
	}
	return dst, nil
}

// decodeLowEntropy validates and extracts the original ciphertext body
// (excluding the 16-byte AEAD tag) from low-entropy encoded chunks.
func decodeLowEntropy(dst, encoded []byte, extractedLen int, mode LowEntropyMode, halfMask uint32, rotation uint8) ([]byte, error) {
	if err := validateLowEntropyMeta(mode, halfMask, rotation, len(encoded), extractedLen); err != nil {
		return nil, err
	}
	if extractedLen == 0 {
		return dst, nil
	}

	c, _ := mode.sourceBytesPerChunk()
	start := len(dst)
	if cap(dst)-start >= extractedLen {
		dst = dst[:start+extractedLen]
	} else {
		grown := make([]byte, start+extractedLen)
		copy(grown, dst)
		dst = grown
	}
	out := dst[start:]

	initialMask := (uint64(halfMask) << 32) | uint64(halfMask)
	var inferredPaddingBit uint8
	chunkIdx := 0
	for off := 0; off < extractedLen; off += c {
		sourceLen := min(c, extractedLen-off)
		chunk := binary.BigEndian.Uint64(encoded[chunkIdx*8:])

		chunkMask := rotateChunkMask(initialMask, rotation, chunkIdx)
		lowBitsMask := (uint64(1) << (sourceLen * 8)) - 1
		dataMask := pdep64(lowBitsMask, chunkMask)
		paddingMask := ^dataMask
		padding := chunk & paddingMask

		if chunkIdx == 0 {
			switch padding {
			case 0:
				inferredPaddingBit = 0
			case paddingMask:
				inferredPaddingBit = 1
			default:
				return nil, E.Cause(ErrInvalidLowEntropy, "mixed padding bits in first chunk")
			}
		} else {
			if inferredPaddingBit == 0 && padding != 0 {
				return nil, E.Cause(ErrInvalidLowEntropy, "padding bit mismatch")
			}
			if inferredPaddingBit == 1 && padding != paddingMask {
				return nil, E.Cause(ErrInvalidLowEntropy, "padding bit mismatch")
			}
		}

		source := pext64(chunk, chunkMask)
		var scratch [8]byte
		binary.BigEndian.PutUint64(scratch[:], source)
		copy(out[off:off+sourceLen], scratch[8-sourceLen:])
		chunkIdx++
	}
	return dst, nil
}

// randomLowEntropyHalfMask generates a uniformly random 32-bit half-mask with
// the exact population count required by mode using rejection-sampled draws.
func randomLowEntropyHalfMask(mode LowEntropyMode) (uint32, error) {
	ones, loaded := mode.halfMaskOnes()
	if !loaded {
		return 0, E.Cause(ErrInvalidLowEntropy, "invalid mode ", mode)
	}
	var positions [32]uint8
	for i := range positions {
		positions[i] = uint8(i)
	}
	var mask uint32
	for i := range ones {
		rem := int64(32 - i)
		offset, err := rand.Int(rand.Reader, big.NewInt(rem))
		if err != nil {
			return 0, err
		}
		j := i + int(offset.Int64())
		positions[i], positions[j] = positions[j], positions[i]
		mask |= uint32(1) << positions[i]
	}
	return mask, nil
}

const singMieruVersion = "sing-mieru-1"

func resolveHostname(hostname string) string {
	if hostname != "" {
		return hostname
	}
	return rand.Text()
}

// lowEntropyPaddingBit returns a stable padding bit (0 or 1) for the given hostname and library version.
func lowEntropyPaddingBit(hostname string) uint8 {
	digest := sha256.Sum256([]byte(hostname + " " + singMieruVersion + ":lowEntropyPaddingBit"))
	return digest[0] & 1
}
