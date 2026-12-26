package mieru

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

var ErrInvalidTrafficPattern = E.New("mieru: invalid traffic pattern")

// TCPFragmentTarget selects which outbound TCP segments are fragmented.
type TCPFragmentTarget int32

const (
	TCPFragmentTargetSession    TCPFragmentTarget = 0
	TCPFragmentTargetFirstWrite TCPFragmentTarget = 1
)

// NonceType selects how the leading bytes of a generated 24-byte nonce are shaped.
type NonceType int32

const (
	NonceTypeRandom          NonceType = 0
	NonceTypePrintable       NonceType = 1
	NonceTypePrintableSubset NonceType = 2
	NonceTypeFixed           NonceType = 3
)

const common64Table = "WKYu29q87rl6ifoVgGGyiAN7JwYx8sgTSAebhHsySEeTfZKzWDOzhX6D1xneQlx0"

// TrafficPattern configures optional traffic shaping features.
// Nil pointer fields are filled by deterministic implicit pattern generation
// when a non-nil TrafficPattern is supplied.
type TrafficPattern struct {
	Seed        *int32
	UnlockAll   *bool
	TCPFragment *TCPFragmentConfig
	Nonce       *NoncePatternConfig
	Padding     *PaddingPatternConfig
	LowEntropy  *LowEntropyPatternConfig
}

type TCPFragmentConfig struct {
	Enable       *bool
	MaxSleepMs   *int32
	Target       *TCPFragmentTarget
	MinLen       *int32
	MaxLen       *int32
	MaxFragments *int32
}

type NoncePatternConfig struct {
	Type                *NonceType
	ApplyToAllUDPPacket *bool
	MinLen              *int32
	MaxLen              *int32
	CustomHexStrings    []string
}

type PaddingPatternConfig struct {
	MaxMiddlePaddingLen *int32
	MaxEndPaddingLen    *int32
}

type LowEntropyPatternConfig struct {
	Mode         *LowEntropyMode
	MaskRotation *LowEntropyMaskRotation
}

// Validate verifies all explicitly configured fields in TrafficPattern.
func (p *TrafficPattern) Validate() error {
	if p == nil {
		return nil
	}
	if p.TCPFragment != nil {
		tcpFragment := p.TCPFragment
		if tcpFragment.MaxSleepMs != nil && (*tcpFragment.MaxSleepMs < 0 || *tcpFragment.MaxSleepMs > 100) {
			return E.Cause(ErrInvalidTrafficPattern, "tcpFragment.maxSleepMs must be in [0, 100]")
		}
		if tcpFragment.Target != nil && *tcpFragment.Target != TCPFragmentTargetSession && *tcpFragment.Target != TCPFragmentTargetFirstWrite {
			return E.Cause(ErrInvalidTrafficPattern, "invalid tcpFragment.target")
		}
		if tcpFragment.MinLen != nil && (*tcpFragment.MinLen < 0 || *tcpFragment.MinLen > 1024) {
			return E.Cause(ErrInvalidTrafficPattern, "tcpFragment.minLen must be in [0, 1024]")
		}
		if tcpFragment.MaxLen != nil && (*tcpFragment.MaxLen < 0 || *tcpFragment.MaxLen > 1024) {
			return E.Cause(ErrInvalidTrafficPattern, "tcpFragment.maxLen must be in [0, 1024]")
		}
		if tcpFragment.MinLen != nil && tcpFragment.MaxLen != nil && *tcpFragment.MinLen > 0 && *tcpFragment.MaxLen > 0 && *tcpFragment.MinLen > *tcpFragment.MaxLen {
			return E.Cause(ErrInvalidTrafficPattern, "tcpFragment.minLen exceeds maxLen")
		}
		if tcpFragment.MaxFragments != nil && *tcpFragment.MaxFragments != 0 && (*tcpFragment.MaxFragments < 2 || *tcpFragment.MaxFragments > 16) {
			return E.Cause(ErrInvalidTrafficPattern, "tcpFragment.maxFragments must be 0 or in [2, 16]")
		}
	}
	if p.Nonce != nil {
		nonce := p.Nonce
		if nonce.Type != nil && (*nonce.Type < NonceTypeRandom || *nonce.Type > NonceTypeFixed) {
			return E.Cause(ErrInvalidTrafficPattern, "invalid nonce.type")
		}
		if nonce.MinLen != nil && (*nonce.MinLen < 0 || *nonce.MinLen > 12) {
			return E.Cause(ErrInvalidTrafficPattern, "nonce.minLen must be in [0, 12]")
		}
		if nonce.MaxLen != nil && (*nonce.MaxLen < 0 || *nonce.MaxLen > 12) {
			return E.Cause(ErrInvalidTrafficPattern, "nonce.maxLen must be in [0, 12]")
		}
		if nonce.MinLen != nil && nonce.MaxLen != nil && *nonce.MinLen > *nonce.MaxLen {
			return E.Cause(ErrInvalidTrafficPattern, "nonce.minLen exceeds maxLen")
		}
		for _, hexStr := range nonce.CustomHexStrings {
			if len(hexStr)%2 != 0 {
				return E.Cause(ErrInvalidTrafficPattern, "nonce.customHexStrings entry has odd length")
			}
			raw, err := hex.DecodeString(hexStr)
			if err != nil {
				return E.Cause(ErrInvalidTrafficPattern, "invalid hex in nonce.customHexStrings")
			}
			if len(raw) > 12 {
				return E.Cause(ErrInvalidTrafficPattern, "nonce.customHexStrings prefix exceeds 12 bytes")
			}
		}
	}
	if p.Padding != nil {
		pp := p.Padding
		if pp.MaxMiddlePaddingLen != nil && (*pp.MaxMiddlePaddingLen < 0 || *pp.MaxMiddlePaddingLen > 255) {
			return E.Cause(ErrInvalidTrafficPattern, "padding.maxMiddlePaddingLen must be in [0, 255]")
		}
		if pp.MaxEndPaddingLen != nil && (*pp.MaxEndPaddingLen < 0 || *pp.MaxEndPaddingLen > 255) {
			return E.Cause(ErrInvalidTrafficPattern, "padding.maxEndPaddingLen must be in [0, 255]")
		}
	}
	if p.LowEntropy != nil {
		le := p.LowEntropy
		if le.Mode != nil && *le.Mode > LowEntropyMode56 {
			return E.Cause(ErrInvalidTrafficPattern, "invalid lowEntropy.mode")
		}
		if le.MaskRotation != nil && !isValidLowEntropyRotation(uint8(*le.MaskRotation)) {
			return E.Cause(ErrInvalidTrafficPattern, "invalid lowEntropy.maskRotation")
		}
	}
	return nil
}

// EffectiveTrafficPattern holds fully resolved traffic shaping settings.
type EffectiveTrafficPattern struct {
	Seed        int32
	UnlockAll   bool
	TCPFragment effectiveTCPFragment
	Nonce       effectiveNoncePattern
	Padding     effectivePaddingPattern
	LowEntropy  effectiveLowEntropyPattern
}

type effectiveTCPFragment struct {
	Enable       bool
	MaxSleepMs   int
	Target       TCPFragmentTarget
	MinLen       int
	MaxLen       int
	MaxFragments int
}

type effectiveNoncePattern struct {
	Type                NonceType
	ApplyToAllUDPPacket bool
	MinLen              int
	MaxLen              int
	CustomPrefixes      [][]byte
}

type effectivePaddingPattern struct {
	MaxMiddlePaddingLen int
	MaxEndPaddingLen    int
}

type effectiveLowEntropyPattern struct {
	Mode         LowEntropyMode
	MaskRotation LowEntropyMaskRotation
}

func defaultEffectiveTrafficPattern() *EffectiveTrafficPattern {
	return &EffectiveTrafficPattern{
		Padding: effectivePaddingPattern{
			MaxMiddlePaddingLen: maxPaddingLen,
			MaxEndPaddingLen:    maxPaddingLen,
		},
	}
}

// ResolveTrafficPattern validates cfg and resolves all unset fields via
// deterministic implicit pattern generation. If cfg is nil, default shaping
// (no fragmentation, random nonce, full 0..255 padding, low-entropy off) is used.
func ResolveTrafficPattern(cfg *TrafficPattern) (*EffectiveTrafficPattern, error) {
	return resolveTrafficPattern(cfg, "")
}

func resolveTrafficPattern(cfg *TrafficPattern, hostname string) (*EffectiveTrafficPattern, error) {
	if cfg == nil {
		return defaultEffectiveTrafficPattern(), nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	eff := &EffectiveTrafficPattern{}
	if cfg.Seed != nil {
		eff.Seed = *cfg.Seed
	} else {
		eff.Seed = defaultHostSeed(hostname)
	}
	if cfg.UnlockAll != nil {
		eff.UnlockAll = *cfg.UnlockAll
	}

	seedStr := strconv.FormatInt(int64(eff.Seed), 10)
	unlockAll := eff.UnlockAll

	// TCPFragment
	var tf TCPFragmentConfig
	if cfg.TCPFragment != nil {
		tf = *cfg.TCPFragment
	}
	if tf.Enable != nil {
		eff.TCPFragment.Enable = *tf.Enable
	} else if unlockAll {
		eff.TCPFragment.Enable = fixedInt(2, seedStr+":tcpFragment.enable") == 1
	}
	if tf.MaxSleepMs != nil {
		eff.TCPFragment.MaxSleepMs = int(*tf.MaxSleepMs)
	} else if unlockAll {
		eff.TCPFragment.MaxSleepMs = fixedInt(100, seedStr+":tcpFragment.maxSleepMs") + 1
	}
	if tf.Target != nil {
		eff.TCPFragment.Target = *tf.Target
	} else {
		eff.TCPFragment.Target = TCPFragmentTarget(fixedInt(2, seedStr+":tcpFragment.target"))
	}
	if tf.MinLen != nil {
		eff.TCPFragment.MinLen = int(*tf.MinLen)
	} else if unlockAll {
		capMin := 64
		if tf.MaxLen != nil && *tf.MaxLen > 0 && int(*tf.MaxLen) < capMin {
			capMin = int(*tf.MaxLen)
		}
		eff.TCPFragment.MinLen = fixedInt(capMin+1, seedStr+":tcpFragment.minLen")
	}
	if tf.MaxLen != nil {
		eff.TCPFragment.MaxLen = int(*tf.MaxLen)
	} else if unlockAll {
		effMin := eff.TCPFragment.MinLen
		hi := min(1024, max(64, 2*effMin))
		eff.TCPFragment.MaxLen = effMin + fixedInt(hi-effMin+1, seedStr+":tcpFragment.maxLen")
	}
	if tf.MaxFragments != nil {
		eff.TCPFragment.MaxFragments = int(*tf.MaxFragments)
	} else if unlockAll {
		v := fixedInt(8, seedStr+":tcpFragment.maxFragments")
		if v >= 1 {
			eff.TCPFragment.MaxFragments = v + 1
		}
	}

	// NoncePattern
	var noncePatternConfig NoncePatternConfig
	if cfg.Nonce != nil {
		noncePatternConfig = *cfg.Nonce
	}
	if noncePatternConfig.Type != nil {
		eff.Nonce.Type = *noncePatternConfig.Type
	} else if unlockAll {
		eff.Nonce.Type = NonceType(fixedInt(3, seedStr+":nonce.type"))
	} else {
		eff.Nonce.Type = NonceType(fixedInt(2, seedStr+":nonce.type") + 1)
	}
	if noncePatternConfig.ApplyToAllUDPPacket != nil {
		eff.Nonce.ApplyToAllUDPPacket = *noncePatternConfig.ApplyToAllUDPPacket
	} else {
		eff.Nonce.ApplyToAllUDPPacket = fixedInt(2, seedStr+":nonce.applyToAllUDPPacket") == 1
	}
	if noncePatternConfig.MinLen != nil {
		eff.Nonce.MinLen = int(*noncePatternConfig.MinLen)
	} else if unlockAll {
		capMin := 12
		if noncePatternConfig.MaxLen != nil && int(*noncePatternConfig.MaxLen) < capMin {
			capMin = int(*noncePatternConfig.MaxLen)
		}
		eff.Nonce.MinLen = fixedInt(capMin+1, seedStr+":nonce.minLen")
	} else {
		v := fixedInt(7, seedStr+":nonce.minLen") + 6
		if noncePatternConfig.MaxLen != nil && int(*noncePatternConfig.MaxLen) < v {
			v = int(*noncePatternConfig.MaxLen)
		}
		eff.Nonce.MinLen = v
	}
	if noncePatternConfig.MaxLen != nil {
		eff.Nonce.MaxLen = int(*noncePatternConfig.MaxLen)
	} else {
		effMin := eff.Nonce.MinLen
		eff.Nonce.MaxLen = effMin + fixedInt(13-effMin, seedStr+":nonce.maxLen")
	}
	if len(noncePatternConfig.CustomHexStrings) > 0 {
		eff.Nonce.CustomPrefixes = make([][]byte, 0, len(noncePatternConfig.CustomHexStrings))
		for _, hexStr := range noncePatternConfig.CustomHexStrings {
			raw, err := hex.DecodeString(hexStr)
			if err != nil {
				return nil, E.Cause(ErrInvalidTrafficPattern, "invalid hex prefix")
			}
			eff.Nonce.CustomPrefixes = append(eff.Nonce.CustomPrefixes, raw)
		}
	}

	// PaddingPattern
	var paddingPatternConfig PaddingPatternConfig
	if cfg.Padding != nil {
		paddingPatternConfig = *cfg.Padding
	}
	if paddingPatternConfig.MaxMiddlePaddingLen != nil {
		eff.Padding.MaxMiddlePaddingLen = int(*paddingPatternConfig.MaxMiddlePaddingLen)
	} else {
		eff.Padding.MaxMiddlePaddingLen = max(0, fixedInt(256, seedStr+":padding.maxMiddlePaddingLen")-128)
	}
	if paddingPatternConfig.MaxEndPaddingLen != nil {
		eff.Padding.MaxEndPaddingLen = int(*paddingPatternConfig.MaxEndPaddingLen)
	} else if unlockAll {
		eff.Padding.MaxEndPaddingLen = fixedInt(256, seedStr+":padding.maxEndPaddingLen")
	} else {
		eff.Padding.MaxEndPaddingLen = maxPaddingLen
	}

	// LowEntropyPattern
	var lowEntropyPatternConfig LowEntropyPatternConfig
	if cfg.LowEntropy != nil {
		lowEntropyPatternConfig = *cfg.LowEntropy
	}
	if lowEntropyPatternConfig.Mode != nil {
		eff.LowEntropy.Mode = *lowEntropyPatternConfig.Mode
	} else if unlockAll {
		eff.LowEntropy.Mode = LowEntropyMode(fixedInt(5, seedStr+":lowEntropy.mode"))
	}
	if lowEntropyPatternConfig.MaskRotation != nil {
		eff.LowEntropy.MaskRotation = *lowEntropyPatternConfig.MaskRotation
	} else {
		idx := fixedInt(31, seedStr+":lowEntropy.maskRotation")
		if idx <= 15 {
			eff.LowEntropy.MaskRotation = LowEntropyMaskRotation(idx)
		} else {
			eff.LowEntropy.MaskRotation = LowEntropyMaskRotation((idx - 15) << 4)
		}
	}

	return eff, nil
}

func fixedInt(n int, hint string) int {
	if n <= 1 {
		return 0
	}
	d := sha256.Sum256([]byte(hint))
	v := binary.BigEndian.Uint32(d[:4]) & 0x7fffffff
	return int(v) % n
}

func defaultHostSeed(hostname string) int32 {
	hostname = resolveHostname(hostname)
	d := sha256.Sum256([]byte(hostname + " " + singMieruVersion))
	return int32(binary.BigEndian.Uint32(d[:4]) & 0x7fffffff)
}

func (p *effectiveNoncePattern) apply(nonce []byte) {
	if p == nil || len(nonce) < nonceSize {
		return
	}
	switch p.Type {
	case NonceTypeRandom:
		return

	case NonceTypePrintable:
		rewriteLen := uniformRange(p.MinLen, p.MaxLen)
		rewriteLen = min(rewriteLen, 12)
		for i := 0; i < rewriteLen; i++ {
			b := nonce[i]
			if b >= 0x20 && b <= 0x7e {
				continue
			}
			if masked := b & 0x7f; masked >= 0x20 && masked <= 0x7e {
				nonce[i] = masked
				continue
			}
			nonce[i] = byte(0x20 + mrand.IntN(95))
		}

	case NonceTypePrintableSubset:
		rewriteLen := uniformRange(p.MinLen, p.MaxLen)
		rewriteLen = min(rewriteLen, 12)
		for i := 0; i < rewriteLen; i++ {
			nonce[i] = common64Table[nonce[i]&0x3f]
		}

	case NonceTypeFixed:
		// Per protocol specification, empty CustomHexStrings behaves like NonceTypeRandom.
		if len(p.CustomPrefixes) == 0 {
			return
		}
		prefix := p.CustomPrefixes[mrand.IntN(len(p.CustomPrefixes))]
		copy(nonce[:min(len(prefix), 12)], prefix)
	}
}

func (f *effectiveTCPFragment) shouldFragment(isFirstWrite, isSessionSeg bool) bool {
	if f == nil || !f.Enable {
		return false
	}
	switch f.Target {
	case TCPFragmentTargetSession:
		return isSessionSeg
	case TCPFragmentTargetFirstWrite:
		return isFirstWrite
	default:
		return false
	}
}

func (f *effectiveTCPFragment) write(conn net.Conn, data []byte, isFirstWrite, isSessionSeg bool) error {
	if !f.shouldFragment(isFirstWrite, isSessionSeg) || len(data) <= 1 {
		return writeFull(conn, data)
	}

	totalLen := len(data)
	maxFrags := f.MaxFragments
	if maxFrags <= 0 || maxFrags > 16 {
		maxFrags = 16
	}
	autoMin := int(math.Sqrt(float64(totalLen))) + 1

	var minLen, maxLen int
	switch {
	case f.MinLen <= 0 && f.MaxLen <= 0:
		minLen = autoMin
		maxLen = max(minLen, totalLen/2)
	case f.MinLen <= 0 && f.MaxLen > 0:
		minLen = min(autoMin, max(1, f.MaxLen/2))
		maxLen = f.MaxLen
	case f.MinLen > 0 && f.MaxLen <= 0:
		minLen = f.MinLen
		maxLen = max(minLen, totalLen/2)
	default:
		minLen = f.MinLen
		maxLen = max(minLen, f.MaxLen)
	}

	maxSleep := min(max(0, f.MaxSleepMs), 100)
	remaining := data
	for fragIdx := 0; len(remaining) > 0; fragIdx++ {
		var chunkLen int
		if fragIdx+1 >= maxFrags {
			chunkLen = len(remaining)
		} else {
			chunkLen = min(len(remaining), uniformRange(minLen, maxLen))
		}
		if err := writeFull(conn, remaining[:chunkLen]); err != nil {
			return err
		}
		remaining = remaining[chunkLen:]
		if len(remaining) > 0 && maxSleep > 0 {
			sleepMs := 1 + mrand.IntN(maxSleep)
			time.Sleep(time.Duration(sleepMs) * time.Millisecond)
		}
	}
	return nil
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func uniformRange(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	return lo + mrand.IntN(hi-lo+1)
}

// scaledPaddingLen returns a length in [0, maxLen] skewed towards smaller values.
func scaledPaddingLen(maxLen int) int {
	if maxLen <= 0 {
		return 0
	}
	if maxLen > maxPaddingLen {
		maxLen = maxPaddingLen
	}
	base := float64(mrand.IntN(maxLen + 1))
	u := mrand.Float64()
	n := int(math.Floor(base * u * math.Sqrt(u)))
	return min(max(0, n), maxLen)
}

func fillRandomPadding(dst []byte) {
	if len(dst) == 0 {
		return
	}
	_, _ = rand.Read(dst)
}

// fillSessionPadding writes suffix padding (padding 2) for session metadata
// segments into dst (which must have length >= maxEndLen) using the
// user-scoped ASCII or bit-entropy strategy, returning the populated slice.
func fillSessionPadding(dst []byte, username string, existingPayloadLen, maxEndLen int) []byte {
	if maxEndLen <= 0 || len(dst) == 0 {
		return nil
	}
	if maxEndLen > maxPaddingLen {
		maxEndLen = maxPaddingLen
	}
	if maxEndLen > len(dst) {
		maxEndLen = len(dst)
	}

	strategy := fixedInt(2, username+" "+singMieruVersion)
	if strategy == 0 {
		// Strategy 0: ASCII printable run embedded in random padding.
		minASCII := min(maxEndLen, 24+fixedInt(17, username+" asciiLen"))
		padLen := uniformRange(minASCII, maxEndLen)
		if padLen == 0 {
			return nil
		}
		out := dst[:padLen]
		fillRandomPadding(out)
		start := 0
		if padLen > minASCII {
			start = mrand.IntN(padLen - minASCII + 1)
		}
		for i := start; i < start+minASCII; i++ {
			out[i] = byte(0x20 + mrand.IntN(95))
		}
		return out
	}

	// Strategy 1: Bit-biased padding targeting minority bit probability ~0.325.
	padLen := uniformRange(1, maxEndLen)
	existingBytes := 64 + existingPayloadLen
	totalBits := (existingBytes + padLen) * 8
	targetMinority := int(math.Round(float64(totalBits) * 0.325))
	existingMinority := existingBytes * 4 // uniform ciphertext approx 50%
	needMinority := max(0, targetMinority-existingMinority)
	padBits := padLen * 8
	if needMinority > padBits {
		needMinority = padBits
	}

	majorityOne := fixedInt(2, username+" majorityBit") == 1
	out := dst[:padLen]
	if majorityOne {
		for i := range out {
			out[i] = 0xff
		}
	} else {
		clear(out)
	}
	// Flip needMinority distinct random bit positions.
	for flipped := 0; flipped < needMinority; {
		pos := mrand.IntN(padBits)
		byteIdx := pos >> 3
		bitMask := byte(1 << (pos & 7))
		if majorityOne {
			if out[byteIdx]&bitMask != 0 {
				out[byteIdx] &^= bitMask
				flipped++
			}
		} else {
			if out[byteIdx]&bitMask == 0 {
				out[byteIdx] |= bitMask
				flipped++
			}
		}
	}
	return out
}
