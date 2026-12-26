package mieru

import (
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	keySize            = chacha20poly1305.KeySize
	nonceSize          = chacha20poly1305.NonceSizeX
	aeadOverhead       = chacha20poly1305.Overhead
	keyRefreshInterval = 120 // seconds (2 minutes)
	pbkdf2Iterations   = 64
	maxUsernameLen     = 64
	maxPasswordLen     = 64
	userHintPrefixLen  = 16
	userHintLen        = 4
)

var (
	ErrInvalidUsername = E.New("mieru: invalid username")
	ErrInvalidPassword = E.New("mieru: invalid password")
	ErrDecryptFailed   = E.New("mieru: decryption failed")
	ErrReplayDetected  = E.New("mieru: replay detected")
	ErrInvalidTime     = E.New("mieru: metadata timestamp out of window")
)

// HashPassword computes the 32-byte raw password digest:
// SHA-256(password || 0x00 || username).
func HashPassword(username, password string) [32]byte {
	hash := sha256.New()
	hash.Write([]byte(password))
	hash.Write([]byte{0x00})
	hash.Write([]byte(username))
	var out [32]byte
	hash.Sum(out[:0])
	return out
}

// ParseHashedPassword decodes a 64-character hexadecimal password hash.
func ParseHashedPassword(hexStr string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(hexStr)
	if err != nil || len(raw) != len(out) {
		return out, E.Cause(ErrInvalidPassword, "hashed password must be 64 hex characters")
	}
	copy(out[:], raw)
	return out, nil
}

func resolveHashedPassword(username, password, hashedHex string) ([32]byte, error) {
	if len(username) == 0 || len(username) > maxUsernameLen {
		return [32]byte{}, ErrInvalidUsername
	}
	if hashedHex != "" {
		return ParseHashedPassword(hashedHex)
	}
	if len(password) == 0 || len(password) > maxPasswordLen {
		return [32]byte{}, ErrInvalidPassword
	}
	return HashPassword(username, password), nil
}

// roundTimeWindow rounds a UTC timestamp to the nearest 2-minute multiple (half rounds up).
func roundTimeWindow(t time.Time) int64 {
	const intervalNs = int64(keyRefreshInterval) * int64(time.Second)
	const halfIntervalNs = intervalNs / 2
	return ((t.UnixNano() + halfIntervalNs) / intervalNs) * keyRefreshInterval
}

func candidateTimeWindows(t time.Time) [3]int64 {
	center := roundTimeWindow(t)
	return [3]int64{
		center - keyRefreshInterval,
		center,
		center + keyRefreshInterval,
	}
}

func timeSalt(roundedSec int64) [32]byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(roundedSec))
	return sha256.Sum256(buf[:])
}

func deriveKey(hashedPassword, salt [32]byte) ([32]byte, error) {
	raw, err := pbkdf2.Key(sha256.New, string(hashedPassword[:]), salt[:], pbkdf2Iterations, keySize)
	if err != nil {
		return [32]byte{}, err
	}
	var key [32]byte
	copy(key[:], raw)
	return key, nil
}

func computeUserHint(username string, noncePrefix []byte) [userHintLen]byte {
	hash := sha256.New()
	hash.Write([]byte(username))
	hash.Write(noncePrefix[:userHintPrefixLen])
	var digest [32]byte
	hash.Sum(digest[:0])
	var hint [userHintLen]byte
	copy(hint[:], digest[:userHintLen])
	return hint
}

func matchUserHint(username string, nonce []byte) bool {
	if len(nonce) < nonceSize {
		return false
	}
	hint := computeUserHint(username, nonce[:userHintPrefixLen])
	return nonce[20] == hint[0] &&
		nonce[21] == hint[1] &&
		nonce[22] == hint[2] &&
		nonce[23] == hint[3]
}

// keyCache caches PBKDF2-derived XChaCha20-Poly1305 AEAD instances for a user
// across the 3 active 2-minute windows.
type keyCache struct {
	access         sync.RWMutex
	hashedPassword [32]byte
	entries        [3]cachedKeyEntry
}

type cachedKeyEntry struct {
	window int64
	key    [32]byte
	aead   cipher.AEAD
	valid  bool
}

func newKeyCache(hashedPassword [32]byte) *keyCache {
	return &keyCache{hashedPassword: hashedPassword}
}

func (c *keyCache) get(window int64) ([32]byte, cipher.AEAD, error) {
	c.access.RLock()
	for i := range c.entries {
		if c.entries[i].valid && c.entries[i].window == window {
			key, aead := c.entries[i].key, c.entries[i].aead
			c.access.RUnlock()
			return key, aead, nil
		}
	}
	c.access.RUnlock()

	salt := timeSalt(window)
	key, err := deriveKey(c.hashedPassword, salt)
	if err != nil {
		return [32]byte{}, nil, err
	}
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return [32]byte{}, nil, err
	}

	c.access.Lock()
	defer c.access.Unlock()
	// Replace oldest window or empty slot.
	slot := 0
	for i := range c.entries {
		if !c.entries[i].valid || c.entries[i].window == window {
			slot = i
			break
		}
		if c.entries[i].window < c.entries[slot].window {
			slot = i
		}
	}
	c.entries[slot] = cachedKeyEntry{
		window: window,
		key:    key,
		aead:   aead,
		valid:  true,
	}
	return key, aead, nil
}

// streamCipher implements stateful per-direction XChaCha20-Poly1305 encryption
// with TCP implicit 192-bit big-endian nonce increments.
type streamCipher struct {
	aead         cipher.AEAD
	key          [32]byte
	nonce        [nonceSize]byte
	hasNonce     bool
	username     string
	noncePattern *effectiveNoncePattern
}

func newStreamCipher(key [32]byte, aead cipher.AEAD, username string, noncePattern *effectiveNoncePattern) (*streamCipher, error) {
	if aead == nil {
		var err error
		aead, err = chacha20poly1305.NewX(key[:])
		if err != nil {
			return nil, err
		}
	}
	return &streamCipher{
		aead:         aead,
		key:          key,
		username:     username,
		noncePattern: noncePattern,
	}, nil
}

func (c *streamCipher) cloneForReverse(noncePattern *effectiveNoncePattern) *streamCipher {
	return &streamCipher{
		aead:         c.aead,
		key:          c.key,
		username:     c.username,
		noncePattern: noncePattern,
	}
}

func (c *streamCipher) generateInitialNonce() error {
	if _, err := io.ReadFull(rand.Reader, c.nonce[:]); err != nil {
		return err
	}
	if c.noncePattern != nil {
		c.noncePattern.apply(c.nonce[:])
	}
	if c.username != "" {
		hint := computeUserHint(c.username, c.nonce[:userHintPrefixLen])
		copy(c.nonce[nonceSize-userHintLen:], hint[:])
	}
	return nil
}

func (c *streamCipher) seal(dst, plaintext []byte) ([]byte, error) {
	if !c.hasNonce {
		if err := c.generateInitialNonce(); err != nil {
			return nil, err
		}
		c.hasNonce = true
		dst = append(dst, c.nonce[:]...)
		return c.aead.Seal(dst, c.nonce[:], plaintext, nil), nil
	}
	incrementNonceBE(&c.nonce)
	return c.aead.Seal(dst, c.nonce[:], plaintext, nil), nil
}

func (c *streamCipher) open(dst, ciphertext []byte) ([]byte, error) {
	if !c.hasNonce {
		if len(ciphertext) < nonceSize+aeadOverhead {
			return nil, ErrDecryptFailed
		}
		var candidate [nonceSize]byte
		copy(candidate[:], ciphertext[:nonceSize])
		plain, err := c.aead.Open(dst, candidate[:], ciphertext[nonceSize:], nil)
		if err != nil {
			return nil, ErrDecryptFailed
		}
		c.nonce = candidate
		c.hasNonce = true
		return plain, nil
	}
	if len(ciphertext) < aeadOverhead {
		return nil, ErrDecryptFailed
	}
	incrementNonceBE(&c.nonce)
	plain, err := c.aead.Open(dst, c.nonce[:], ciphertext, nil)
	if err != nil {
		decrementNonceBE(&c.nonce)
		return nil, ErrDecryptFailed
	}
	return plain, nil
}

func incrementNonceBE(nonce *[nonceSize]byte) {
	for i := nonceSize - 1; i >= 0; i-- {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
}

func decrementNonceBE(nonce *[nonceSize]byte) {
	for i := nonceSize - 1; i >= 0; i-- {
		nonce[i]--
		if nonce[i] != 0xff {
			return
		}
	}
}
