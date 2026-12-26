package mieru

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHashPasswordAndParse(t *testing.T) {
	got := HashPassword("alice", "secret123")
	want := sha256.Sum256([]byte("secret123\x00alice"))
	require.Equal(t, want, got)

	hexStr := hex.EncodeToString(got[:])
	parsed, err := ParseHashedPassword(hexStr)
	require.NoError(t, err)
	require.Equal(t, got, parsed)

	_, err = ParseHashedPassword("deadbeef")
	require.Error(t, err)
}

func TestTimeWindowRounding(t *testing.T) {
	cases := []struct {
		sec  int64
		want int64
	}{
		{0, 0},
		{59, 0},
		{60, 120}, // half rounds up
		{120, 120},
		{179, 120},
		{180, 240},
		{1700000039, ((1700000039 + 60) / 120) * 120},
		{1700000040, ((1700000040 + 60) / 120) * 120},
	}

	for _, tc := range cases {
		got := roundTimeWindow(time.Unix(tc.sec, 0).UTC())
		require.Equal(t, tc.want, got, "roundTimeWindow(%d)", tc.sec)
	}

	windows := candidateTimeWindows(time.Unix(240, 0).UTC())
	require.Equal(t, [3]int64{120, 240, 360}, windows)
}

func TestStreamCipherImplicitNonceAndCarry(t *testing.T) {
	hashed := HashPassword("bob", "pw")
	salt := timeSalt(1200)
	key, err := deriveKey(hashed, salt)
	require.NoError(t, err)

	sender, err := newStreamCipher(key, nil, "bob", nil)
	require.NoError(t, err)
	receiver := sender.cloneForReverse(nil)

	// First message carries 24-byte nonce with user hint in last 4 bytes.
	ct1, err := sender.seal(nil, []byte("first-message"))
	require.NoError(t, err)
	require.Len(t, ct1, nonceSize+len("first-message")+aeadOverhead)
	require.True(t, matchUserHint("bob", ct1[:nonceSize]))
	require.False(t, matchUserHint("alice", ct1[:nonceSize]))

	pt1, err := receiver.open(nil, ct1)
	require.NoError(t, err)
	require.Equal(t, "first-message", string(pt1))

	// Test 192-bit big-endian carry across multiple bytes.
	var carryNonce [nonceSize]byte
	for i := range carryNonce {
		carryNonce[i] = 0xff
	}
	carryNonce[0] = 0x12
	sender.nonce = carryNonce
	receiver.nonce = carryNonce

	ct2, err := sender.seal(nil, []byte("carry-msg"))
	require.NoError(t, err)
	require.Equal(t, byte(0x13), sender.nonce[0])
	for i := 1; i < nonceSize; i++ {
		require.Equal(t, byte(0x00), sender.nonce[i], "byte %d", i)
	}

	// Corrupt ciphertext: open must fail and revert receiver nonce so subsequent valid open succeeds.
	bad := append([]byte(nil), ct2...)
	bad[0] ^= 0xff
	_, err = receiver.open(nil, bad)
	require.Error(t, err)
	require.Equal(t, carryNonce, receiver.nonce)

	pt2, err := receiver.open(nil, ct2)
	require.NoError(t, err)
	require.Equal(t, "carry-msg", string(pt2))
}

func TestReplayCacheAndTimestamp(t *testing.T) {
	now := time.Unix(1700000000, 0)
	rc := newReplayCache(func() time.Time { return now })

	block := bytes.Repeat([]byte{0xab}, 24)
	require.False(t, rc.checkAndInsert(block), "first insert should not be replay")
	require.True(t, rc.checkAndInsert(block), "second insert should be detected as replay")

	// Advance 1 rotation period: still detected in previous generation.
	now = now.Add(replayRotatePeriod)
	require.True(t, rc.checkAndInsert(block), "block should remain in previous generation after 1 rotation")

	// Advance another rotation period: previous generation evicted.
	now = now.Add(replayRotatePeriod)
	require.False(t, rc.checkAndInsert(block), "block should expire after 2 rotations")

	curMin := currentTimestampMinutes(now)
	require.True(t, validateTimestamp(curMin-1, now))
	require.True(t, validateTimestamp(curMin, now))
	require.True(t, validateTimestamp(curMin+1, now))
	require.False(t, validateTimestamp(curMin-2, now))
	require.False(t, validateTimestamp(curMin+2, now))
}

func TestMetadataRoundTrip(t *testing.T) {
	var raw [metadataSize]byte

	sm := segmentMeta{
		protocol:   protoOpenSessionRequest,
		timestamp:  28333333,
		sessionID:  0xdeadbeef,
		seq:        42,
		statusCode: statusQuotaExhausted,
		payloadLen: 512,
		suffixLen:  77,
	}
	require.NoError(t, sm.marshal(raw[:]))
	gotSM, err := unmarshalSegmentMeta(raw[:])
	require.NoError(t, err)
	require.Equal(t, sm, gotSM)

	dm := segmentMeta{
		protocol:            protoDataClientToServerLowEnt,
		lowEntropyMode:      LowEntropyMode40,
		timestamp:           28333334,
		sessionID:           0x12345678,
		seq:                 99,
		unAckSeq:            10,
		windowSize:          4096,
		fragment:            3,
		prefixLen:           12,
		payloadLen:          16, // ceil(9/5)*8
		suffixLen:           34,
		lowEntropyMask:      0x000fffff, // 20 ones
		extractedPayloadLen: 9,
		lowEntropyRotation:  uint8(LowEntropyRotateLeft(7)),
	}
	require.NoError(t, dm.marshal(raw[:]))
	gotDM, err := unmarshalSegmentMeta(raw[:])
	require.NoError(t, err)
	require.Equal(t, dm, gotDM)
}
