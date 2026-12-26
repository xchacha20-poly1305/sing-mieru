package mieru

import (
	"hash/fnv"
	"sync"
	"time"
)

const (
	replayShardCount    = 64
	replayMaxPerShard   = (1 << 22) / replayShardCount // 65,536 per shard (4,194,304 total per generation)
	replayRotatePeriod  = 3 * keyRefreshInterval * time.Second
	replaySignatureSize = 16
)

type replayShard struct {
	access       sync.Mutex
	current      map[uint64]struct{}
	previous     map[uint64]struct{}
	lastRotation time.Time
}

// replayCache is a sharded two-generation rotating set tracking 64-bit FNV-1a
// signatures of the first 16 bytes of authenticated wire headers.
type replayCache struct {
	shards [replayShardCount]replayShard
	nowFn  func() time.Time
}

func newReplayCache(timeFunc func() time.Time) *replayCache {
	if timeFunc == nil {
		timeFunc = time.Now
	}
	now := timeFunc()
	cache := &replayCache{nowFn: timeFunc}
	for i := range cache.shards {
		cache.shards[i] = replayShard{
			current:      make(map[uint64]struct{}, 64),
			previous:     make(map[uint64]struct{}),
			lastRotation: now,
		}
	}
	return cache
}

func replaySignature(block []byte) uint64 {
	if len(block) > replaySignatureSize {
		block = block[:replaySignatureSize]
	}
	h := fnv.New64a()
	_, _ = h.Write(block)
	return h.Sum64()
}

func (s *replayShard) maybeRotateLocked(now time.Time) {
	if elapsed := now.Sub(s.lastRotation); elapsed >= 2*replayRotatePeriod {
		s.previous = make(map[uint64]struct{})
		s.current = make(map[uint64]struct{}, 64)
		s.lastRotation = now
	} else if elapsed >= replayRotatePeriod {
		s.previous = s.current
		s.current = make(map[uint64]struct{}, 64)
		s.lastRotation = now
	}
}

// contains reports whether block's signature is already recorded without inserting it.
func (r *replayCache) contains(block []byte) bool {
	if len(block) == 0 {
		return false
	}
	sig := replaySignature(block)
	shard := &r.shards[sig&(replayShardCount-1)]

	shard.access.Lock()
	defer shard.access.Unlock()
	shard.maybeRotateLocked(r.nowFn())
	if _, loaded := shard.current[sig]; loaded {
		return true
	}
	_, loaded := shard.previous[sig]
	return loaded
}

// checkAndInsert records the block signature and returns true if it was
// already present in either the current or previous generation.
func (r *replayCache) checkAndInsert(block []byte) bool {
	if len(block) == 0 {
		return false
	}
	sig := replaySignature(block)
	shard := &r.shards[sig&(replayShardCount-1)]

	shard.access.Lock()
	defer shard.access.Unlock()

	now := r.nowFn()
	shard.maybeRotateLocked(now)

	if _, loaded := shard.current[sig]; loaded {
		return true
	}
	if _, loaded := shard.previous[sig]; loaded {
		return true
	}

	if len(shard.current) >= replayMaxPerShard {
		shard.previous = shard.current
		shard.current = make(map[uint64]struct{}, 64)
		shard.lastRotation = now
	}
	shard.current[sig] = struct{}{}
	return false
}

// validateTimestamp verifies that a metadata minute timestamp falls within
// [currentMin - 1, currentMin + 1].
func validateTimestamp(ts uint32, now time.Time) bool {
	currentMin := now.Unix() / 60
	diff := int64(ts) - currentMin
	return diff >= -1 && diff <= 1
}

func currentTimestampMinutes(now time.Time) uint32 {
	return uint32(now.Unix() / 60)
}
