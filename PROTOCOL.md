# Mieru TCP Transport Protocol Specification

This document specifies the **Mieru TCP underlay transport protocol** implemented by `sing-mieru`, wire-compatible with upstream `enfein/mieru` v3.

> **Scope**: This specification covers the **TCP underlay transport only** (including both SOCKS5 `CONNECT` stream proxying and `UDP ASSOCIATE` packet-over-stream framing carried inside TCP sessions). It intentionally **excludes** Mieru's UDP underlay transport (unreliable UDP datagrams, reliable retransmission, congestion control, UDP heartbeats, and UDP-specific padding/nonce behavior).

---

## 1. Layered Architecture

```
+----------------------------------------------------------------------+
|  Proxy Layer: Method-less SOCKS5 (CONNECT / UDP ASSOCIATE over TCP)  |
+----------------------------------------------------------------------+
|  Multiplexed Session Layer: Session lifecycle, fragmentation, RR     |
+----------------------------------------------------------------------+
|  Framing & Crypto: 32B Metadata + Padding + XChaCha20-Poly1305 + LE  |
+----------------------------------------------------------------------+
|  Underlay Transport: TCP (multi-port / port-range + TCPFragment)     |
+----------------------------------------------------------------------+
```

A single TCP underlay connection multiplexes multiple logical sessions, each carrying one proxied stream.

---

## 2. Cryptography and Key Derivation

### 2.1 Password Digest

User credentials consist of a `username` (1..64 bytes) and either a plaintext `password` (1..64 bytes) or a precomputed 64-character hex `hashedPassword`. The raw 32-byte password digest is:

```
hashedPassword = SHA-256(password || 0x00 || username)
```

### 2.2 Time-Window Key Derivation

Symmetric keys rotate on a **120-second (2-minute)** UTC window:

1. Round the current UTC timestamp (in nanoseconds) to the nearest 120-second multiple (half rounds up):
   ```
   roundedSec = ((unixNano + 60s) / 120s) * 120
   ```
2. Derive the 32-byte time salt:
   ```
   timeSalt = SHA-256(uint64_be(roundedSec))
   ```
3. Derive the 32-byte AEAD key via PBKDF2-HMAC-SHA256:
   ```
   key = PBKDF2-HMAC-SHA256(
       password   = hashedPassword,   // 32 raw bytes
       salt       = timeSalt,         // 32 bytes
       iterations = 64,
       keyLen     = 32
   )
   ```

To tolerate clock skew, 3 candidate windows `[T - 120s, T, T + 120s]` are maintained around the rounded window `T`. Clients encrypt with window `T`; servers try all 3 candidate windows during initial handshake authentication.

### 2.3 4-Byte User Hint

After generating the initial 24-byte random nonce (and applying any configured `NoncePattern` prefix shaping), the client overwrites the trailing 4 bytes with a user hint:

```
userHint = SHA-256(username || nonce[0:16])[0:4]
nonce[20:24] = userHint
```

Servers can hash `username || nonce[0:16]` to match `nonce[20:24]` and narrow candidate users before attempting AEAD decryption.

### 2.4 Stateful XChaCha20-Poly1305 and Implicit Nonces

Each direction of a TCP underlay (Client → Server and Server → Client) maintains an independent `XChaCha20-Poly1305` cipher state using the same derived 32-byte key, independent 24-byte nonces, and empty AAD:

- **First AEAD operation in a direction**:
  - Sender generates a 24-byte initial nonce (client includes `userHint`; server does not).
  - Wire bytes: `nonce[24] || AEAD_Seal(key, nonce, plaintext, aad="")` (`len(plaintext) + 40` bytes).
  - Receiver reads the leading 24 bytes as the initial nonce and runs `AEAD_Open`.
- **Subsequent AEAD operations**:
  - **No nonce is sent on the wire.**
  - Before each `Seal` / `Open`, the internal 24-byte nonce is incremented by `+1` as an unsigned 192-bit big-endian integer (wrapping on overflow).
  - Wire bytes: `AEAD_Seal(key, nonce, plaintext, aad="")` (`len(plaintext) + 16` bytes).
  - If `Open` fails on a subsequent block, the receiver decrements the nonce by `-1` to revert the state.

> **Important**: Each segment encrypts its **metadata block** once (advancing the nonce once). If `payloadLen > 0`, the **payload block** is encrypted separately (advancing the nonce a second time). When `payloadLen == 0`, **both payload bytes and the 16-byte payload Poly1305 tag are omitted**, and the nonce advances only once for the segment.

---

## 3. TCP Wire Framing and 32-Byte Metadata Layout

### 3.1 Segment Wire Format

TCP underlay transport **never** uses `padding 0`. Every segment on the wire has the following layout:

```
+----------------------------+----------------+----------------------------+----------------+
|    Metadata Ciphertext     |   Padding 1    |     Payload Ciphertext     |   Padding 2    |
|  First: 24 + 32 + 16 = 72B |  prefixLen B   |  payloadLen == 0: 0B       |  suffixLen B   |
|  Next:  32 + 16 = 48B      | (0 for Session)|  payloadLen > 0:           | (random/shaped)|
|                            | (random bytes) |  payloadLen + 16B (w/ tag) |                |
+----------------------------+----------------+----------------------------+----------------+
```

- **Metadata Ciphertext**: AEAD ciphertext over the fixed 32-byte metadata block (72 bytes for the first segment in a direction, 48 bytes thereafter).
- **Padding 1 (Middle Padding)**: `prefixLen` unencrypted random bytes. Present only on Data/ACK segments; always 0 bytes on Session control segments.
- **Payload Ciphertext**:
  - Omitted (0 bytes, no nonce increment) when `payloadLen == 0`.
  - For normal segments with `payloadLen > 0`: `payloadLen` ciphertext bytes + 16-byte Poly1305 tag.
  - For Low Entropy segments with `payloadLen > 0`: `payloadLen` low-entropy-encoded ciphertext body bytes + unencoded 16-byte Poly1305 tag (see Section 4).
- **Padding 2 (End Padding)**: `suffixLen` unencrypted trailing padding bytes.

### 3.2 Protocol Types (Metadata Byte 0)

| Value | Name | Direction | Category |
|---:|---|---|---|
| `0` | `closeConnRequest` | Bidirectional | Underlay close request (reserved) |
| `1` | `closeConnResponse` | Bidirectional | Underlay close response (reserved) |
| `2` | `openSessionRequest` | Client → Server | Session control |
| `3` | `openSessionResponse` | Server → Client | Session control |
| `4` | `closeSessionRequest` | Bidirectional | Session control |
| `5` | `closeSessionResponse` | Bidirectional | Session control |
| `6` | `dataClientToServer` | Client → Server | Normal data |
| `7` | `dataServerToClient` | Server → Client | Normal data |
| `8` | `ackClientToServer` | Client → Server | ACK (ignored on TCP) |
| `9` | `ackServerToClient` | Server → Client | ACK (ignored on TCP) |
| `10` | `dataClientToServerLowEntropy` | Client → Server | Low Entropy data |
| `11` | `dataServerToClientLowEntropy` | Server → Client | Low Entropy data |

### 3.3 32-Byte Metadata Formats (Big-Endian)

All reserved bytes are zero-filled on marshal. `sessionID` MUST be non-zero. `timestamp` is `uint32(unixSeconds / 60)` (UTC minutes since Unix epoch).

#### A. Session Control Metadata (Types `2..5`)

| Offset | Size | Type | Field | Description |
|---|---:|---|---|---|
| `0` | 1 | `uint8` | `protocol` | `2..5` |
| `1` | 1 | `uint8` | reserved | `0` |
| `2..5` | 4 | `uint32_be` | `timestamp` | UTC timestamp in minutes |
| `6..9` | 4 | `uint32_be` | `sessionID` | Non-zero session identifier |
| `10..13` | 4 | `uint32_be` | `seq` | Per-session sequence number |
| `14` | 1 | `uint8` | `statusCode` | `0 = OK`, `1 = QuotaExhausted` |
| `15..16` | 2 | `uint16_be` | `payloadLen` | Payload length, max **1024** bytes |
| `17` | 1 | `uint8` | `suffixLen` | `Padding 2` length (`0..255`) |
| `18..31` | 14 | — | reserved | `0` |

#### B. Data / ACK Metadata (Types `6..9`)

| Offset | Size | Type | Field | Description |
|---|---:|---|---|---|
| `0` | 1 | `uint8` | `protocol` | `6..9` |
| `1` | 1 | `uint8` | reserved | `0` |
| `2..5` | 4 | `uint32_be` | `timestamp` | UTC timestamp in minutes |
| `6..9` | 4 | `uint32_be` | `sessionID` | Non-zero session identifier |
| `10..13` | 4 | `uint32_be` | `seq` | Per-session send sequence number |
| `14..17` | 4 | `uint32_be` | `unAckSeq` | Acknowledged sequence (`0` on TCP) |
| `18..19` | 2 | `uint16_be` | `windowSize` | Receive window (`0` on TCP) |
| `20` | 1 | `uint8` | `fragment` | Remaining fragment countdown (`0` on final fragment, max `255`) |
| `21` | 1 | `uint8` | `prefixLen` | `Padding 1` length (`0..255`) |
| `22..23` | 2 | `uint16_be` | `payloadLen` | Payload length, max **32768** bytes |
| `24` | 1 | `uint8` | `suffixLen` | `Padding 2` length (`0..255`) |
| `25..31` | 7 | — | reserved | `0` |

#### C. Low Entropy Data Metadata (Types `10..11`)

Bytes `0` and `2..24` follow Data metadata, with bytes `1` and `25..31` defined as:

| Offset | Size | Type | Field | Description |
|---|---:|---|---|---|
| `0` | 1 | `uint8` | `protocol` | `10` (C→S) or `11` (S→C) |
| `1` | 1 | `uint8` | `lowEntropyMode` | `1=32`, `2=40`, `3=48`, `4=56` |
| `22..23` | 2 | `uint16_be` | `payloadLen` | **Encoded** ciphertext body length (multiple of 8, excluding 16B tag) |
| `25..28` | 4 | `uint32_be` | `lowEntropyMask` | 32-bit half-mask (popcount must match mode) |
| `29..30` | 2 | `uint16_be` | `extractedPayloadLen` | **Original** ciphertext body length before encoding |
| `31` | 1 | `uint8` | `lowEntropyRotation` | Per-chunk mask rotation code |

---

## 4. Low Entropy Extension

Low Entropy reduces the Shannon entropy of encrypted payloads by interleaving uniform `0` or `1` padding bits into each 64-bit chunk of ciphertext.

### 4.1 Modes and Limits

| Value | Name | Source Bytes per 64-bit Chunk (`C`) | 32-bit Half-Mask `popcount` | Max Plaintext Fragment |
|---:|---|---:|---:|---:|
| `0` | `LOW_ENTROPY_MODE_OFF` | — | — | 32768 |
| `1` | `LOW_ENTROPY_MODE_32` | 4 bytes (32 bits) | 16 | **32764** (keeps encoded len `<= 65528 <= 65535`) |
| `2` | `LOW_ENTROPY_MODE_40` | 5 bytes (40 bits) | 20 | 32768 |
| `3` | `LOW_ENTROPY_MODE_48` | 6 bytes (48 bits) | 24 | 32768 |
| `4` | `LOW_ENTROPY_MODE_56` | 7 bytes (56 bits) | 28 | 32768 |

For `extractedPayloadLen > 0`:
```
chunks     = ceil(extractedPayloadLen / C)
payloadLen = chunks * 8
```

### 4.2 64-Bit Mask Construction and Per-Chunk Rotation

1. The initial 64-bit mask duplicates the 32-bit half-mask in both halves:
   ```
   initialMask = (uint64(halfMask) << 32) | uint64(halfMask)
   ```
2. `rotation` byte encoding (high and low nibbles MUST NOT both be non-zero):
   - `0`: no rotation.
   - `1..15` (low nibble `R`, high nibble `0`): for chunk `k`, rotate `initialMask` **right** by `(k * R) mod 64` bits.
   - `16 * L` (high nibble `L ∈ [1..15]`, low nibble `0`): for chunk `k`, rotate `initialMask` **left** by `(k * L) mod 64` bits.

### 4.3 Encoding and Decoding Algorithm

Low Entropy applies **only to the AEAD ciphertext body** (`aeadCiphertext[:N]`). The trailing 16-byte Poly1305 tag is appended **unencoded**:

```
Wire Payload Ciphertext = LowEntropyEncode(aeadCiphertext[:N]) || aeadCiphertext[N:N+16]
```

For each chunk `k` with `s = min(C, N - k*C)` source bytes:
1. Right-align the `s` source bytes into a big-endian `uint64` `source` (data in the low `8*s` bits, upper bits zero).
2. Compute `chunkMask = rotateChunkMask(initialMask, rotation, k)`.
3. Using **LSB-first `PDEP64`** (depositing consecutive bits of `x` from bit 0 into the `1`-bit positions of `chunkMask` from LSB to MSB):
   - `dataMask = PDEP64((1 << (8*s)) - 1, chunkMask)`
   - `paddingMask = ^dataMask`
   - `chunk = PDEP64(source, chunkMask)`; if host `paddingBit == 1`, set `chunk |= paddingMask`.
4. Emit `chunk` as 8 big-endian bytes.

The receiver MUST strictly validate every Low Entropy segment:
1. Verify `lowEntropyMode ∈ {1..4}`, valid `rotation`, `popcount(halfMask)` matches mode, `extractedPayloadLen <= 32768`, `payloadLen % 8 == 0`, and `payloadLen == expectedLen`.
2. On chunk `0`, check `chunk & paddingMask`: it MUST be either `0` (inferring `paddingBit = 0`) or `paddingMask` (inferring `paddingBit = 1`); mixed padding bits are rejected.
3. On every subsequent chunk, `chunk & paddingMask` MUST match the inferred `paddingBit` (`0` or `paddingMask`); any mismatch is rejected.
4. Extract source bits with **LSB-first `PEXT64(chunk, chunkMask)`**, take the low `s` big-endian bytes, concatenate the unencoded 16-byte tag, and pass to AEAD decryption.

### 4.4 Server Per-Session Adaptive Activation

If a server does not explicitly configure Low Entropy, receiving a client Low Entropy Data segment (type `10`) on a session activates Low Entropy (type `11`) for server-to-client data on that session using the client's `lowEntropyMode` and `lowEntropyRotation`.

---

## 5. Session Lifecycle and Multiplexing

### 5.1 Opening and Closing Sessions

- Clients assign a unique non-zero 32-bit random `sessionID` per logical session. Sequence numbers start at `0` independently in each direction.
- **Open handshake**:
  - Client sends `openSessionRequest` (type `2`). When Low Entropy is disabled, the client may piggyback up to 1024 bytes of initial stream data (e.g., the SOCKS5 request) in `openSessionRequest`; when Low Entropy is enabled, `openSessionRequest` carries no payload and data is sent in subsequent Low Entropy Data segments.
  - Server replies with `openSessionResponse` (type `3`, `statusCode = 0`).
- **Close handshake (no half-close)**:
  - Mieru logical sessions **do not support TCP-style half-close (`CloseWrite`)**.
  - Either peer initiates teardown by sending `closeSessionRequest` (type `4`); the peer responds with `closeSessionResponse` (type `5`) and terminates the session.
  - `statusCode = 1` indicates `QuotaExhausted`.

### 5.2 Fragmentation

Writes larger than the per-segment maximum (32768 bytes normally, 32764 bytes in Low Entropy Mode 32) are split into consecutive Data segments with `fragment` counting down from `min(remaining - 1, 255)` to `0`.

### 5.3 Client Multiplexing and Underlay Pooling

`MultiplexingLevel` sets the multiplexing factor `F`:

| Level | Factor `F` | Behavior |
|---|---:|---|
| `MULTIPLEXING_OFF` | `0` | Dedicated TCP underlay per session |
| `MULTIPLEXING_DEFAULT` / `MULTIPLEXING_LOW` | `1` | Low reuse |
| `MULTIPLEXING_MIDDLE` | `2` | Moderate reuse |
| `MULTIPLEXING_HIGH` | `3` | High reuse |

When multiple ports or port ranges are configured, new TCP underlays select an endpoint at random from the expanded endpoint list. Underlays retire from accepting new sessions once they exceed volume or idle limits and close once existing sessions drain. Servers configured with `TCPIdleTimeout` (minimum 60s) close an underlay if it is idle in both directions for that duration.

---

## 6. Logical Proxy Layer (Method-less SOCKS5)

Inside each Mieru logical session, the proxy handshake reuses **RFC 1928 SOCKS5** request/response framing but **omits method negotiation (`VER/NMETHODS/METHODS` and `VER/METHOD`)**, because user authentication is already performed by the outer Mieru encrypted transport.

Byte `0` of the logical session stream is directly the SOCKS5 Request `VER` (`0x05`):

```
Client -> Server:  0x05 | CMD | 0x00 | ATYP | DST.ADDR | DST.PORT
Server -> Client:  0x05 | REP | 0x00 | ATYP | BND.ADDR | BND.PORT
```

Two handshake modes are supported:
- **Standard (1-RTT)**: Client sends the SOCKS5 Request and waits for the SOCKS5 Response (`REP == 0x00`) before sending application data.
- **Pipelined (0-RTT)**: Client sends initial application data immediately after the SOCKS5 Request without waiting for the SOCKS5 Response; the client still consumes and validates the SOCKS5 Response before reading application data.

### 6.1 TCP Proxying (`CMD = 0x01 CONNECT`)

Once the SOCKS5 handshake completes, the logical session carries raw full-duplex bytes to and from the target TCP endpoint.

### 6.2 UDP Proxying Over TCP (`CMD = 0x03 UDP ASSOCIATE`)

For UDP traffic tunneled over a TCP session, the client sends `CMD = 0x03` (`UDP ASSOCIATE`). After the SOCKS5 handshake, each UDP datagram is framed inside the stream as:

```
+------+----------------+------+------+------+------+----------+----------+----------+------+
| 0x00 | uint16_be(Len) | 0x00 | 0x00 | 0x00 | ATYP |   ADDR   |   PORT   |   DATA   | 0xff |
+------+----------------+------+------+------+------+----------+----------+----------+------+
|<--- 3-byte header --->|<------------- SOCKS5 UDP packet (Len bytes) -------------->| 1B   |
```

- Start delimiter is `0x00`; end delimiter is `0xff`.
- `Len` is the byte length of the inner SOCKS5 UDP packet (excluding the 3-byte header and 1-byte trailer), valid range `[7, 65535]`.
- Inner `RSV` MUST be `0x00 0x00` and `FRAG` MUST be `0x00` (fragmentation unsupported).
- `ATYP` supports IPv4 (`0x01`), FQDN (`0x03`), and IPv6 (`0x04`).
- Zero-length `DATA` datagrams are valid and preserved.

---

## 7. Traffic Shaping (`TrafficPattern`)

### 7.1 Proto3 Wire Format and Base64 Encoding

`TrafficPattern` is serialized using proto3 and encoded with standard RFC 4648 Base64 (with `=` padding). All fields are proto3 `optional`, distinguishing unset from explicit `0`/`false`.

Relevant fields (excluding UDP-only fields):
- `seed` (`int32`, field 1) and `unlockAll` (`bool`, field 2)
- `tcpFragment` (field 3): `enable`, `maxSleepMs` (`0..100`), `target` (`0=SESSION`, `1=FIRST_WRITE`), `minLen` (`0..1024`), `maxLen` (`0..1024`), `maxFragments` (`0` or `2..16`)
- `nonce` (field 4): `type` (`0=RANDOM`, `1=PRINTABLE`, `2=PRINTABLE_SUBSET`, `3=FIXED`), `minLen` (`0..12`), `maxLen` (`0..12`), `customHexStrings` (each decoded prefix `<= 12` bytes)
- `padding` (field 5): `maxMiddlePaddingLen` (`0..255`), `maxEndPaddingLen` (`0..255`)
- `lowEntropy` (field 6): `mode` (`0..4`), `maskRotation` (valid rotation code)

### 7.2 Deterministic Implicit Generation

When a `TrafficPattern` is supplied, unset fields are deterministically derived from `seed` and `unlockAll`:

```
fixedInt(n, hint) = (uint32_be(SHA-256(hint)[0:4]) & 0x7fffffff) % n
```

- If `seed` is unset, a host-derived default seed is computed.
- With `unlockAll == false`, conservative defaults keep `tcpFragment` and `lowEntropy` disabled, select `nonce.type` from `{PRINTABLE, PRINTABLE_SUBSET}`, `nonce.minLen ∈ [6, 12]`, and `maxEndPaddingLen = 255`.
- With `unlockAll == true`, unset fields are deterministically populated across their full allowed ranges using `seed + ":" + fieldPath` hints (`nonce.type` never implicitly selects `FIXED`).

### 7.3 Shaping Mechanics

- **TCPFragment**: When a write matches `target` (`SESSION` for session control segments, `FIRST_WRITE` for the first write on a TCP underlay) and length `> 1`, the write is split into at most `maxFragments` (default 16) chunks sized in `[minLen, maxLen]` (automatic lower bound `floor(sqrt(totalLen)) + 1` when `0`), sleeping uniformly in `[1, maxSleepMs]` ms between chunks when `maxSleepMs > 0`.
- **NoncePattern**: Shapes the first `L ∈ [minLen, maxLen]` (capped at 12) bytes of the initial 24-byte nonce:
  - `PRINTABLE`: maps bytes into printable ASCII (`0x20..0x7E`).
  - `PRINTABLE_SUBSET`: indexes the 64-char table `WKYu29q87rl6ifoVgGGyiAN7JwYx8sgTSAebhHsySEeTfZKzWDOzhX6D1xneQlx0` by low 6 bits.
  - `FIXED`: overwrites prefix with a randomly chosen entry from `customHexStrings` (behaves as `RANDOM` if empty).
- **PaddingPattern**:
  - Data segments sample `Padding 1` and `Padding 2` lengths from the small-skewed distribution `floor(rand(0..max) * u * sqrt(u))` filled with random bytes.
  - Session control segments select per-user `Padding 2` strategy 0 (embedding `24..40` printable ASCII bytes inside random padding) or strategy 1 (bit-biased padding targeting a ~`0.325` minority bit ratio across the segment).

---

## 8. Initial Handshake Validation and Security

Upon receiving the initial 72-byte encrypted metadata block on a new TCP connection, after AEAD decryption succeeds, the server MUST verify:

- Protocol type is `openSessionRequest` (`2`).
- Metadata `timestamp` is within `[currentMinute - 1, currentMinute + 1]` (±1 minute).
- The initial header has not been replayed within the valid key window (`3 × 120s`).

When authentication fails, the timestamp is out of window, the first segment is not `openSessionRequest`, or a replay is detected, the server MUST NOT send a protocol error response and instead silently drains incoming bytes before closing the connection.
