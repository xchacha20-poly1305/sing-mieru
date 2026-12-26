package mieru

import (
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	metadataSize         = 32
	maxSessionPayloadLen = 1024
	maxTCPFragmentLen    = 32768
	maxLowEntropy32Len   = 32764
	maxPaddingLen        = 255
	recvQueueCapacity    = 4096
	sendQueueCapacity    = 1024
)

// Protocol types (metadata byte 0).
const (
	protoCloseConnRequest         uint8 = 0
	protoCloseConnResponse        uint8 = 1
	protoOpenSessionRequest       uint8 = 2
	protoOpenSessionResponse      uint8 = 3
	protoCloseSessionRequest      uint8 = 4
	protoCloseSessionResponse     uint8 = 5
	protoDataClientToServer       uint8 = 6
	protoDataServerToClient       uint8 = 7
	protoAckClientToServer        uint8 = 8
	protoAckServerToClient        uint8 = 9
	protoDataClientToServerLowEnt uint8 = 10
	protoDataServerToClientLowEnt uint8 = 11
)

// Session status codes (session metadata byte 14).
const (
	statusOK             uint8 = 0
	statusQuotaExhausted uint8 = 1
)

var (
	ErrInvalidMetadata = E.New("mieru: invalid metadata")
	ErrQuotaExhausted  = E.New("mieru: user quota exhausted")
)

func isSessionProtocol(proto uint8) bool {
	return proto >= protoOpenSessionRequest && proto <= protoCloseSessionResponse
}

func isDataProtocol(proto uint8) bool {
	return proto == protoDataClientToServer ||
		proto == protoDataServerToClient ||
		proto == protoDataClientToServerLowEnt ||
		proto == protoDataServerToClientLowEnt
}

func isAckProtocol(proto uint8) bool {
	return proto == protoAckClientToServer || proto == protoAckServerToClient
}

func isLowEntropyProtocol(proto uint8) bool {
	return proto == protoDataClientToServerLowEnt || proto == protoDataServerToClientLowEnt
}

// segmentMeta represents the decoded 32-byte metadata block for both session
// control segments and data/ACK (normal or low-entropy) segments.
type segmentMeta struct {
	protocol            uint8
	lowEntropyMode      LowEntropyMode
	timestamp           uint32
	sessionID           uint32
	seq                 uint32
	unAckSeq            uint32
	windowSize          uint16
	fragment            uint8
	statusCode          uint8
	prefixLen           uint8
	payloadLen          uint16
	suffixLen           uint8
	lowEntropyMask      uint32
	extractedPayloadLen uint16
	lowEntropyRotation  uint8
}

func (m *segmentMeta) marshal(dst []byte) error {
	if len(dst) < metadataSize {
		return E.Cause(ErrInvalidMetadata, "destination buffer too small")
	}
	clear(dst[:metadataSize])
	if m.sessionID == 0 {
		return E.Cause(ErrInvalidMetadata, "session ID must be non-zero")
	}

	switch {
	case isSessionProtocol(m.protocol):
		if m.payloadLen > maxSessionPayloadLen {
			return E.Cause(ErrInvalidMetadata, "session payload length exceeds 1024")
		}
		dst[0] = m.protocol
		binary.BigEndian.PutUint32(dst[2:6], m.timestamp)
		binary.BigEndian.PutUint32(dst[6:10], m.sessionID)
		binary.BigEndian.PutUint32(dst[10:14], m.seq)
		dst[14] = m.statusCode
		binary.BigEndian.PutUint16(dst[15:17], m.payloadLen)
		dst[17] = m.suffixLen
		return nil

	case isDataProtocol(m.protocol) || isAckProtocol(m.protocol):
		dst[0] = m.protocol
		binary.BigEndian.PutUint32(dst[2:6], m.timestamp)
		binary.BigEndian.PutUint32(dst[6:10], m.sessionID)
		binary.BigEndian.PutUint32(dst[10:14], m.seq)
		binary.BigEndian.PutUint32(dst[14:18], m.unAckSeq)
		binary.BigEndian.PutUint16(dst[18:20], m.windowSize)
		dst[20] = m.fragment
		dst[21] = m.prefixLen
		binary.BigEndian.PutUint16(dst[22:24], m.payloadLen)
		dst[24] = m.suffixLen

		if isLowEntropyProtocol(m.protocol) {
			if err := validateLowEntropyMeta(m.lowEntropyMode, m.lowEntropyMask, m.lowEntropyRotation, int(m.payloadLen), int(m.extractedPayloadLen)); err != nil {
				return err
			}
			dst[1] = uint8(m.lowEntropyMode)
			binary.BigEndian.PutUint32(dst[25:29], m.lowEntropyMask)
			binary.BigEndian.PutUint16(dst[29:31], m.extractedPayloadLen)
			dst[31] = m.lowEntropyRotation
		} else if m.payloadLen > maxTCPFragmentLen {
			return E.Cause(ErrInvalidMetadata, "data payload length exceeds 32768")
		}
		return nil

	default:
		return E.Cause(ErrInvalidMetadata, "unsupported protocol type ", m.protocol)
	}
}

func unmarshalSegmentMeta(src []byte) (segmentMeta, error) {
	if len(src) != metadataSize {
		return segmentMeta{}, E.Cause(ErrInvalidMetadata, "invalid metadata length")
	}
	var m segmentMeta
	m.protocol = src[0]

	switch {
	case isSessionProtocol(m.protocol):
		m.timestamp = binary.BigEndian.Uint32(src[2:6])
		m.sessionID = binary.BigEndian.Uint32(src[6:10])
		m.seq = binary.BigEndian.Uint32(src[10:14])
		m.statusCode = src[14]
		m.payloadLen = binary.BigEndian.Uint16(src[15:17])
		m.suffixLen = src[17]
		if m.sessionID == 0 {
			return segmentMeta{}, E.Cause(ErrInvalidMetadata, "session ID is zero")
		}
		if m.payloadLen > maxSessionPayloadLen {
			return segmentMeta{}, E.Cause(ErrInvalidMetadata, "session payload length exceeds 1024")
		}
		return m, nil

	case isDataProtocol(m.protocol) || isAckProtocol(m.protocol):
		m.timestamp = binary.BigEndian.Uint32(src[2:6])
		m.sessionID = binary.BigEndian.Uint32(src[6:10])
		m.seq = binary.BigEndian.Uint32(src[10:14])
		m.unAckSeq = binary.BigEndian.Uint32(src[14:18])
		m.windowSize = binary.BigEndian.Uint16(src[18:20])
		m.fragment = src[20]
		m.prefixLen = src[21]
		m.payloadLen = binary.BigEndian.Uint16(src[22:24])
		m.suffixLen = src[24]
		if m.sessionID == 0 {
			return segmentMeta{}, E.Cause(ErrInvalidMetadata, "session ID is zero")
		}
		if isLowEntropyProtocol(m.protocol) {
			m.lowEntropyMode = LowEntropyMode(src[1])
			m.lowEntropyMask = binary.BigEndian.Uint32(src[25:29])
			m.extractedPayloadLen = binary.BigEndian.Uint16(src[29:31])
			m.lowEntropyRotation = src[31]
			if err := validateLowEntropyMeta(m.lowEntropyMode, m.lowEntropyMask, m.lowEntropyRotation, int(m.payloadLen), int(m.extractedPayloadLen)); err != nil {
				return segmentMeta{}, err
			}
		} else if m.payloadLen > maxTCPFragmentLen {
			return segmentMeta{}, E.Cause(ErrInvalidMetadata, "data payload length exceeds 32768")
		}
		return m, nil

	default:
		return segmentMeta{}, E.Cause(ErrInvalidMetadata, "unsupported protocol type ", m.protocol)
	}
}
