package mieru

import (
	"encoding/base64"
	"math"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"

	"github.com/xchacha20-poly1305/sing-mieru/internal/proto/appctl"
	"google.golang.org/protobuf/proto"
)

const (
	maxTrafficPatternBytes = 64 * 1024
	maxCustomHexStrings    = 256
)

// EncodeTrafficPatternBase64 serializes TrafficPattern into raw proto3 wire
// format and encodes it with standard Base64 (RFC 4648 with '=' padding).
func EncodeTrafficPatternBase64(p *TrafficPattern) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	raw, err := proto.Marshal(toProtoTrafficPattern(p))
	if err != nil {
		return "", E.Cause(ErrInvalidTrafficPattern, "proto marshal: ", err)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// ParseTrafficPatternBase64 decodes a standard Base64 proto3 wire TrafficPattern
// string (such as the output of `mieru export traffic-pattern`).
func ParseTrafficPatternBase64(encoded string) (*TrafficPattern, error) {
	if len(encoded) > maxTrafficPatternBytes*2 {
		return nil, E.Cause(ErrInvalidTrafficPattern, "encoded traffic pattern too large")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, E.Cause(ErrInvalidTrafficPattern, "base64 decode: ", err)
	}
	if len(raw) > maxTrafficPatternBytes {
		return nil, E.Cause(ErrInvalidTrafficPattern, "traffic pattern wire payload too large")
	}
	var pb appctl.TrafficPattern
	if err := proto.Unmarshal(raw, &pb); err != nil {
		return nil, E.Cause(ErrInvalidTrafficPattern, "proto unmarshal: ", err)
	}
	p, err := fromProtoTrafficPattern(&pb)
	if err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func toProtoTrafficPattern(p *TrafficPattern) *appctl.TrafficPattern {
	if p == nil {
		return &appctl.TrafficPattern{}
	}
	out := &appctl.TrafficPattern{}
	if p.Seed != nil {
		out.Seed = new(*p.Seed)
	}
	if p.UnlockAll != nil {
		out.UnlockAll = new(*p.UnlockAll)
	}
	if p.TCPFragment != nil {
		tf := &appctl.TCPFragment{}
		if p.TCPFragment.Enable != nil {
			tf.Enable = new(*p.TCPFragment.Enable)
		}
		if p.TCPFragment.MaxSleepMs != nil {
			tf.MaxSleepMs = new(*p.TCPFragment.MaxSleepMs)
		}
		if p.TCPFragment.Target != nil {
			tf.Target = appctl.TCPFragmentTarget(*p.TCPFragment.Target).Enum()
		}
		if p.TCPFragment.MinLen != nil {
			tf.MinLen = new(*p.TCPFragment.MinLen)
		}
		if p.TCPFragment.MaxLen != nil {
			tf.MaxLen = new(*p.TCPFragment.MaxLen)
		}
		if p.TCPFragment.MaxFragments != nil {
			tf.MaxFragments = new(*p.TCPFragment.MaxFragments)
		}
		out.TcpFragment = tf
	}
	if p.Nonce != nil {
		np := &appctl.NoncePattern{}
		if p.Nonce.Type != nil {
			np.Type = appctl.NonceType(*p.Nonce.Type).Enum()
		}
		if p.Nonce.ApplyToAllUDPPacket != nil {
			np.ApplyToAllUDPPacket = new(*p.Nonce.ApplyToAllUDPPacket)
		}
		if p.Nonce.MinLen != nil {
			np.MinLen = new(*p.Nonce.MinLen)
		}
		if p.Nonce.MaxLen != nil {
			np.MaxLen = new(*p.Nonce.MaxLen)
		}
		if len(p.Nonce.CustomHexStrings) > 0 {
			np.CustomHexStrings = slices.Clone(p.Nonce.CustomHexStrings)
		}
		out.Nonce = np
	}
	if p.Padding != nil {
		pp := &appctl.PaddingPattern{}
		if p.Padding.MaxMiddlePaddingLen != nil {
			pp.MaxMiddlePaddingLen = new(*p.Padding.MaxMiddlePaddingLen)
		}
		if p.Padding.MaxEndPaddingLen != nil {
			pp.MaxEndPaddingLen = new(*p.Padding.MaxEndPaddingLen)
		}
		out.Padding = pp
	}
	if p.LowEntropy != nil {
		le := &appctl.LowEntropyPattern{}
		if p.LowEntropy.Mode != nil {
			le.Mode = appctl.LowEntropyMode(*p.LowEntropy.Mode).Enum()
		}
		if p.LowEntropy.MaskRotation != nil {
			le.MaskRotation = appctl.LowEntropyMaskRotation(*p.LowEntropy.MaskRotation).Enum()
		}
		out.LowEntropy = le
	}
	return out
}

func fromProtoTrafficPattern(pb *appctl.TrafficPattern) (*TrafficPattern, error) {
	if pb == nil {
		return &TrafficPattern{}, nil
	}
	p := &TrafficPattern{}
	if pb.Seed != nil {
		p.Seed = new(*pb.Seed)
	}
	if pb.UnlockAll != nil {
		p.UnlockAll = new(*pb.UnlockAll)
	}
	if pb.TcpFragment != nil {
		tf := &TCPFragmentConfig{}
		if pb.TcpFragment.Enable != nil {
			tf.Enable = new(*pb.TcpFragment.Enable)
		}
		if pb.TcpFragment.MaxSleepMs != nil {
			tf.MaxSleepMs = new(*pb.TcpFragment.MaxSleepMs)
		}
		if pb.TcpFragment.Target != nil {
			tf.Target = new(TCPFragmentTarget(*pb.TcpFragment.Target))
		}
		if pb.TcpFragment.MinLen != nil {
			tf.MinLen = new(*pb.TcpFragment.MinLen)
		}
		if pb.TcpFragment.MaxLen != nil {
			tf.MaxLen = new(*pb.TcpFragment.MaxLen)
		}
		if pb.TcpFragment.MaxFragments != nil {
			tf.MaxFragments = new(*pb.TcpFragment.MaxFragments)
		}
		p.TCPFragment = tf
	}
	if pb.Nonce != nil {
		if len(pb.Nonce.CustomHexStrings) > maxCustomHexStrings {
			return nil, E.Cause(ErrInvalidTrafficPattern, "too many nonce.customHexStrings entries")
		}
		np := &NoncePatternConfig{}
		if pb.Nonce.Type != nil {
			np.Type = new(NonceType(*pb.Nonce.Type))
		}
		if pb.Nonce.ApplyToAllUDPPacket != nil {
			np.ApplyToAllUDPPacket = new(*pb.Nonce.ApplyToAllUDPPacket)
		}
		if pb.Nonce.MinLen != nil {
			np.MinLen = new(*pb.Nonce.MinLen)
		}
		if pb.Nonce.MaxLen != nil {
			np.MaxLen = new(*pb.Nonce.MaxLen)
		}
		if len(pb.Nonce.CustomHexStrings) > 0 {
			np.CustomHexStrings = slices.Clone(pb.Nonce.CustomHexStrings)
		}
		p.Nonce = np
	}
	if pb.Padding != nil {
		pp := &PaddingPatternConfig{}
		if pb.Padding.MaxMiddlePaddingLen != nil {
			pp.MaxMiddlePaddingLen = new(*pb.Padding.MaxMiddlePaddingLen)
		}
		if pb.Padding.MaxEndPaddingLen != nil {
			pp.MaxEndPaddingLen = new(*pb.Padding.MaxEndPaddingLen)
		}
		p.Padding = pp
	}
	if pb.LowEntropy != nil {
		le := &LowEntropyPatternConfig{}
		if pb.LowEntropy.Mode != nil {
			v := int32(*pb.LowEntropy.Mode)
			if v < 0 || v > math.MaxUint8 {
				return nil, E.Cause(ErrInvalidTrafficPattern, "lowEntropy.mode overflow")
			}
			le.Mode = new(LowEntropyMode(v))
		}
		if pb.LowEntropy.MaskRotation != nil {
			v := int32(*pb.LowEntropy.MaskRotation)
			if v < 0 || v > math.MaxUint8 {
				return nil, E.Cause(ErrInvalidTrafficPattern, "lowEntropy.maskRotation overflow")
			}
			le.MaskRotation = new(LowEntropyMaskRotation(v))
		}
		p.LowEntropy = le
	}
	return p, nil
}
