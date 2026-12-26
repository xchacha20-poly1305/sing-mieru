package mieru

import (
	"slices"
	"strconv"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

var ErrInvalidServerAddress = E.New("mieru: invalid server address")

func resolveServerConfig(serverAddress M.Socksaddr, serverPorts []string) (M.Socksaddr, []uint16, error) {
	if !serverAddress.IsValid() {
		return M.Socksaddr{}, nil, E.Cause(ErrInvalidServerAddress, "server address is required")
	}
	normalized := serverAddress.Unwrap()
	if len(serverPorts) == 0 {
		if normalized.Port == 0 {
			return M.Socksaddr{}, nil, E.Cause(ErrInvalidServerAddress, "server port is required")
		}
		return normalized, nil, nil
	}
	ports, err := parseServerPorts(serverPorts)
	if err != nil {
		return M.Socksaddr{}, nil, err
	}
	return normalized, ports, nil
}

func parseServerPorts(entries []string) ([]uint16, error) {
	if len(entries) == 0 {
		return nil, E.Cause(ErrInvalidServerAddress, "no server ports configured")
	}
	seen := make(map[uint16]struct{})
	var ports []uint16

	for _, raw := range entries {
		spec := strings.TrimSpace(raw)
		if spec == "" {
			return nil, E.Cause(ErrInvalidServerAddress, "empty server port entry")
		}
		if strings.Contains(spec, ":") {
			sep := ":"
			begin, end, err := parsePortRange(spec, sep, raw)
			if err != nil {
				return nil, err
			}
			for p := int(begin); p <= int(end); p++ {
				port := uint16(p)
				if _, loaded := seen[port]; !loaded {
					seen[port] = struct{}{}
					ports = append(ports, port)
				}
			}
			continue
		}
		port, err := parseSinglePort(spec, raw)
		if err != nil {
			return nil, err
		}
		if _, loaded := seen[port]; !loaded {
			seen[port] = struct{}{}
			ports = append(ports, port)
		}
	}
	if len(ports) == 0 {
		return nil, E.Cause(ErrInvalidServerAddress, "no server ports resolved")
	}
	slices.Sort(ports)
	return ports, nil
}

func parseSinglePort(s, raw string) (uint16, error) {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || v < 1 || v > 65535 {
		return 0, E.Cause(ErrInvalidServerAddress, "invalid port: ", raw)
	}
	return uint16(v), nil
}

func parsePortRange(spec, sep, raw string) (uint16, uint16, error) {
	parts := strings.Split(spec, sep)
	if len(parts) != 2 {
		return 0, 0, E.Cause(ErrInvalidServerAddress, "invalid port range: ", raw)
	}
	begin, err := parseSinglePort(parts[0], raw)
	if err != nil {
		return 0, 0, err
	}
	end, err := parseSinglePort(parts[1], raw)
	if err != nil {
		return 0, 0, err
	}
	if end < begin {
		return 0, 0, E.Cause(ErrInvalidServerAddress, "invalid port range: ", raw)
	}
	return begin, end, nil
}
