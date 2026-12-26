module github.com/xchacha20-poly1305/sing-mieru/e2e

go 1.26.0

require (
	github.com/enfein/mieru/v3 v3.41.0
	github.com/sagernet/sing v0.9.7-0.20261221092956-36ef201ba833
	github.com/stretchr/testify v1.12.1
	github.com/xchacha20-poly1305/sing-mieru v0.0.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/google/btree v1.1.3 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/xchacha20-poly1305/sing-mieru => ..
