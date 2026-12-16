module mldsasigner

go 1.22.0

require (
	github.com/cloudflare/circl v1.6.1
	github.com/google/uuid v1.6.0
	github.com/lib/pq v1.10.9
	github.com/prometheus/client_golang v1.19.1
	golang.org/x/crypto v0.24.0
	google.golang.org/grpc v1.64.1
	google.golang.org/protobuf v1.34.2
)

// Trimmed copy of cloudflare/circl v1.6.1 + a tiny patch that exports
// Sign_internal / Verify_internal (needed for FIPS 204 HashML-DSA).
// See third_party/circl/PATCH.md
replace github.com/cloudflare/circl => ./third_party/circl
