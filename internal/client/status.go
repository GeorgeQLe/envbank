package client

import (
	"fmt"

	"github.com/GeorgeQLe/envbank/internal/protocol"
)

// RequestTooLargeError reports a request the sync service would refuse for its
// size. Nothing was sent.
type RequestTooLargeError struct {
	Bytes int
}

func (err RequestTooLargeError) Error() string {
	return fmt.Sprintf("encrypted request is %d bytes and the server accepts at most %d; "+
		"secret values up to about 750 KB fit", err.Bytes, protocol.MaxRequestBytes)
}

// HTTPStatusError lets callers distinguish absence from a transport failure
// without parsing error strings. Message retains the existing CLI diagnostic;
// workflow/tool boundaries must replace it with fixed errors before publishing.
type HTTPStatusError struct {
	Status  int
	Message string
}

func (err HTTPStatusError) Error() string {
	if err.Message != "" {
		return fmt.Sprintf("server returned %d: %s", err.Status, err.Message)
	}
	return fmt.Sprintf("server returned %d", err.Status)
}
