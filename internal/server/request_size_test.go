package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/GeorgeQLe/envbank/internal/client"
	"github.com/GeorgeQLe/envbank/internal/protocol"
	"github.com/GeorgeQLe/envbank/internal/secure"
)

// The client refuses exactly the records the server would refuse for size, and
// does so before sending them.
func TestClientAndServerAgreeOnRecordSize(t *testing.T) {
	service, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	keys, err := secure.NewDeviceKeys()
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	api := NewTestAPI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		service.ServeHTTP(w, r)
	}))
	created, err := api.CreateVault("test", protocol.PublicDevice{
		Name: "owner", SigningPublic: keys.SigningPublic, WrappingPublic: keys.WrappingPublic,
	})
	if err != nil {
		t.Fatal(err)
	}
	api.Config = &client.Config{VaultID: created.VaultID, DeviceID: created.DeviceID}
	api.Secrets = keys.Secrets
	vaultKey, err := secure.RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string, size int) error {
		id, blob, err := client.EncryptRecord(created.VaultID, vaultKey, protocol.SecretRecord{
			Name: name, Value: strings.Repeat("x", size), Revision: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = api.PutRecord(id, protocol.PutRecordRequest{Blob: blob})
		return err
	}

	if err := put("V0750000", 750_000); err != nil {
		t.Fatalf("documented value size was refused: %v", err)
	}
	// Find the largest accepted value; every size below 1 MiB must either be
	// stored by the server or refused by the client.
	low, high := 750_000, 1<<20
	// Keep name length fixed so only value size moves the boundary.
	before := requests
	err = put(fmt.Sprintf("V%07d", high), high)
	var refused client.RequestTooLargeError
	if !errors.As(err, &refused) || requests != before {
		t.Fatalf("expected client to reject upper bound before sending, got %v", err)
	}
	for low+1 < high {
		middle := (low + high) / 2
		before := requests
		err := put(fmt.Sprintf("V%07d", middle), middle)
		var tooLarge client.RequestTooLargeError
		switch {
		case err == nil:
			low = middle
		case errors.As(err, &tooLarge):
			if requests != before {
				t.Fatalf("%d-byte value was sent before it was refused", middle)
			}
			high = middle
		default:
			t.Fatalf("%d-byte value: server and client disagree: %v", middle, err)
		}
	}
}
