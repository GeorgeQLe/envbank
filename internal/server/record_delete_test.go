package server

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GeorgeQLe/envbank/internal/client"
	"github.com/GeorgeQLe/envbank/internal/protocol"
	"github.com/GeorgeQLe/envbank/internal/secure"
)

func TestDeleteRecordRequiresCurrentRevision(t *testing.T) {
	service, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	keys, err := secure.NewDeviceKeys()
	if err != nil {
		t.Fatal(err)
	}
	api := client.NewAPI("http://envbank.test")
	api.HTTPClient = &http.Client{Transport: testHandlerTransport{handler: service}}
	created, err := api.CreateVault("test", protocol.PublicDevice{
		Name: "device", SigningPublic: keys.SigningPublic, WrappingPublic: keys.WrappingPublic,
	})
	if err != nil {
		t.Fatal(err)
	}
	api.Config = &client.Config{VaultID: created.VaultID, DeviceID: created.DeviceID}
	api.Secrets = keys.Secrets
	for _, id := range []string{"one", "two"} {
		if _, err := api.PutRecord(id, protocol.PutRecordRequest{}); err != nil {
			t.Fatal(err)
		}
	}

	for _, test := range []struct {
		id       string
		revision int64
		want     string
	}{
		{"one", 0, "invalid record deletion"},
		{"one", 2, "current revision is 1"},
		{"three", 1, "record not found"},
	} {
		if err := api.DeleteRecord(test.id, test.revision); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("delete %s at %d = %v, want %q", test.id, test.revision, err, test.want)
		}
	}
	if err := api.DeleteRecord("one", 1); err != nil {
		t.Fatal(err)
	}
	records, err := api.ListRecords()
	if err != nil || len(records) != 1 || records[0].ID != "two" {
		t.Fatalf("records after deletion = %#v, %v", records, err)
	}
	if _, err := api.PutRecord("one", protocol.PutRecordRequest{}); err != nil {
		t.Fatalf("deleted record cannot be created again: %v", err)
	}
	page, err := api.ListAccessEvents(10, "")
	if err != nil {
		t.Fatal(err)
	}
	var outcomes []string
	for _, event := range page.Events {
		if event.Operation == "record_delete" {
			outcomes = append(outcomes, event.Outcome+" "+event.Reason)
		}
	}
	if got := strings.Join(outcomes, ","); got != "succeeded ,rejected not_found,rejected revision_conflict,rejected invalid_request" {
		t.Fatalf("record_delete events = %q", got)
	}
}

func TestVersionSixMigrationKeepsEventsAndAcceptsRecordDeletion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	service, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Restore the version 6 table, whose constraint has no record_delete.
	schema := strings.Replace(rebuildAccessEvents, "'record_delete', ", "", 1)
	if schema == rebuildAccessEvents {
		t.Fatal("record_delete is missing from the schema")
	}
	insert := `INSERT INTO access_events(id, vault_id, timestamp, identity_verified, operation, outcome)
		VALUES (?, 'vault', '2026-01-01T00:00:00Z', 1, ?, 'succeeded')`
	if _, err := service.db.Exec(schema + `
		INSERT INTO vaults VALUES ('vault', 'test', '2026-01-01T00:00:00Z');
		PRAGMA user_version = 6;`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.db.Exec(insert, "first", "record_update"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.db.Exec(insert, "refused", "record_delete"); err == nil {
		t.Fatal("version 6 accepted record_delete")
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}

	migrated, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	if _, err := migrated.db.Exec(insert, "second", "record_delete"); err != nil {
		t.Fatal(err)
	}
	var version, events, indexes int
	var first string
	if err := migrated.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := migrated.db.QueryRow("SELECT count(*), min(id) FROM access_events").Scan(&events, &first); err != nil {
		t.Fatal(err)
	}
	if err := migrated.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'index'
		AND name IN ('access_events_vault_sequence', 'access_events_pruning')`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	if version != 7 || events != 2 || first != "first" || indexes != 2 {
		t.Fatalf("version=%d events=%d first=%q indexes=%d", version, events, first, indexes)
	}
}
