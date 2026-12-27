package server

import (
	"database/sql"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
	"time"
)

type pruneFn func(*sql.Tx, string, time.Time) error

// pruneReference states the retention rule directly; pruneAccessEvents must
// leave the same rows.
func pruneReference(tx *sql.Tx, vaultID string, now time.Time) error {
	cutoff := now.Add(-eventMaxAge).Format(time.RFC3339Nano)
	if _, err := tx.Exec(`DELETE FROM access_events WHERE vault_id = ? AND timestamp < ?`, vaultID, cutoff); err != nil {
		return err
	}
	for _, c := range []struct {
		v bool
		n int
	}{{true, maxVerifiedEvents}, {false, maxUnverifiedEvents}} {
		if _, err := tx.Exec(`DELETE FROM access_events
			WHERE vault_id = ? AND identity_verified = ? AND sequence NOT IN (
				SELECT sequence FROM access_events WHERE vault_id = ? AND identity_verified = ?
				ORDER BY sequence DESC LIMIT ?)`, vaultID, c.v, vaultID, c.v, c.n); err != nil {
			return err
		}
	}
	return nil
}

func TestPruneAccessEventsMatchesReference(t *testing.T) {
	now := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	run := func(seed int64, f pruneFn) [][]int64 {
		s, err := Open("")
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		r := rand.New(rand.NewSource(seed))
		tx, err := s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		exec := func(query string, args ...any) {
			if _, err := tx.Exec(query, args...); err != nil {
				t.Fatal(err)
			}
		}
		for _, v := range []string{"vault", "other"} {
			exec(`INSERT INTO vaults(id,name,created_at) VALUES (?,'t',?)`, v, now.Format(time.RFC3339))
		}
		n := 9000 + r.Intn(7000)
		for i := 0; i < n; i++ {
			v, ver := "vault", 1
			if r.Intn(20) == 0 {
				v = "other"
			}
			if r.Intn(5) == 0 {
				ver = 0
			}
			// out-of-order clocks and values around the expiry cutoff
			ts := now.Add(-time.Duration(r.Int63n(int64(eventMaxAge) + int64(5*24*time.Hour))))
			exec(`INSERT INTO access_events(id,vault_id,timestamp,identity_verified,operation,outcome) VALUES (?,?,?,?,'record_list','succeeded')`,
				fmt.Sprint(i), v, ts.Format(time.RFC3339Nano), ver)
		}
		var out [][]int64
		for step := 0; step < 4; step++ {
			if err := f(tx, "vault", now.Add(time.Duration(step)*24*time.Hour)); err != nil {
				t.Fatal(err)
			}
			for j := 0; j < step*3; j++ {
				exec(`INSERT INTO access_events(id,vault_id,timestamp,identity_verified,operation,outcome) VALUES (?,'vault',?,?,'record_list','succeeded')`,
					fmt.Sprintf("s%d-%d", step, j), now.Format(time.RFC3339Nano), j%2)
			}
			rows, err := tx.Query(`SELECT sequence FROM access_events ORDER BY sequence`)
			if err != nil {
				t.Fatal(err)
			}
			var got []int64
			for rows.Next() {
				var x int64
				if err := rows.Scan(&x); err != nil {
					t.Fatal(err)
				}
				got = append(got, x)
			}
			if err := rows.Close(); err != nil {
				t.Fatal(err)
			}
			out = append(out, got)
		}
		return out
	}
	for seed := int64(1); seed <= 6; seed++ {
		if a, b := run(seed, pruneReference), run(seed, pruneAccessEvents); !reflect.DeepEqual(a, b) {
			t.Fatalf("seed %d: survivors differ", seed)
		}
	}
}
