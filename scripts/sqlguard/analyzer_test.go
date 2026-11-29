package main

import "testing"

func TestAnalyzerFindsDynamicControlPlaneSQL(t *testing.T) {
	source := []byte(`package sample
import ("context"; "fmt"; "strings")
type DB struct{}
func (DB) Exec(...any) {}
func (DB) ExecContext(...any) {}
func (DB) Query(...any) {}
func (DB) QueryRow(...any) {}
func (DB) CopyFrom(...any) {}
type Batch struct{}
func (Batch) Queue(...any) {}
func bad(ctx context.Context, db DB, batch Batch, user string) {
 db.Exec(fmt.Sprintf("SELECT %s", user))
 raw := "SELECT " + user; db.Query(raw)
 joined := strings.Join([]string{"SELECT", user}, " "); db.Query(joined)
 var builder strings.Builder; builder.WriteString("SELECT "); db.Query(builder.String())
 query := "SELECT 1"; query += user; db.Query(query)
 db.QueryRow(strings.TrimSpace(user))
 query2 := fmt.Sprintf("UPDATE x SET y=%s", user); db.Exec(ctx, query2)
 batch.Queue(user)
 db.Exec("SELECT 1" + user)
 db.ExecContext(ctx, user)
 db.CopyFrom(ctx, []string{user}, []string{"id"}, nil)
}`)
	found, err := analyzeSource("bad.go", source)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) < 10 {
		t.Fatalf("found %d violations, want at least 10: %#v", len(found), found)
	}
}

func TestAnalyzerAcceptsStaticSQLAndCopyFromIdentifiers(t *testing.T) {
	source := []byte(`package sample
import "context"
type DB struct{}
func (DB) Exec(...any) {}
func (DB) Query(...any) {}
func (DB) QueryRow(...any) {}
func (DB) CopyFrom(...any) {}
func valid(ctx context.Context, db DB) {
 const fixed = "SELECT 1"
 query := ` + "`SELECT id FROM events WHERE tenant_id=$1`" + `
 db.Exec(ctx, fixed, "tenant")
 db.Query(query, "tenant")
 var selected string
 if true { selected = "SELECT id FROM a" } else { selected = "SELECT id FROM b" }
 db.QueryRow(ctx, selected)
 db.CopyFrom(ctx, []string{"public", "events"}, []string{"id", "tenant_id"}, nil)
}`)
	found, err := analyzeSource("valid.go", source)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 0 {
		t.Fatalf("static query reported as dynamic: %#v", found)
	}
}
