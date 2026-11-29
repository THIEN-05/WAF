package analytics

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// This source-level guard keeps analytics SELECT statements in analyticsSQL and
// prevents another control-plane package from bypassing tenant/site scoping.
func TestClickHouseQueriesStayCentralized(t *testing.T) {
	controlPlaneRoot := filepath.Clean(filepath.Join("..", ".."))
	queryBuilder := filepath.Join("internal", "analytics", "query.go")
	queryCalls := 0
	err := filepath.WalkDir(controlPlaneRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != controlPlaneRoot && (entry.Name() == "vendor" || entry.Name() == ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(controlPlaneRoot, path)
		if err != nil {
			return err
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, source, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if ok && selector.Sel.Name == "query" {
				queryCalls++
				if rel != queryBuilder {
					t.Errorf("ClickHouse query call in %s; route analytics reads through %s", rel, queryBuilder)
				}
			}
			return true
		})
		ast.Inspect(file, func(node ast.Node) bool {
			literal, ok := node.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			value, err := strconv.Unquote(literal.Value)
			if err != nil {
				return true
			}
			upper := strings.ToUpper(value)
			hasAnalyticsTable := strings.Contains(upper, "FROM SECURITY_EVENTS") ||
				strings.Contains(upper, "FROM SITE_STATS_1M") ||
				strings.Contains(upper, "INTO SECURITY_EVENTS") ||
				strings.Contains(upper, "INTO SITE_STATS_1M")
			if !hasAnalyticsTable {
				return true
			}
			if rel == queryBuilder {
				return true
			}
			if rel == filepath.Join("internal", "analytics", "clickhouse.go") && strings.HasPrefix(strings.TrimSpace(upper), "INSERT INTO ") {
				return true
			}
			t.Errorf("ClickHouse analytics SQL literal in %s bypasses the scoped query builder: %q", rel, value)
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if queryCalls != 1 {
		t.Fatalf("found %d ClickHouse query call sites; want one central call in %s", queryCalls, queryBuilder)
	}
}
