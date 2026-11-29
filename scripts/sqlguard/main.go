package main

import (
	"bufio"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

//go:embed allowlist.txt
var embeddedAllowlist embed.FS

func main() {
	os.Exit(run())
}

func run() int {
	const root = "controlplane/internal"
	allowlist, err := readAllowlist()
	if err != nil {
		fmt.Fprintf(os.Stderr, "SQL guard tool error: read allowlist: %v\n", err)
		return 2
	}
	var violations []violation
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || entry.Type()&fs.ModeSymlink != 0 || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, readErr := fs.ReadFile(os.DirFS("."), filepath.ToSlash(path))
		if readErr != nil {
			return readErr
		}
		found, parseErr := analyzeSource(filepath.ToSlash(path), source)
		if parseErr != nil {
			return fmt.Errorf("parse %s: %w", path, parseErr)
		}
		for _, item := range found {
			key := item.file + ":" + item.function
			if _, approved := allowlist[key]; !approved {
				violations = append(violations, item)
			}
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "SQL guard tool error: %v\n", err)
		return 2
	}
	if len(violations) != 0 {
		for _, item := range violations {
			fmt.Fprintf(os.Stderr, "%s:%d: %s: %s\n", item.file, item.line, item.function, item.reason)
		}
		fmt.Fprintln(os.Stderr, "control-plane SQL guard found dynamic SQL or non-static query inputs")
		return 1
	}
	fmt.Println("control-plane AST SQL guard passed")
	return 0
}

func readAllowlist() (map[string]string, error) {
	data, err := embeddedAllowlist.ReadFile("allowlist.txt")
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "|", 3)
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || strings.TrimSpace(parts[2]) == "" {
			return nil, fmt.Errorf("invalid allowlist entry %q; expected path|function|reason", line)
		}
		out[parts[0]+":"+parts[1]] = strings.TrimSpace(parts[2])
	}
	return out, scanner.Err()
}
