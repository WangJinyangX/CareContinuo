// Package main independently verifies the official module ZIP's Go sumdb h1 before extracting exactly those signed-checksum files.
package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const prefix = "github.com/aquasecurity/trivy@v0.77.0/"
const expected = "h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA="

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func require(ok bool) {
	if !ok {
		panic("official module identity differs")
	}
}

func main() {
	require(len(os.Args) == 3)
	archive, destination := os.Args[1], os.Args[2]
	info, err := os.Stat(destination)
	must(err)
	require(info.IsDir())
	existing, err := os.ReadDir(destination)
	must(err)
	require(len(existing) == 0)
	reader, err := zip.OpenReader(archive)
	must(err)
	defer reader.Close()
	files := map[string]*zip.File{}
	names := []string{}
	for _, f := range reader.File {
		require(strings.HasPrefix(f.Name, prefix) && f.Mode().IsRegular() && !strings.Contains(f.Name, "\\") && !strings.Contains(f.Name, "\n"))
		rel := strings.TrimPrefix(f.Name, prefix)
		require(rel != "" && path.Clean(rel) == rel && !path.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, "../"))
		require(files[f.Name] == nil)
		files[f.Name] = f
		names = append(names, f.Name)
	}
	sort.Strings(names)
	sum := sha256.New()
	for _, name := range names {
		in, err := files[name].Open()
		must(err)
		h := sha256.New()
		_, err = io.Copy(h, in)
		must(err)
		must(in.Close())
		_, err = fmt.Fprintf(sum, "%x  %s\n", h.Sum(nil), name)
		must(err)
	}
	h1 := "h1:" + base64.StdEncoding.EncodeToString(sum.Sum(nil))
	require(h1 == expected && len(names) > 100)
	for _, name := range names {
		rel := strings.TrimPrefix(name, prefix)
		target := filepath.Join(destination, filepath.FromSlash(rel))
		must(os.MkdirAll(filepath.Dir(target), 0755))
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		must(err)
		in, err := files[name].Open()
		must(err)
		_, err = io.Copy(out, in)
		must(err)
		must(in.Close())
		must(out.Close())
	}
	in, err := os.Open(archive)
	must(err)
	h := sha256.New()
	n, err := io.Copy(h, in)
	must(err)
	must(in.Close())
	must(json.NewEncoder(os.Stdout).Encode(map[string]interface{}{"moduleH1": h1, "zipSHA256": hex.EncodeToString(h.Sum(nil)), "zipBytes": n, "files": len(names)}))
}
