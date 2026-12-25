// otp-vault (https://github.com/burnersen/otp-vault)
// Copyright (C) 2026 burnersen
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestSplitPicked(t *testing.T) {
	cases := []struct {
		name, buf string
		multi     bool
		want      []string
	}{
		{"cancelled", "\x00\x00", true, nil},
		{"one file", "C:\\Bilder\\Häuslich 😀.png\x00\x00\x00", true, []string{`C:\Bilder\Häuslich 😀.png`}},
		{"several", "C:\\Exports\x00a.json\x00b c.png\x00\x00rest", true, []string{`C:\Exports\a.json`, `C:\Exports\b c.png`}},
		{"several in the root", "D:\\\x00a.txt\x00b.txt\x00\x00", true, []string{`D:\a.txt`, `D:\b.txt`}},
		{"no end", "C:\\a.txt", true, []string{`C:\a.txt`}},
		{"rest of the suggested name", "C:\\a.csv\x0026-12-25.csv\x00", false, []string{`C:\a.csv`}},
	}
	for _, c := range cases {
		if got := splitPicked(utf16.Encode([]rune(c.buf)), c.multi); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFilterText(t *testing.T) {
	got := string(utf16.Decode(filterText([]pickFilter{{"Bilder", "*.png;*.jpg"}, {"A\x00B", "*.*"}})))
	if want := "Bilder\x00*.png;*.jpg\x00AB\x00*.*\x00\x00\x00"; got != want {
		t.Fatalf("%q", got)
	}
}

func TestReadPickReply(t *testing.T) {
	if p, err := readPickReply([]byte(`{"paths":null,"error":""}`)); err != nil || len(p) != 0 {
		t.Fatalf("cancelled: %q %v", p, err)
	}
	for _, bad := range []string{"", `{"paths":["C:\\a`, `{"error":"file dialog: error 0x3003"}`} {
		if _, err := readPickReply([]byte(bad)); err == nil {
			t.Errorf("no error for %q", bad)
		}
	}
}

func TestPickFiles(t *testing.T) {
	a := testApp(t)
	if err := a.Create("long enough password"); err != nil {
		t.Fatal(err)
	}
	png := []byte("\x89PNG\r\n\x1a\n rest of an image")
	file := filepath.Join(t.TempDir(), "qr.png")
	if err := os.WriteFile(file, png, 0o600); err != nil {
		t.Fatal(err)
	}
	var asked pickRequest
	answer, fail := []string{file}, error(nil)
	a.pickNative = func(_ context.Context, req pickRequest) ([]string, error) { asked = req; return answer, fail }

	got, err := a.PickFiles("qr", "Title")
	if err != nil || len(got) != 1 || got[0].Name != "qr.png" || got[0].Data != base64.StdEncoding.EncodeToString(png) {
		t.Fatalf("%+v %v", got, err)
	}
	if asked.Multi || asked.Save || asked.Title != "Title" || !strings.Contains(asked.Filters[0].Pattern, "*.png") {
		t.Fatalf("%+v", asked)
	}
	if got, err = a.PickFiles("icon", ""); err != nil || got[0].Type != "image/png" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err = a.PickFiles("import", ""); err != nil || !asked.Multi {
		t.Fatalf("%+v %v", asked, err)
	}
	answer = nil
	if got, err = a.PickFiles("qr", ""); err != nil || len(got) != 0 {
		t.Fatalf("cancelled: %+v %v", got, err)
	}

	// A crash of the dialog is a message, and the next try works again.
	fail = errors.New("exit status 0xc0000005")
	if _, err = a.PickFiles("qr", ""); err == nil || !strings.Contains(err.Error(), "keeps running") || strings.Contains(err.Error(), "0xc0000005") {
		t.Fatalf("crash: %v", err)
	}
	if _, err = a.Export(ExportRequest{Kind: exportCSV}); err == nil || !strings.Contains(err.Error(), "save dialog") {
		t.Fatalf("crash of the save dialog: %v", err)
	}
	fail, answer = nil, []string{file}
	if _, err = a.PickFiles("qr", ""); err != nil {
		t.Fatalf("after a crash: %v", err)
	}

	// Locked while the dialog was open: nothing is read.
	a.pickNative = func(context.Context, pickRequest) ([]string, error) { a.Lock(); return []string{file}, nil }
	if got, err = a.PickFiles("import", ""); err == nil || len(got) != 0 {
		t.Fatalf("locked: %+v %v", got, err)
	}
}

func TestOneDialogAtATime(t *testing.T) {
	a := testApp(t)
	front := 0
	a.pickFront = func() { front++ }
	a.pickNative = func(context.Context, pickRequest) ([]string, error) {
		_, err := a.PickFiles("qr", "")
		if err == nil || !strings.Contains(err.Error(), "open already") {
			t.Errorf("second dialog: %v", err)
		}
		return nil, nil
	}
	if _, err := a.PickFiles("qr", ""); err != nil || front != 1 {
		t.Fatalf("%v, brought to the front %d times", err, front)
	}
}

func TestReadPickedLimit(t *testing.T) {
	file := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(file, make([]byte, 11), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPicked(file, 10); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("%v", err)
	}
	if b, err := readPicked(file, 11); err != nil || len(b) != 11 {
		t.Fatalf("%d %v", len(b), err)
	}
	if _, err := readPicked(filepath.Join(t.TempDir(), "gone"), 10); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("%v", err)
	}
}

// Quitting closes an open dialog instead of leaving it on the screen.
func TestQuitClosesDialog(t *testing.T) {
	a := testApp(t)
	opened, closed := make(chan struct{}), make(chan struct{})
	a.pickNative = func(ctx context.Context, _ pickRequest) ([]string, error) {
		close(opened)
		<-ctx.Done()
		close(closed)
		return nil, nil
	}
	go a.PickFiles("qr", "")
	<-opened
	a.closePicker()
	select {
	case <-closed:
	default:
		t.Fatal("closePicker returned before the dialog was gone")
	}
}
