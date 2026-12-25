// otp-vault (https://github.com/burnersen/otp-vault)
// Copyright (C) 2026 burnersen
// SPDX-License-Identifier: GPL-3.0-only

// The file dialogs of Windows run in a small second process of otp-vault,
// never in the window's own. A file dialog loads whatever has hooked itself
// into the Explorer (cloud sync, virus scanner, preview and icon handlers)
// into the process that opens it, and a crash in one of them ends that
// process. An <input type="file"> of the page is no way around: WebView2
// opens its dialog in the program's process too. On top, such a dialog
// disables the window behind it, and Wails ends the program when a disabled
// window gets the focus (tray click, second start, restore after minimise).
//
// Here is what does not need Windows: the request, the answer, and reading
// the chosen files. picker_windows.go starts the process and shows the dialog.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
)

// flagPicker starts otp-vault as the process that only shows a file dialog.
const flagPicker = "-file-dialog"

// pickRequest goes to the dialog process as JSON on its standard input.
type pickRequest struct {
	Save    bool         `json:"save"`  // save dialog instead of an open dialog
	Multi   bool         `json:"multi"` // more than one file (open only)
	Title   string       `json:"title"`
	Filters []pickFilter `json:"filters"`
	Name    string       `json:"name"` // suggested file name (save only)
	Ext     string       `json:"ext"`  // added to a name without one (save only)
	Near    uintptr      `json:"near"` // window to open the dialog over
}

type pickFilter struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"` // "*.png;*.jpg"
}

// pickReply comes back on standard output. No paths and no error: cancelled.
type pickReply struct {
	Paths []string `json:"paths"`
	Error string   `json:"error"`
}

// errPickerBusy: a dialog is open already (it was brought to the front).
var errPickerBusy = errors.New("a file dialog is open already")

// readPickReply tells a real answer from what a dying process leaves behind.
func readPickReply(out []byte) ([]string, error) {
	var r pickReply
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, fmt.Errorf("no answer from the file dialog: %w", err)
	}
	if r.Error != "" {
		return nil, errors.New(r.Error)
	}
	return r.Paths, nil
}

// filterText builds the filter list of OPENFILENAMEW: name and pattern in
// turn, each ended by a NUL, one more NUL at the end.
func filterText(filters []pickFilter) []uint16 {
	var out []uint16
	for _, f := range filters {
		for _, s := range []string{f.Name, f.Pattern} {
			out = append(out, utf16.Encode([]rune(strings.ReplaceAll(s, "\x00", "")))...)
			out = append(out, 0)
		}
	}
	return append(out, 0, 0)
}

// splitPicked reads the buffer a file dialog fills: either one full path, or
// the folder followed by the names in it, all ended by a NUL. Without multi
// only the first text counts: behind a path shorter than the suggested name
// the rest of that name is still in the buffer.
func splitPicked(buf []uint16, multi bool) []string {
	var parts []string
	for start := 0; start < len(buf); {
		end := start
		for end < len(buf) && buf[end] != 0 {
			end++
		}
		if end == start {
			break
		}
		parts = append(parts, string(utf16.Decode(buf[start:end])))
		start = end + 1
		if !multi {
			break
		}
	}
	if len(parts) < 2 {
		return parts
	}
	// Not filepath.Join: the parts are Windows paths, the tests run elsewhere.
	dir := strings.TrimSuffix(parts[0], `\`) + `\`
	out := make([]string, 0, len(parts)-1)
	for _, name := range parts[1:] {
		out = append(out, dir+name)
	}
	return out
}

// ---- what the page calls --------------------------------------------------

// PickedFile is one chosen file with its content (base64).
type PickedFile struct {
	Name string `json:"name"`
	Type string `json:"type"` // only for icons: the type found in the content
	Data string `json:"data"`
}

// PickFiles shows a file dialog and returns what the user chose; an empty
// list means cancelled. kind is "qr" (one image), "import" (any files) or
// "icon" (one image).
func (a *App) PickFiles(kind, title string) ([]PickedFile, error) {
	a.Touch()
	a.mu.Lock()
	de := a.settings.Language == "de"
	a.mu.Unlock()
	word := func(en, german string) string {
		if de {
			return german
		}
		return en
	}
	all := pickFilter{word("All files", "Alle Dateien"), "*.*"}
	req := pickRequest{Title: title}
	switch kind {
	case "qr":
		req.Filters = []pickFilter{{word("Images", "Bilder"), "*.png;*.jpg;*.jpeg;*.gif;*.bmp;*.webp"}, all}
	case "icon":
		req.Filters = []pickFilter{{word("Images", "Bilder"), "*.png;*.jpg;*.jpeg;*.svg;*.ico;*.gif;*.webp"}, all}
	case "import":
		req.Multi = true
		req.Filters = []pickFilter{all}
	default:
		return nil, a.uiError(fmt.Errorf("unknown file dialog %q", kind))
	}
	paths, err := a.pick(req)
	if err != nil {
		return nil, a.pickError(err)
	}
	a.Touch()
	if len(paths) > 0 && !a.store.unlocked() {
		return nil, a.uiError(errLocked) // locked while the dialog was open
	}
	out := make([]PickedFile, 0, len(paths))
	left := int64(maxImportSize)
	for _, p := range paths {
		data, err := readPicked(p, left)
		if err != nil {
			return nil, a.uiError(err)
		}
		left -= int64(len(data))
		f := PickedFile{Name: filepath.Base(p), Data: base64.StdEncoding.EncodeToString(data)}
		if kind == "icon" {
			f.Type = iconMime(data)
		}
		wipeBytes(data) // an export holds secrets
		out = append(out, f)
	}
	return out, nil
}

// readPicked reads a chosen file, but not one that would fill the memory.
func readPicked(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fileError(err, "read", path)
	}
	defer f.Close() // read only
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fileError(err, "read", path)
	}
	if int64(len(data)) > limit {
		return nil, userError(nil, "The chosen files are too large", "Together they may have up to 20 MB.")
	}
	return data, nil
}

// pickError explains a dialog that failed. Drag and drop and the clipboard
// go without it, so the user has a way on at once.
func (a *App) pickError(err error) error {
	if errors.Is(err, errPickerBusy) {
		return a.uiError(userError(err, "A file dialog is open already", "Finish or cancel it first."))
	}
	return a.uiError(userError(err, "The file dialog of Windows crashed or did not open",
		"otp-vault keeps running. Drag the file into this window instead, or copy a QR code image and press Ctrl+V."))
}

// pick shows one dialog at a time.
func (a *App) pick(req pickRequest) ([]string, error) {
	if !a.picking.TryLock() {
		a.pickFront()
		return nil, errPickerBusy
	}
	defer a.picking.Unlock()
	return a.pickNative(a.pickCtx, req)
}

// closePicker ends an open dialog when the program quits, or it would stay
// on the screen alone. It waits a moment, so its process is really gone.
func (a *App) closePicker() {
	a.pickCancel()
	for range 50 {
		if a.picking.TryLock() {
			a.picking.Unlock()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	a.logger.Warn("the file dialog did not close")
}
