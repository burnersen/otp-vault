// otp-vault (https://github.com/burnersen/otp-vault)
// Copyright (C) 2026 burnersen
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"unsafe"
)

var (
	comdlg32 = syscall.NewLazyDLL("comdlg32.dll")
	ole32    = syscall.NewLazyDLL("ole32.dll")

	procGetOpenFileNameW         = comdlg32.NewProc("GetOpenFileNameW")
	procGetSaveFileNameW         = comdlg32.NewProc("GetSaveFileNameW")
	procCommDlgExtendedError     = comdlg32.NewProc("CommDlgExtendedError")
	procCoInitializeEx           = ole32.NewProc("CoInitializeEx")
	procGetForegroundWindow      = user32.NewProc("GetForegroundWindow")
	procGetWindowRect            = user32.NewProc("GetWindowRect")
	procGetWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
	procAllowSetForegroundWindow = user32.NewProc("AllowSetForegroundWindow")
	procEnumWindows              = user32.NewProc("EnumWindows")
	procIsWindowVisible          = user32.NewProc("IsWindowVisible")
)

// pickerPID is the running dialog process, 0 if none.
var pickerPID atomic.Uint32

// nativePick shows the dialog in its own process and waits for the answer.
// Ending ctx (the program quits) closes the dialog.
func nativePick(ctx context.Context, req pickRequest) ([]string, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("own path: %w", err)
	}
	// The window the user just clicked in; the dialog opens over it.
	hwnd, _, _ := procGetForegroundWindow.Call()
	if windowPID(hwnd) == uint32(os.Getpid()) {
		req.Near = hwnd
	}
	in, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, exe, flagPicker)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), &stdout, &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start the file dialog: %w", err)
	}
	pid := uint32(cmd.Process.Pid)
	pickerPID.Store(pid)
	defer pickerPID.Store(0)
	procAllowSetForegroundWindow.Call(uintptr(pid)) // or the dialog opens behind the window
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return nil, nil // the program is quitting: same as cancelled
		}
		detail := strings.TrimSpace(stderr.String())
		if len(detail) > 2000 {
			detail = detail[:2000]
		}
		return nil, fmt.Errorf("the file dialog process died: %w (code %#x) %s", err, uint32(cmd.ProcessState.ExitCode()), detail)
	}
	return readPickReply(stdout.Bytes())
}

// pickerToFront shows a dialog that got lost behind another window.
func pickerToFront() {
	pid := pickerPID.Load()
	if pid == 0 {
		return
	}
	procEnumWindows.Call(enumPicker, uintptr(pid))
}

// enumPicker is made once: Go never frees a callback.
var enumPicker = syscall.NewCallback(func(hwnd, pid uintptr) uintptr {
	if visible, _, _ := procIsWindowVisible.Call(hwnd); visible != 0 && windowPID(hwnd) == uint32(pid) {
		procSetForegroundWindow.Call(hwnd)
		return 0 // found, stop
	}
	return 1
})

func windowPID(hwnd uintptr) uint32 {
	var pid uint32
	if hwnd != 0 {
		procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	}
	return pid
}

// ---- the dialog process ---------------------------------------------------

// runPicker is all the dialog process does: read the request, show the
// dialog, write the answer. Returns the exit code.
func runPicker() int {
	runtime.LockOSThread() // COM and the dialog belong to one thread
	var req pickRequest
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		fmt.Fprintln(os.Stderr, "request:", err)
		return 1
	}
	var reply pickReply
	paths, err := showFileDialog(req)
	reply.Paths = paths
	if err != nil {
		reply.Error = err.Error()
	}
	if err := json.NewEncoder(os.Stdout).Encode(reply); err != nil {
		return 1
	}
	return 0
}

func showFileDialog(req pickRequest) ([]string, error) {
	const (
		coinitApartmentThreaded = 0x2

		ofnOverwritePrompt  = 0x00000002
		ofnHideReadOnly     = 0x00000004
		ofnNoChangeDir      = 0x00000008
		ofnAllowMultiSelect = 0x00000200
		ofnPathMustExist    = 0x00000800
		ofnFileMustExist    = 0x00001000
		ofnExplorer         = 0x00080000

		maxChars = 64 << 10 // room for many files at once
	)
	procCoInitializeEx.Call(0, coinitApartmentThreaded)

	buf := make([]uint16, maxChars)
	filter := filterText(req.Filters)
	o := openFileName{
		hwndOwner:    pickerOwner(req.Near),
		lpstrFilter:  &filter[0],
		nFilterIndex: 1,
		lpstrFile:    &buf[0],
		nMaxFile:     maxChars,
		flags:        ofnExplorer | ofnHideReadOnly | ofnNoChangeDir | ofnPathMustExist,
	}
	o.lStructSize = uint32(unsafe.Sizeof(o))
	if req.Title != "" {
		o.lpstrTitle = utf16Ptr(req.Title)
	}
	proc := procGetOpenFileNameW
	if req.Save {
		proc = procGetSaveFileNameW
		o.flags |= ofnOverwritePrompt
		copyUTF16(buf, req.Name)
		if req.Ext != "" {
			o.lpstrDefExt = utf16Ptr(req.Ext)
		}
	} else {
		o.flags |= ofnFileMustExist
		if req.Multi {
			o.flags |= ofnAllowMultiSelect
		}
	}
	if ok, _, _ := proc.Call(uintptr(unsafe.Pointer(&o))); ok == 0 {
		if code, _, _ := procCommDlgExtendedError.Call(); code != 0 {
			return nil, fmt.Errorf("file dialog: error %#x", code)
		}
		return nil, nil // cancelled
	}
	return splitPicked(buf, req.Multi && !req.Save), nil
}

// pickerOwner makes an invisible window in the middle of the otp-vault
// window: the dialog opens over its owner. otp-vault's own window is not the
// owner on purpose, that would tie the two processes together, and a dialog
// that hangs would freeze otp-vault as well.
func pickerOwner(near uintptr) uintptr {
	const (
		wsPopup        = 0x80000000
		wsExToolWindow = 0x00000080
	)
	if near == 0 {
		return 0
	}
	var r struct{ left, top, right, bottom int32 }
	if ok, _, _ := procGetWindowRect.Call(near, uintptr(unsafe.Pointer(&r))); ok == 0 {
		return 0
	}
	hinst, _, _ := procGetModuleHandleW.Call(0)
	hwnd, _, _ := procCreateWindowExW.Call(wsExToolWindow, uintptr(unsafe.Pointer(utf16Ptr("STATIC"))), 0, wsPopup,
		uintptr(r.left), uintptr(r.top), uintptr(r.right-r.left), uintptr(r.bottom-r.top), 0, 0, hinst, 0)
	if hwnd != 0 {
		procSetForegroundWindow.Call(hwnd)
	}
	return hwnd
}
