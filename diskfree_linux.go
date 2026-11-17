// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package main

import "syscall"

// bytes on the filesystem holding [dir] that the server's own user may still
// write; root's reserved blocks are not counted, since this process cannot use
// them.
func statfsfree(dir string) (int64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	return int64(st.Bavail) * int64(st.Bsize), true
}
