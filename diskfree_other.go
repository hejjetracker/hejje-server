// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package main

// the server only ships for linux. anywhere else the free space is unknown and
// the reserve check stands aside rather than guessing.
func statfsfree(string) (int64, bool) { return 0, false }
