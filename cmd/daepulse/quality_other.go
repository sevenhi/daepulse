//go:build !linux

package main

import "github.com/sevenhi/daepulse/internal/server"

func watchQuality(*server.Server) func() { return func() {} }
