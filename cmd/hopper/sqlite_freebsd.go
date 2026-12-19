package main

// SQLite 3.55.0+ calls signbit() unconditionally. On FreeBSD that lives in
// libm, which mattn/go-sqlite3 does not link by default. Linking it here rather
// than through a Makefile build tag keeps plain go run, build and test working.

// #cgo LDFLAGS: -lm
import "C"
