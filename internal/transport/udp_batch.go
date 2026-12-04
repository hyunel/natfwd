//go:build linux || darwin

package transport

import (
	"os"

	"golang.org/x/sys/unix"
)

type batchCall struct {
	name string
	run  func(func(uintptr) bool) error
	fn   func(uintptr) bool
	want int
	got  int
	err  unix.Errno
}

func (b *batchCall) do(want int) (int, error) {
	b.want, b.got, b.err = want, 0, 0
	if err := b.run(b.fn); err != nil {
		return 0, err
	}
	if b.err != 0 {
		return b.got, os.NewSyscallError(b.name, b.err)
	}
	return b.got, nil
}

func (b *batchCall) note(r uintptr, e unix.Errno) bool {
	if e == unix.EAGAIN || e == unix.EINTR {
		return false
	}
	b.err = e
	if e == 0 {
		b.got = int(r)
	}
	return true
}
