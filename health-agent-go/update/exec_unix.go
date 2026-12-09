//go:build !windows

package update

import (
	"os"
	"syscall"
)

// replaceProcess swaps this process for the new build: same pid, so the container keeps running.
func replaceProcess(path string) error {
	args := append([]string{path}, os.Args[1:]...)
	return syscall.Exec(path, args, os.Environ())
}
