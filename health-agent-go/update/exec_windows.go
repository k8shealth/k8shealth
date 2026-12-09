//go:build windows

package update

import "errors"

func replaceProcess(string) error { return errors.New("in-place update is not supported on Windows") }
