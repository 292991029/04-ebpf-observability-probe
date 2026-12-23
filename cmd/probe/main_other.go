//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "mini-pixie requires Linux (kernel >= 5.8 with BTF, e.g. Ubuntu 24.04 LTS VM).")
	os.Exit(1)
}
