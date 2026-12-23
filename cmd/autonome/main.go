// Command autonome is a scope-guarded front door to OpenCode for bug bounty and CTF work.
package main

import (
	"os"

	"github.com/noa16-06/autonome/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:]))
}
