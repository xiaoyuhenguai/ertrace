// Command ertrace is a portable incident-response collector: one binary that
// gathers host evidence with bounded resources, scores it offline and packs it
// for humans or an online model to reconstruct the attack.
package main

import (
	"os"

	"ertrace/internal/cli"
	"ertrace/internal/platform"
)

func main() {
	platform.Init()
	platform.LowerPriority()
	restore := platform.ConsoleUTF8()
	defer restore()
	os.Exit(cli.Main(os.Args[1:]))
}
