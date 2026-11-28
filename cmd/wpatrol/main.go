// Command wpatrol scans a server for WordPress installations and checks them
// for signs of compromise and security problems.
package main

import (
	"os"

	"github.com/encodia/wpatrol/internal/cli"
	"github.com/encodia/wpatrol/internal/memlimit"
)

func main() {
	memlimit.Apply()
	os.Exit(cli.Execute())
}
