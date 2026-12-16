// Command lastgasp is the single binary: CLI, doctor, and (in later phases)
// the recorder service, local API and embedded web UI.
package main

import (
	"os"

	"github.com/lanpus/lastgasp/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
