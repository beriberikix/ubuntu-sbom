// Command ubuntu-sbom produces software bills of materials for Ubuntu
// systems and the artifacts built for them.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/beriberikix/ubuntu-sbom/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Execute(ctx)
	stop()
	os.Exit(code)
}
