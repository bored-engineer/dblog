// Command dblog converts database server logs to Parquet.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	_ "time/tzdata" // --timezone works without a system zone database

	"github.com/bored-engineer/dblog/internal/buildinfo"
	"github.com/bored-engineer/dblog/internal/cli"
	"github.com/bored-engineer/dblog/internal/msconvert"
	"github.com/bored-engineer/dblog/internal/myconvert"
	"github.com/bored-engineer/dblog/internal/pgconvert"
	"github.com/spf13/cobra"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return cli.Execute(ctx, newCommand(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
}

func newCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "dblog",
		Short:   "Convert database server logs to Parquet",
		Version: fmt.Sprintf("%s (%s)", buildinfo.Version, buildinfo.Revision),
	}
	cmd.SetVersionTemplate("{{.Name}} {{.Version}}\n")
	cmd.AddCommand(pgconvert.NewCommand(), myconvert.NewCommand(), msconvert.NewCommand())
	return cmd
}
