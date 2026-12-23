package myconvert

import (
	"context"
	"io"
	"os"

	"github.com/bored-engineer/dblog/internal/cli"
)

func realMain(args []string, stdout, stderr io.Writer) int {
	return cli.Execute(context.Background(), NewCommand(), args, os.Stdin, stdout, stderr)
}
