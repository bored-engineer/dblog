package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

type conversionError struct{ error }

func (e conversionError) Unwrap() error { return e.error }

// ConversionError identifies a failure after command-line validation.
func ConversionError(err error) error {
	if err == nil {
		return nil
	}
	return conversionError{err}
}

// Execute runs a Cobra command with the binary's exit status conventions.
func Execute(ctx context.Context, root *cobra.Command, args []string, in io.Reader, out, stderr io.Writer) int {
	root.SetArgs(append([]string{}, args...))
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(stderr)
	root.SilenceErrors = true
	root.SilenceUsage = true

	cmd, err := root.ExecuteContextC(ctx)
	if err == nil {
		return 0
	}
	fmt.Fprintln(stderr, err)
	if _, ok := errors.AsType[conversionError](err); ok {
		if ctx.Err() != nil {
			return 130
		}
		return 1
	}
	fmt.Fprint(stderr, cmd.UsageString())
	return 2
}
