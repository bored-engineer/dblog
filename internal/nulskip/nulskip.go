// Package nulskip drops the NUL bytes that can lead a log file.
package nulskip

import "io"

type reader struct {
	r       io.Reader
	started bool
}

// NewReader returns r without its leading NUL bytes. Logrotate's copytruncate
// leaves such a hole when the server does not append to the truncated file.
func NewReader(r io.Reader) io.Reader { return &reader{r: r} }

func (r *reader) Read(p []byte) (int, error) {
	for {
		n, err := r.r.Read(p)
		if r.started {
			return n, err
		}
		i := 0
		for i < n && p[i] == 0 {
			i++
		}
		if i < n {
			r.started = true
			return copy(p, p[i:n]), err
		}
		if err != nil || n == 0 {
			return 0, err
		}
	}
}
