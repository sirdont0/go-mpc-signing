package eoa

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"
)

const maxFrame = 1 << 20
const phaseTimeout = 3 * time.Minute

type frame struct {
	Phase     string
	Seq       uint64
	Kind      string
	Broadcast bool
	Payload   []byte
}
type readResult struct {
	f   frame
	err error
}
type link struct {
	out            io.Writer
	in             <-chan readResult
	sent, received uint64
	bytes          uint64
	crashPhase     string
	fault          string
	faultSent      bool
}

// Anonymous inherited pipes connect exactly two lab processes. The parent has
// no protocol read endpoint after startup. This is not production mTLS.
func newLink(r io.Reader, w io.Writer) *link {
	ch := make(chan readResult, 32)
	go func() {
		defer close(ch)
		for {
			f, err := readFrame(r)
			ch <- readResult{f, err}
			if err != nil {
				return
			}
		}
	}()
	return &link{out: w, in: ch}
}
func readFrame(r io.Reader) (frame, error) {
	var f frame
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return f, err
	}
	if n == 0 || n > maxFrame {
		return f, errors.New("invalid frame size")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return f, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		return f, errors.New("invalid frame")
	}
	if d.Decode(new(any)) != io.EOF {
		return f, errors.New("trailing frame data")
	}
	canonical, err := json.Marshal(f)
	if err != nil || !bytes.Equal(canonical, b) {
		return f, errors.New("noncanonical frame")
	}
	return f, nil
}
func (l *link) send(phase, kind string, broadcast bool, payload []byte) error {
	l.sent++
	b, err := json.Marshal(frame{phase, l.sent, kind, broadcast, payload})
	if err != nil || len(b) > maxFrame {
		return errors.New("frame encoding failed")
	}
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(b)))
	if _, err = l.out.Write(h[:]); err != nil {
		return err
	}
	n, err := l.out.Write(b)
	if err != nil {
		return err
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	l.bytes += uint64(n + 4)
	// Test-only abrupt exit after the first protocol message in the selected phase.
	if kind == "protocol" && l.crashPhase != "" && (strings.HasSuffix(phase, "/"+l.crashPhase) || strings.Contains(phase, "/"+l.crashPhase+"/")) {
		os.Exit(42)
	}
	return nil
}
func (l *link) accept(rr readResult, phase string) (frame, error) {
	f := rr.f
	if rr.err != nil {
		return f, rr.err
	}
	if f.Phase != phase || f.Seq != l.received+1 {
		return f, errors.New("session or sequence mismatch")
	}
	l.received++
	if f.Kind != "protocol" && f.Kind != "done" && f.Kind != "nonce" {
		return f, errors.New("unexpected frame kind")
	}
	if (f.Kind == "done" && (len(f.Payload) != 0 || f.Broadcast)) || (f.Kind == "protocol" && len(f.Payload) == 0) || (f.Kind == "nonce" && (len(f.Payload) != 32 || f.Broadcast)) {
		return f, errors.New("unexpected frame payload")
	}
	return f, nil
}
func (l *link) barrier(phase string, peerDone bool, deadline <-chan time.Time) error {
	if err := l.send(phase, "done", false, nil); err != nil {
		return err
	}
	if peerDone {
		return nil
	}
	select {
	case rr, ok := <-l.in:
		if !ok {
			return io.EOF
		}
		f, err := l.accept(rr, phase)
		if err != nil {
			return err
		}
		if f.Kind != "done" {
			return errors.New("late protocol message")
		}
		return nil
	case <-deadline:
		return errors.New("peer barrier timeout")
	}
}
