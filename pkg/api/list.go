//go:build !swarfcodegen

package api

import (
	"bufio"
	"errors"
	"fmt"
	"io"

	jsg "github.com/alanshaw/dag-json-gen"
	cbg "github.com/whyrusleeping/cbor-gen"
)

// maxListLength bounds how many records ReadRevocationsDagJSON and
// ReadRevocationsCBOR accept in one list. A page from Swarf holds far fewer.
const maxListLength = 8192

// WriteRevocationsDagJSON writes revocations to w as a DAG-JSON array.
func WriteRevocationsDagJSON(w io.Writer, revocations []Revocation) error {
	jw := jsg.NewDagJsonWriter(w)
	if err := jw.WriteArrayOpen(); err != nil {
		return err
	}
	for i := range revocations {
		if i > 0 {
			if err := jw.WriteComma(); err != nil {
				return err
			}
		}
		if err := revocations[i].MarshalDagJSON(jw); err != nil {
			return fmt.Errorf("encoding revocation %d: %w", i, err)
		}
	}
	return jw.WriteArrayClose()
}

// ReadRevocationsDagJSON reads a DAG-JSON array of revocations from r.
func ReadRevocationsDagJSON(r io.Reader) (revocations []Revocation, err error) {
	jr := jsg.NewDagJsonReader(r)
	defer func() {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
	}()
	if err := jr.ReadArrayOpen(); err != nil {
		return nil, err
	}
	revocations = []Revocation{}
	closed, err := jr.PeekArrayClose()
	if err != nil {
		return nil, err
	}
	if closed {
		return revocations, jr.ReadArrayClose()
	}
	for {
		if len(revocations) == maxListLength {
			return nil, fmt.Errorf("revocation list exceeds %d records", maxListLength)
		}
		var revocation Revocation
		if err := revocation.UnmarshalDagJSON(jr); err != nil {
			return nil, fmt.Errorf("decoding revocation %d: %w", len(revocations), err)
		}
		if err := revocation.Validate(); err != nil {
			return nil, fmt.Errorf("revocation %d: %w", len(revocations), err)
		}
		revocations = append(revocations, revocation)
		closed, err := jr.ReadArrayCloseOrComma()
		if err != nil {
			return nil, err
		}
		if closed {
			return revocations, nil
		}
	}
}

// WriteRevocationsCBOR writes revocations to w as a DAG-CBOR array.
func WriteRevocationsCBOR(w io.Writer, revocations []Revocation) error {
	cw := cbg.NewCborWriter(w)
	if err := cw.WriteMajorTypeHeader(cbg.MajArray, uint64(len(revocations))); err != nil {
		return err
	}
	for i := range revocations {
		if err := revocations[i].MarshalCBOR(cw); err != nil {
			return fmt.Errorf("encoding revocation %d: %w", i, err)
		}
	}
	return nil
}

// ReadRevocationsCBOR reads a DAG-CBOR array of revocations from r.
func ReadRevocationsCBOR(r io.Reader) ([]Revocation, error) {
	cr := cbg.NewCborReader(bufio.NewReader(r))
	maj, n, err := cr.ReadHeader()
	if err != nil {
		return nil, err
	}
	if maj != cbg.MajArray {
		return nil, fmt.Errorf("revocation list is CBOR major type %d, not an array", maj)
	}
	if n > maxListLength {
		return nil, fmt.Errorf("revocation list exceeds %d records", maxListLength)
	}
	revocations := make([]Revocation, n)
	for i := range revocations {
		if err := revocations[i].UnmarshalCBOR(cr); err != nil {
			return nil, fmt.Errorf("decoding revocation %d: %w", i, err)
		}
		if err := revocations[i].Validate(); err != nil {
			return nil, fmt.Errorf("revocation %d: %w", i, err)
		}
	}
	return revocations, nil
}

// Validate reports an error if r lacks a field every revocation has: the
// revoked delegation's CID, the revocation invocation, and a path witness
// ending with the revoked delegation, and the time it was recorded. A field left out of the encoding, or
// null, decodes to its zero value, which these checks catch before anything
// reads it.
func (r Revocation) Validate() error {
	if !r.Revoke.Defined() {
		return errors.New("no revoked delegation")
	}
	if r.Cause == nil {
		return errors.New("no revocation invocation")
	}
	if len(r.Path) == 0 {
		return errors.New("no path witness")
	}
	for i, witness := range r.Path {
		if witness == nil {
			return fmt.Errorf("no delegation at path index %d", i)
		}
	}
	if r.Path[len(r.Path)-1].Link() != r.Revoke {
		return errors.New("path witness does not end with the revoked delegation")
	}
	for i, proof := range r.Proof {
		if proof == nil {
			return fmt.Errorf("no delegation at proof index %d", i)
		}
	}
	// A recorded_at left out of the encoding decodes to the zero time, which
	// no encoded value produces: 0 is the Unix epoch.
	if r.RecordedAt.Time().IsZero() {
		return errors.New("no recording time")
	}
	return nil
}
