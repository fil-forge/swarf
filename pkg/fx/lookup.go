package fx

import (
	"bytes"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/fil-forge/swarf/pkg/api"
	"github.com/fil-forge/swarf/pkg/store"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/fil-forge/ucantone/ucan/delegation"
	"github.com/fil-forge/ucantone/ucan/invocation"
	"github.com/ipfs/go-cid"
	"github.com/labstack/echo/v4"
)

// listPageSize is the most records one page of a delegation's revocations
// holds, and the size of a page when the request names none.
const listPageSize = 100

// The media types a list of revocations can be served as.
const (
	mediaTypeDagJSON = "application/vnd.ipld.dag-json"
	mediaTypeDagCBOR = "application/vnd.ipld.dag-cbor"
)

// listRevocationsHandler serves the revocations of the delegation :cid, in
// stream order, a page at a time. The after query parameter is the stream
// cursor of the last record the client has, and limit the most records the
// page holds. A Link header names the next page when more records follow.
//
// A delegation's list only grows, until the delegation expires and its
// records are removed, so a page is never cached without revalidation. Its
// ETag changes whenever the page's records change, or whether more follow.
func listRevocationsHandler(revocations store.RevocationStore) echo.HandlerFunc {
	return func(c echo.Context) error {
		revoked, err := cid.Decode(c.Param("cid"))
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid delegation CID")
		}
		var after store.Cursor
		if value := c.QueryParam("after"); value != "" {
			if after, err = store.ParseCursor(value); err != nil {
				return echo.NewHTTPError(http.StatusBadRequest, err.Error())
			}
		}
		limit := listPageSize
		if value := c.QueryParam("limit"); value != "" {
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 {
				return echo.NewHTTPError(http.StatusBadRequest, "limit must be a whole number of at least 1")
			}
			limit = min(n, listPageSize)
		}
		header := c.Response().Header()
		header.Set(echo.HeaderVary, echo.HeaderAccept)
		mediaType, ok := negotiateMediaType(c.Request().Header.Get(echo.HeaderAccept))
		if !ok {
			return echo.NewHTTPError(http.StatusNotAcceptable,
				fmt.Sprintf("revocations are served as %s or %s", mediaTypeDagJSON, mediaTypeDagCBOR))
		}

		// One record past the page says whether another page follows.
		records, err := revocations.List(c.Request().Context(), revoked, after, limit+1)
		if err != nil {
			return fmt.Errorf("listing revocations: %w", err)
		}
		more := len(records) > limit
		if more {
			records = records[:limit]
			next := records[len(records)-1].Cursor
			header.Set("Link", fmt.Sprintf(`<%s?after=%s&limit=%d>; rel="next"`, c.Request().URL.EscapedPath(), next, limit))
		}
		etag := listETag(records, after, more, mediaType)
		header.Set(echo.HeaderCacheControl, "no-cache")
		header.Set("ETag", etag)
		if etagMatches(c.Request().Header.Get("If-None-Match"), etag) {
			return c.NoContent(http.StatusNotModified)
		}

		values := make([]api.Revocation, len(records))
		for i, record := range records {
			if values[i], err = apiRevocation(record.RevocationRecord); err != nil {
				return err
			}
		}
		var body bytes.Buffer
		if mediaType == mediaTypeDagCBOR {
			err = api.WriteRevocationsCBOR(&body, values)
		} else {
			err = api.WriteRevocationsDagJSON(&body, values)
		}
		if err != nil {
			return fmt.Errorf("encoding revocations: %w", err)
		}
		return c.Blob(http.StatusOK, mediaType, body.Bytes())
	}
}

// negotiateMediaType picks the media type to serve a list as from an Accept
// header: DAG-CBOR when the client prefers it, otherwise DAG-JSON. It reports
// false when the header accepts neither. At equal quality, a type named
// outright beats a wildcard.
func negotiateMediaType(accept string) (string, bool) {
	if strings.TrimSpace(accept) == "" {
		return mediaTypeDagJSON, true
	}
	best, bestQ, bestExact := "", 0.0, false
	for part := range strings.SplitSeq(accept, ",") {
		params := strings.Split(part, ";")
		var candidate string
		exact := true
		switch strings.ToLower(strings.TrimSpace(params[0])) {
		case mediaTypeDagJSON:
			candidate = mediaTypeDagJSON
		case mediaTypeDagCBOR:
			candidate = mediaTypeDagCBOR
		case "*/*", "application/*":
			candidate, exact = mediaTypeDagJSON, false
		default:
			continue
		}
		q := 1.0
		for _, param := range params[1:] {
			name, value, ok := strings.Cut(param, "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(name), "q") {
				continue
			}
			if parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil {
				q = parsed
			}
		}
		if q > bestQ || (q == bestQ && exact && !bestExact) {
			best, bestQ, bestExact = candidate, q, exact
		}
	}
	if bestQ <= 0 {
		return "", false
	}
	return best, true
}

// listETag returns the entity tag of a page of a delegation's revocations.
// Records are only ever added to a delegation's list after its last one, or
// removed, so the number of records on the page, the cursor of its last, and
// whether more follow change whenever the page does.
func listETag(records []store.StreamRecord, after store.Cursor, more bool, mediaType string) string {
	last := after
	if len(records) > 0 {
		last = records[len(records)-1].Cursor
	}
	end := "end"
	if more {
		end = "more"
	}
	encoding := strings.TrimPrefix(mediaType, "application/vnd.ipld.")
	return fmt.Sprintf(`"%d.%s.%s.%s"`, len(records), last, end, encoding)
}

// etagMatches reports whether an If-None-Match header matches etag, comparing
// weakly as RFC 9110 requires.
func etagMatches(ifNoneMatch, etag string) bool {
	for candidate := range strings.SplitSeq(ifNoneMatch, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == etag {
			return true
		}
	}
	return false
}

// apiRevocation converts a stored record to the form a lookup returns.
// Swarf accepts only revocations whose subject is their issuer, so a record
// has no proof delegations.
func apiRevocation(record store.RevocationRecord) (api.Revocation, error) {
	cause, err := asInvocation(record.Cause)
	if err != nil {
		return api.Revocation{}, err
	}
	path := make([]*delegation.Delegation, len(record.Path))
	for i, witness := range record.Path {
		if path[i], err = asDelegation(witness); err != nil {
			return api.Revocation{}, fmt.Errorf("delegation at path index %d: %w", i, err)
		}
	}
	return api.Revocation{
		Revoke:     record.Revoke,
		Cause:      cause,
		Path:       path,
		Proof:      []*delegation.Delegation{},
		RecordedAt: api.Time(record.RecordedAt),
	}, nil
}

func asInvocation(inv ucan.Invocation) (*invocation.Invocation, error) {
	if concrete, ok := inv.(*invocation.Invocation); ok {
		return concrete, nil
	}
	data, err := invocation.Encode(inv)
	if err != nil {
		return nil, fmt.Errorf("encoding revocation cause: %w", err)
	}
	return invocation.Decode(data)
}

func asDelegation(dlg ucan.Delegation) (*delegation.Delegation, error) {
	if concrete, ok := dlg.(*delegation.Delegation); ok {
		return concrete, nil
	}
	data, err := delegation.Encode(dlg)
	if err != nil {
		return nil, fmt.Errorf("encoding delegation: %w", err)
	}
	return delegation.Decode(data)
}
