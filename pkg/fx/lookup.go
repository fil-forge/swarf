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
		// Repeated Accept field lines are one comma-separated list.
		mediaType, ok := negotiateMediaType(strings.Join(c.Request().Header.Values(echo.HeaderAccept), ","))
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
			// The link is only a query, which resolves against the URL the
			// client requested, so it stays right behind a proxy that serves
			// Swarf under a path prefix and strips it before forwarding.
			header.Set("Link", fmt.Sprintf(`<?after=%s&limit=%d>; rel="next"`, next, limit))
		}
		etag := listETag(records, after, more, mediaType)
		header.Set(echo.HeaderCacheControl, "no-cache")
		header.Set("ETag", etag)
		if etagMatches(strings.Join(c.Request().Header.Values("If-None-Match"), ","), etag) {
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
// header. Each media type takes the quality of the most specific range in the
// header that matches it: the type itself, then application/*, then */*. The
// type with the higher quality wins; at equal quality, the one a more specific
// range names wins, so naming DAG-CBOR beside */* asks for it, and otherwise
// DAG-JSON wins. It reports false when the header accepts neither, including
// when it gives both q=0.
func negotiateMediaType(accept string) (string, bool) {
	if strings.TrimSpace(accept) == "" {
		return mediaTypeDagJSON, true
	}
	// quality[i] is the quality the most specific matching range gives
	// mediaTypes[i], and specificity[i] how specific that range is: 0 for
	// none, 1 for */*, 2 for application/*, 3 for the type itself.
	mediaTypes := [2]string{mediaTypeDagJSON, mediaTypeDagCBOR}
	var quality [2]float64
	var specificity [2]int
	for part := range strings.SplitSeq(accept, ",") {
		params := strings.Split(part, ";")
		mediaRange := strings.ToLower(strings.TrimSpace(params[0]))
		q := 1.0
		// Any parameter but the weight q is part of the range, and neither
		// type is served with parameters, so such a range matches neither.
		parameterized := false
		for _, param := range params[1:] {
			name, value, _ := strings.Cut(param, "=")
			if !strings.EqualFold(strings.TrimSpace(name), "q") {
				parameterized = true
				continue
			}
			if parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil {
				q = parsed
			}
		}
		if parameterized {
			continue
		}
		for i, mediaType := range mediaTypes {
			var level int
			switch mediaRange {
			case mediaType:
				level = 3
			case "application/*":
				level = 2
			case "*/*":
				level = 1
			default:
				continue
			}
			if level > specificity[i] {
				quality[i], specificity[i] = q, level
			}
		}
	}
	best := 0
	if quality[1] > quality[0] || (quality[1] == quality[0] && specificity[1] > specificity[0]) {
		best = 1
	}
	if quality[best] <= 0 {
		return "", false
	}
	return mediaTypes[best], true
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
