package service

// Find things: one search box over signatures, keys and verifiers, and "which key was in service at time T?".
// Search matches whatever a person would remember: a file name, a service, who signed it, a key label, a hash
// prefix, a request id, or roughly when it happened.

import (
	"context"
	"fmt"
	"strings"
	"time"

	pb "mldsasigner/gen/signer/v1"
)

type SearchHit struct {
	Type     string     `json:"type"` // signature | key | verifier
	ID       string     `json:"id"`
	Title    string     `json:"title"`
	Subtitle string     `json:"subtitle"`
	Time     *time.Time `json:"time,omitempty"`
	KeyID    string     `json:"key_id,omitempty"`
	State    string     `json:"state,omitempty"`
	Why      string     `json:"matched,omitempty"`
}

type SearchResult struct {
	Query          string      `json:"query"`
	From           *time.Time  `json:"from,omitempty"`
	To             *time.Time  `json:"to,omitempty"`
	Signatures     []SearchHit `json:"signatures"`
	SignatureTotal int         `json:"signature_total"`
	Keys           []SearchHit `json:"keys"`
	Verifiers      []SearchHit `json:"verifiers"`
	Hint           string      `json:"hint"`
}

func (s *Service) Search(ctx context.Context, q string, from, to *time.Time, limit int) (*SearchResult, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	q = strings.TrimSpace(q)
	terms := strings.Fields(q)
	if len(terms) > 6 {
		terms = terms[:6]
	}
	r := &SearchResult{Query: q, From: from, To: to, Signatures: []SearchHit{}, Keys: []SearchHit{}, Verifiers: []SearchHit{}}
	if q == "" && from == nil && to == nil {
		r.Hint = "Type a file name, service, person, key label, hash prefix or request id, or choose a date range."
		return r, nil
	}
	sigs, total, err := s.st.SearchSignatures(ctx, terms, from, to, limit)
	if err != nil {
		return nil, internalErr(err)
	}
	r.SignatureTotal = total
	for _, h := range sigs {
		t := h.Time.UTC()
		sub := fmt.Sprintf("%s · signed by %s with %s", h.Service, h.Actor, h.KeyID)
		if h.Service == "" {
			sub = fmt.Sprintf("signed by %s with %s", h.Actor, h.KeyID)
		}
		r.Signatures = append(r.Signatures, SearchHit{Type: "signature", ID: h.ID, Title: h.Name, Subtitle: sub, Time: &t, KeyID: h.KeyID})
	}

	// keys: in memory (there are few)
	rows, err := s.st.ListKeys(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	prim, _ := s.st.Primary(ctx)
	use, err := s.st.KeyUsage(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	for _, row := range rows {
		k := s.view(row, prim)
		hay := strings.ToLower(strings.Join([]string{k.KeyId, k.Label, k.FingerprintSha256, k.CreatedBy, stateName(k.State), strings.TrimPrefix(k.ParameterSet.String(), "ML_DSA_"), map[bool]string{true: "primary", false: ""}[k.IsPrimary]}, " "))
		ok := true
		for _, t := range terms {
			if !strings.Contains(hay, strings.ToLower(t)) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		u := use[k.KeyId]
		// date range: the key was allowed to sign, or actually signed, inside the range
		if from != nil || to != nil {
			inWin := windowOverlaps(k, from, to)
			inUse := u.First != nil && (to == nil || !u.First.After(*to)) && (from == nil || !u.Last.Before(*from))
			if !inWin && !inUse {
				continue
			}
		}
		sub := fmt.Sprintf("%s · %s", stateName(k.State), strings.TrimPrefix(k.ParameterSet.String(), "ML_DSA_"))
		if u.Count > 0 {
			sub += fmt.Sprintf(" · %d signatures, used %s → %s", u.Count, u.First.UTC().Format("2006-01-02"), u.Last.UTC().Format("2006-01-02"))
		} else {
			sub += " · not used yet"
		}
		title := k.KeyId
		if k.Label != "" {
			title = k.Label + " (" + k.KeyId + ")"
		}
		var t *time.Time
		if u.Last != nil {
			x := u.Last.UTC()
			t = &x
		}
		r.Keys = append(r.Keys, SearchHit{Type: "key", ID: k.KeyId, Title: title, Subtitle: sub, Time: t, KeyID: k.KeyId, State: stateName(k.State)})
		if len(r.Keys) >= limit {
			break
		}
	}

	// verifiers
	cs, err := s.st.ListConsumers(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	for _, c := range cs {
		hay := strings.ToLower(c.Name + " " + c.Kind + " " + c.Contact + " " + c.Description)
		ok := from == nil && to == nil
		for _, t := range terms {
			if !strings.Contains(hay, strings.ToLower(t)) {
				ok = false
			}
		}
		if len(terms) == 0 || !ok {
			continue
		}
		sub := c.Kind
		if c.LastSeenAt != nil {
			sub += " · last check-in " + c.LastSeenAt.UTC().Format("2006-01-02 15:04")
		}
		r.Verifiers = append(r.Verifiers, SearchHit{Type: "verifier", ID: c.Name, Title: c.Name, Subtitle: sub, Time: c.LastSeenAt})
	}
	if r.SignatureTotal+len(r.Keys)+len(r.Verifiers) == 0 {
		r.Hint = "Nothing matched. Try fewer words, part of a file name, a key label, the first characters of a hash, or widen the date range."
	}
	return r, nil
}

func windowOverlaps(k *pb.KeyInfo, from, to *time.Time) bool {
	if k.SigningNotBefore == nil {
		return false // pending: never allowed to sign
	}
	start := k.SigningNotBefore.AsTime()
	if to != nil && start.After(*to) {
		return false
	}
	if k.SigningNotAfter != nil && from != nil && k.SigningNotAfter.AsTime().Before(*from) {
		return false
	}
	return true
}

// ---- which key was in service at time T? ------------------------------------------------------------

type KeyAt struct {
	KeyID     string     `json:"key_id"`
	Label     string     `json:"label"`
	Role      string     `json:"role"` // primary | overlap
	From      *time.Time `json:"from"`
	Until     *time.Time `json:"until"`
	StateNow  string     `json:"state_now"`
	Signature int64      `json:"signatures_total"`
}

type KeysAtResult struct {
	Time    time.Time `json:"time"`
	Primary *KeyAt    `json:"primary"`
	Others  []KeyAt   `json:"also_allowed"`
	Message string    `json:"message"`
}

// KeysAt answers: on date T, which key was the primary signing key, and which other keys were still allowed to sign?
func (s *Service) KeysAt(ctx context.Context, t time.Time) (*KeysAtResult, error) {
	t = t.UTC()
	rows, err := s.st.ListKeys(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	prim, _ := s.st.Primary(ctx)
	byID := map[string]*pb.KeyInfo{}
	for _, row := range rows {
		k := s.view(row, prim)
		byID[k.KeyId] = k
	}
	res := &KeysAtResult{Time: t, Others: []KeyAt{}}
	for _, k := range byID {
		if k.SigningNotBefore == nil || k.SigningNotBefore.AsTime().After(t) {
			continue // not yet allowed to sign
		}
		if k.SigningNotAfter != nil && k.SigningNotAfter.AsTime().Before(t) {
			continue // window had closed
		}
		role := "primary"
		if k.SupersededBy != "" {
			if succ := byID[k.SupersededBy]; succ != nil && succ.SigningNotBefore != nil && !succ.SigningNotBefore.AsTime().After(t) {
				role = "overlap"
			}
		}
		x := KeyAt{KeyID: k.KeyId, Label: k.Label, Role: role, StateNow: stateName(k.State), Signature: k.SignatureCount}
		if k.SigningNotBefore != nil {
			f := k.SigningNotBefore.AsTime().UTC()
			x.From = &f
		}
		if k.SigningNotAfter != nil {
			u := k.SigningNotAfter.AsTime().UTC()
			x.Until = &u
		}
		if role == "primary" && res.Primary == nil {
			c := x
			res.Primary = &c
		} else {
			res.Others = append(res.Others, x)
		}
	}
	switch {
	case res.Primary == nil && len(res.Others) == 0:
		res.Message = "No key was allowed to sign at that time (it is before the first key was activated, or after every window closed)."
	case res.Primary != nil && len(res.Others) > 0:
		res.Message = fmt.Sprintf("%s was the primary key. %d older key(s) were still inside their overlap window.", res.Primary.KeyID, len(res.Others))
	case res.Primary != nil:
		res.Message = res.Primary.KeyID + " was the primary key."
	default:
		res.Message = "Only overlap keys were allowed to sign."
	}
	return res, nil
}
