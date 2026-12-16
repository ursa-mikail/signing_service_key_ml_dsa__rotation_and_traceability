package service

// Continuity & traceability layer.
//
//   signing service continuity    = we can keep producing signatures during rotation / failover
//   signature validation continuity = signatures made under old keys stay verifiable afterwards
//
// Everything here is READ-ONLY with respect to keys (it never changes a key state) except the small
// consumer registry. It answers four questions people actually ask:
//   1. "Who relies on the trust bundle, and have they caught up?"          -> Consumers / Readiness
//   2. "What happens if I rotate / retire / revoke this key?"              -> KeyImpact
//   3. "What do I need to know or do right now?"                           -> Notices
//   4. "For this signature: which key, was it valid then, is it OK now?"   -> TraceSignature
// The API is JSON over REST (see httpapi); it has no gRPC twin in this release.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	pb "mldsasigner/gen/signer/v1"
	"mldsasigner/internal/store"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ---- consumer identity on the request ----------------------------------------------------------

type consumerKey struct{}

var consumerRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// WithConsumer attaches the verifier's self-declared name (X-Consumer / x-consumer). Invalid names are dropped.
func WithConsumer(ctx context.Context, name string) context.Context {
	name = strings.TrimSpace(name)
	if !consumerRe.MatchString(name) {
		return ctx
	}
	return context.WithValue(ctx, consumerKey{}, name)
}
func consumerOf(ctx context.Context) string { s, _ := ctx.Value(consumerKey{}).(string); return s }

// ---- consumers -------------------------------------------------------------------------------------

type ConsumerView struct {
	Name            string     `json:"name"`
	Kind            string     `json:"kind"`
	Contact         string     `json:"contact"`
	Description     string     `json:"description"`
	AutoRegistered  bool       `json:"auto_registered"`
	RegisteredAt    time.Time  `json:"registered_at"`
	LastSeenAt      *time.Time `json:"last_seen_at"`
	LastSeenVersion int64      `json:"last_seen_version"`
	FetchCount      int64      `json:"fetch_count"`
	// Status: current | behind | stale | never_fetched
	Status string `json:"status"`
	// Detail is one plain sentence telling the operator what is going on.
	Detail string `json:"detail"`
}

func (s *Service) consumerView(c store.Consumer, required int64, now time.Time) ConsumerView {
	v := ConsumerView{Name: c.Name, Kind: c.Kind, Contact: c.Contact, Description: c.Description, AutoRegistered: c.AutoRegistered,
		RegisteredAt: c.RegisteredAt, LastSeenAt: c.LastSeenAt, LastSeenVersion: c.LastSeenVersion, FetchCount: c.FetchCount}
	switch {
	case c.LastSeenAt == nil:
		v.Status, v.Detail = "never_fetched", "registered but has never fetched the trust bundle"
	case now.Sub(*c.LastSeenAt) > s.cfg.TrustTTL:
		v.Status, v.Detail = "stale", fmt.Sprintf("last fetch was %s ago: its copy of the bundle has expired, so it is failing closed", now.Sub(*c.LastSeenAt).Round(time.Minute))
	case c.LastSeenVersion < required:
		v.Status, v.Detail = "behind", fmt.Sprintf("holds trust version %d; version %d is needed", c.LastSeenVersion, required)
	default:
		v.Status, v.Detail = "current", fmt.Sprintf("holds trust version %d", c.LastSeenVersion)
	}
	return v
}

type ConsumerInput struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Contact     string `json:"contact"`
	Description string `json:"description"`
}

func (s *Service) RegisterConsumer(ctx context.Context, in ConsumerInput) (*ConsumerView, error) {
	c := callerOf(ctx)
	in.Name = strings.TrimSpace(in.Name)
	if !consumerRe.MatchString(in.Name) {
		return nil, bad("consumer name must be 1-63 characters: letters, digits, '.', '_' or '-'")
	}
	if in.Kind == "" {
		in.Kind = "verifier"
	}
	if len(in.Contact) > 200 || len(in.Description) > 500 || len(in.Kind) > 40 {
		return nil, bad("contact ≤200, description ≤500, kind ≤40 characters")
	}
	err := s.st.RegisterConsumer(ctx, store.Consumer{Name: in.Name, Kind: in.Kind, Contact: in.Contact, Description: in.Description, RegisteredBy: c.Actor},
		store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: "CONSUMER_REGISTERED", SubjectType: "consumer", SubjectID: in.Name,
			Details: map[string]any{"kind": in.Kind, "contact": in.Contact}})
	if err != nil {
		return nil, internalErr(err)
	}
	all, err := s.consumerViews(ctx, 0)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].Name == in.Name {
			return &all[i], nil
		}
	}
	return nil, internalErr(errors.New("registered consumer vanished"))
}

func (s *Service) RemoveConsumer(ctx context.Context, name string) error {
	c := callerOf(ctx)
	err := s.st.RemoveConsumer(ctx, name, store.AuditInput{Actor: c.Actor, ClientAddr: c.Addr, Action: "CONSUMER_REMOVED", SubjectType: "consumer", SubjectID: name, Details: map[string]any{}})
	if errors.Is(err, store.ErrNotFound) {
		return status.Errorf(codes.NotFound, "consumer %q not found", name)
	}
	if err != nil {
		return internalErr(err)
	}
	return nil
}

// consumerViews returns every consumer judged against `required` (0 = the current trust version).
func (s *Service) consumerViews(ctx context.Context, required int64) ([]ConsumerView, error) {
	if required == 0 {
		v, _, err := s.st.TrustState(ctx)
		if err != nil {
			return nil, internalErr(err)
		}
		required = v
	}
	cs, err := s.st.ListConsumers(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	now := time.Now().UTC()
	out := make([]ConsumerView, 0, len(cs))
	for _, c := range cs {
		out = append(out, s.consumerView(c, required, now))
	}
	return out, nil
}

func (s *Service) ListConsumers(ctx context.Context) ([]ConsumerView, error) {
	return s.consumerViews(ctx, 0)
}

// ---- readiness: "is it safe to rotate now?" ----------------------------------------------------------

type PendingInfo struct {
	KeyID                 string    `json:"key_id"`
	PublishedTrustVersion int64     `json:"published_trust_version"`
	PublishedAt           time.Time `json:"published_at"`
	AgeSeconds            int64     `json:"age_seconds"`
}

type Readiness struct {
	TrustVersion          int64          `json:"trust_version"`
	Pending               *PendingInfo   `json:"pending"`
	RequiredVersion       int64          `json:"required_version"`
	Consumers             []ConsumerView `json:"consumers"`
	Current               int            `json:"current"`
	NotReady              int            `json:"not_ready"`
	Total                 int            `json:"total"`
	MinPublishLeadSeconds int64          `json:"min_publish_lead_seconds"`
	LeadRemainingSeconds  int64          `json:"lead_remaining_seconds"`
	// Verdict: safe | wait | unknown | no_pending
	Verdict string `json:"verdict"`
	Message string `json:"message"`
}

func (s *Service) Readiness(ctx context.Context) (*Readiness, error) {
	ver, _, err := s.st.TrustState(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	r := &Readiness{TrustVersion: ver, RequiredVersion: ver, MinPublishLeadSeconds: int64(s.cfg.MinPublishLead.Seconds())}
	if id, _ := s.st.OldestPending(ctx); id != "" {
		lc, err := s.st.GetLifecycle(ctx, id)
		if err == nil {
			p := &PendingInfo{KeyID: id, PublishedTrustVersion: lc.PublishedTrustVersion, PublishedAt: lc.PublishedAt, AgeSeconds: int64(time.Since(lc.PublishedAt).Seconds())}
			r.Pending = p
			if lc.PublishedTrustVersion > 0 {
				r.RequiredVersion = lc.PublishedTrustVersion
			}
			if rem := s.cfg.MinPublishLead - time.Since(lc.PublishedAt); rem > 0 {
				r.LeadRemainingSeconds = int64(rem.Seconds()) + 1
			}
		}
	}
	if r.Consumers, err = s.consumerViews(ctx, r.RequiredVersion); err != nil {
		return nil, err
	}
	var late []string
	for _, c := range r.Consumers {
		if c.Status == "current" {
			r.Current++
		} else {
			late = append(late, c.Name)
		}
	}
	r.Total, r.NotReady = len(r.Consumers), len(late)
	switch {
	case r.Pending == nil:
		r.Verdict, r.Message = "no_pending", "No next key is published yet. Publish one first, so verifiers can learn it before it signs anything."
	case r.Total == 0:
		r.Verdict, r.Message = "unknown", "No verifiers are registered, so nobody can be checked. Have each verifier fetch the bundle with an X-Consumer name (or register it on the Verifiers page)."
	case r.NotReady > 0:
		r.Verdict, r.Message = "wait", fmt.Sprintf("%d of %d verifiers do not yet hold trust version %d (which lists %s): %s.", r.NotReady, r.Total, r.RequiredVersion, r.Pending.KeyID, strings.Join(late, ", "))
	case r.LeadRemainingSeconds > 0:
		r.Verdict, r.Message = "wait", fmt.Sprintf("All %d verifiers have the new key, but the minimum publish lead time has %s left.", r.Total, (time.Duration(r.LeadRemainingSeconds)*time.Second).Round(time.Second))
	default:
		r.Verdict, r.Message = "safe", fmt.Sprintf("All %d verifiers hold trust version %d, which lists %s. Rotation will not surprise anyone.", r.Total, r.RequiredVersion, r.Pending.KeyID)
	}
	return r, nil
}

// ---- impact preview ------------------------------------------------------------------------------------

type KeyImpactReport struct {
	KeyID            string              `json:"key_id"`
	Action           string              `json:"action"`
	State            string              `json:"state"`
	IsPrimary        bool                `json:"is_primary"`
	SignaturesTotal  int64               `json:"signatures_total"`
	SignaturesLast30 int64               `json:"signatures_last_30d"`
	LastSignedAt     *time.Time          `json:"last_signed_at"`
	Services         []store.CountedName `json:"services"`
	Actors           []store.CountedName `json:"actors"`
	// Only for action=revoke with compromiseSince: how many signatures would be distrusted.
	SignaturesDistrusted int64    `json:"signatures_distrusted"`
	PendingKeyID         string   `json:"pending_key_id"`
	VerifiersNotReady    int      `json:"verifiers_not_ready"`
	Consequences         []string `json:"consequences"`
	Warnings             []string `json:"warnings"`
}

func (s *Service) KeyImpact(ctx context.Context, keyID, action string, compromiseSince *time.Time) (*KeyImpactReport, error) {
	if action != "retire" && action != "revoke" && action != "rotate" {
		return nil, bad("action must be retire, revoke or rotate")
	}
	row, _, err := s.loadKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	k := row.Info
	im, err := s.st.KeyImpact(ctx, keyID, compromiseSince)
	if err != nil {
		return nil, internalErr(err)
	}
	rd, err := s.Readiness(ctx)
	if err != nil {
		return nil, err
	}
	r := &KeyImpactReport{KeyID: keyID, Action: action, State: stateName(k.State), IsPrimary: k.IsPrimary, SignaturesTotal: im.Total, SignaturesLast30: im.Last30d,
		Services: im.Services, Actors: im.Actors, Consequences: []string{}, Warnings: []string{}}
	if im.LastSignedAt != nil {
		r.LastSignedAt = im.LastSignedAt
	}
	if rd.Pending != nil {
		r.PendingKeyID = rd.Pending.KeyID
	}
	r.VerifiersNotReady = rd.NotReady
	if r.Services == nil {
		r.Services = []store.CountedName{}
	}
	if r.Actors == nil {
		r.Actors = []store.CountedName{}
	}
	cons, warn := &r.Consequences, &r.Warnings
	add := func(l *[]string, f string, a ...any) { *l = append(*l, fmt.Sprintf(f, a...)) }

	switch action {
	case "rotate":
		if k.State != pb.KeyState_KEY_STATE_PENDING {
			add(warn, "Only a PENDING key can be promoted; this key is %s.", r.State)
			break
		}
		add(cons, "%s becomes the primary: callers that omit key_id switch to it automatically.", keyID)
		add(cons, "The previous primary keeps signing during the overlap, then becomes verify-only. Nothing already signed is affected.")
		if rd.Verdict == "wait" {
			add(warn, "%s", rd.Message)
		} else if rd.Verdict == "unknown" {
			add(warn, "%s", rd.Message)
		} else if rd.Verdict == "safe" {
			add(cons, "%s", rd.Message)
		}
	case "retire":
		add(cons, "%d existing signatures stay valid forever: a retired key is verify-only.", im.Total)
		if k.IsPrimary {
			add(warn, "This is the PRIMARY key. Signing stops until a pending key is promoted.")
			if r.PendingKeyID == "" {
				add(warn, "No pending key exists. Create one first, then promote it with overlap 0.")
			}
		}
		if k.State == pb.KeyState_KEY_STATE_RETIRING {
			add(cons, "Ends the overlap now: callers that pinned this key will start failing.")
		}
		if im.Last30d > 0 {
			add(warn, "%d signatures were made with this key in the last 30 days; callers that pin it by id will break.", im.Last30d)
		}
	case "revoke":
		if compromiseSince == nil {
			add(warn, "No compromise start time given: ALL %d signatures from this key will be distrusted.", im.Total)
		} else {
			r.SignaturesDistrusted = im.SinceCompromise
			add(cons, "%d signatures made on/after %s will be distrusted and should be re-signed with a new key.", im.SinceCompromise, compromiseSince.UTC().Format(time.RFC3339))
			add(cons, "%d earlier signatures stay trusted.", im.Total-im.SinceCompromise)
		}
		if k.IsPrimary {
			add(warn, "This is the PRIMARY key. Signing stops until a pending key is promoted (rotate with overlap 0).")
			if r.PendingKeyID == "" {
				add(warn, "No pending key exists. Create one first.")
			}
		}
		add(cons, "Verifiers must fetch the new trust bundle to learn about the revocation; until they do they still trust this key.")
		if rd.Total > 0 {
			add(cons, "%d registered verifiers will need to refresh.", rd.Total)
		}
	}
	if len(im.Services) > 0 && action != "rotate" {
		names := make([]string, 0, len(im.Services))
		for _, sv := range im.Services {
			names = append(names, sv.Name)
		}
		add(cons, "Services that used this key: %s.", strings.Join(names, ", "))
	}
	return r, nil
}

// ---- notices ---------------------------------------------------------------------------------------------

type Notice struct {
	ID       string     `json:"id"`
	Severity string     `json:"severity"` // critical | warning | info
	Kind     string     `json:"kind"`
	Title    string     `json:"title"`
	Detail   string     `json:"detail"`
	Action   string     `json:"action"`
	Deadline *time.Time `json:"deadline,omitempty"`
	KeyID    string     `json:"key_id,omitempty"`
	Page     string     `json:"page,omitempty"` // UI page that resolves it
}

type Change struct {
	Seq     int64     `json:"seq"`
	Time    time.Time `json:"time"`
	Actor   string    `json:"actor"`
	Action  string    `json:"action"`
	Subject string    `json:"subject"`
	Summary string    `json:"summary"`
	Meaning string    `json:"meaning"`
}

type NoticeFeed struct {
	Now      time.Time `json:"now"`
	Critical int       `json:"critical"`
	Warning  int       `json:"warning"`
	Info     int       `json:"info"`
	Notices  []Notice  `json:"notices"`
	Changes  []Change  `json:"changes"`
}

var warnDays = []int{30, 7, 1}

func humanDur(d time.Duration) string {
	switch {
	case d < 0:
		return "overdue by " + humanDur(-d)
	case d < 2*time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < 2*time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

func (s *Service) Notices(ctx context.Context) (*NoticeFeed, error) {
	now := time.Now().UTC()
	f := &NoticeFeed{Now: now, Notices: []Notice{}, Changes: []Change{}}
	push := func(n Notice) { f.Notices = append(f.Notices, n) }
	rows, err := s.st.ListKeys(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	prim, _ := s.st.Primary(ctx)
	rd, err := s.Readiness(ctx)
	if err != nil {
		return nil, err
	}
	rot, err := s.st.GetRotation(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	var primary *pb.KeyInfo
	hasPending := rd.Pending != nil
	for _, r := range rows {
		k := s.view(r, prim)
		if k.IsPrimary {
			primary = k
		}
	}

	// 1 signing availability
	if primary == nil && len(rows) > 0 {
		a := "Create a key (Keys page)."
		if hasPending {
			a = "Promote " + rd.Pending.KeyID + " (Keys → Make primary, overlap 0)."
		}
		push(Notice{ID: "no-primary", Severity: "critical", Kind: "signing_down", Title: "Signing is unavailable: there is no primary key",
			Detail: "The primary key was retired or revoked and nothing has replaced it. Sign calls fail loudly rather than use a distrusted key.", Action: a, Page: "keys"})
	}
	// 2 halted
	if rot.Halted {
		n := Notice{ID: "halted", Severity: "warning", Kind: "rotation_halted", Title: "Key rotation is HALTED",
			Detail: fmt.Sprintf("Halted by %s: %s. Signing continues with the current primary; no rotation (automatic or manual) will happen.", rot.HaltedBy, rot.HaltedReason),
			Action: "Resume rotation when the incident or freeze is over.", Page: "rotation"}
		push(n)
	}
	// 3 rotation due (30 / 7 / 1 day thresholds)
	var due *time.Time
	dueWhy := ""
	switch {
	case rot.Mode == "auto" && !rot.Halted && rot.NextRotationAt != nil:
		due, dueWhy = rot.NextRotationAt, "scheduled automatic rotation"
	case s.cfg.KeyMaxAge > 0 && primary != nil && primary.SigningNotBefore != nil:
		t := primary.SigningNotBefore.AsTime().Add(s.cfg.KeyMaxAge)
		due, dueWhy = &t, fmt.Sprintf("the primary key reaches its maximum age (%s)", humanDur(s.cfg.KeyMaxAge))
	}
	if due != nil {
		left := due.Sub(now)
		sev := ""
		switch {
		case left < 0:
			sev = "critical"
		case left <= 24*time.Hour:
			sev = "warning"
		default:
			for _, d := range warnDays {
				if left <= time.Duration(d)*24*time.Hour {
					sev = "info"
				}
			}
		}
		if sev != "" && !(rot.Mode == "auto" && !rot.Halted) { // auto mode rotates by itself; only tell, don't nag
			a := "Publish the next key now so verifiers have time to learn it."
			if hasPending {
				a = "Next key " + rd.Pending.KeyID + " is already published; rotate when verifiers are ready."
			}
			push(Notice{ID: "rotation-due", Severity: sev, Kind: "rotation_due", Title: "Rotation due in " + humanDur(left), Detail: "Due because of " + dueWhy + ".", Action: a, Deadline: due, Page: "rotation"})
		} else if sev != "" {
			push(Notice{ID: "rotation-due", Severity: "info", Kind: "rotation_due", Title: "Automatic rotation in " + humanDur(left),
				Detail: "Scheduled rotation will promote the pending key and publish the next one.", Action: "Nothing to do. Check that verifiers are current (Verifiers page).", Deadline: due, Page: "consumers"})
		}
		if !hasPending && left <= 30*24*time.Hour {
			push(Notice{ID: "no-next-key", Severity: "warning", Kind: "publish_next", Title: "No next key is published",
				Detail: "A rotation is coming but no pending key exists yet. Verifiers can only trust a key they have already seen.", Action: "Keys → Generate key (it appears as Pending).", Page: "keys"})
		}
	}
	// 4 pending key readiness
	if hasPending && rd.Total > 0 && rd.Verdict == "wait" {
		push(Notice{ID: "pending-not-ready", Severity: "warning", Kind: "verifiers_behind", KeyID: rd.Pending.KeyID, Title: fmt.Sprintf("%d of %d verifiers have not seen the next key", rd.NotReady, rd.Total),
			Detail: rd.Message, Action: "Ask them to re-fetch the trust bundle, or wait before rotating.", Page: "consumers"})
	}
	// 5 retiring keys
	for _, r := range rows {
		k := s.view(r, prim)
		if k.State == pb.KeyState_KEY_STATE_RETIRING && k.SigningNotAfter != nil {
			end := k.SigningNotAfter.AsTime()
			sev := "info"
			if end.Sub(now) < time.Hour {
				sev = "warning"
			}
			push(Notice{ID: "retiring-" + k.KeyId, Severity: sev, Kind: "overlap_ending", KeyID: k.KeyId, Title: fmt.Sprintf("Old key %s stops signing in %s", k.KeyId, humanDur(end.Sub(now))),
				Detail: "It is in its overlap window. Callers that pinned this key still work, with a warning. Existing signatures stay valid.",
				Action: "Switch pinned callers to the primary key, or omit key_id.", Deadline: &end, Page: "keys"})
		}
		// 6 recent revocations
		if k.State == pb.KeyState_KEY_STATE_REVOKED && k.RevokedAt != nil && now.Sub(k.RevokedAt.AsTime()) < 30*24*time.Hour {
			w := "No compromise window was recorded: every signature from this key is distrusted."
			if k.CompromiseWindowStart != nil {
				w = "Signatures made on/after " + k.CompromiseWindowStart.AsTime().Format(time.RFC3339) + " are distrusted; earlier ones stay trusted."
			}
			push(Notice{ID: "revoked-" + k.KeyId, Severity: "warning", Kind: "key_revoked", KeyID: k.KeyId, Title: "Key " + k.KeyId + " was revoked",
				Detail: "Reason: " + k.RevokeReason + ". " + w, Action: "Re-sign anything made inside the compromise window, and confirm verifiers fetched the new bundle.", Page: "signatures"})
		}
	}
	// 7 verifiers: stale (failing closed) or never fetched
	for _, c := range rd.Consumers {
		switch c.Status {
		case "stale":
			push(Notice{ID: "consumer-stale-" + c.Name, Severity: "critical", Kind: "verifier_stale", Title: c.Name + " is failing closed", Detail: c.Name + ": " + c.Detail + ".", Action: "Make it fetch the trust bundle again.", Page: "consumers"})
		case "never_fetched":
			push(Notice{ID: "consumer-never-" + c.Name, Severity: "info", Kind: "verifier_silent", Title: c.Name + " has never fetched the bundle", Detail: c.Detail + ".", Action: "Point it at the bundle and send X-Consumer: " + c.Name + ".", Page: "consumers"})
		}
	}
	if rd.Total == 0 && len(rows) > 0 {
		push(Notice{ID: "no-consumers", Severity: "info", Kind: "no_verifiers", Title: "No verifiers are registered",
			Detail: "Without a registry the service cannot tell who is affected by a rotation or revocation.", Action: "Register verifiers on the Verifiers page, or have them fetch the bundle with an X-Consumer header.", Page: "consumers"})
	}
	order := map[string]int{"critical": 0, "warning": 1, "info": 2}
	sort.SliceStable(f.Notices, func(i, j int) bool { return order[f.Notices[i].Severity] < order[f.Notices[j].Severity] })
	for _, n := range f.Notices {
		switch n.Severity {
		case "critical":
			f.Critical++
		case "warning":
			f.Warning++
		default:
			f.Info++
		}
	}
	// what changed lately
	ch, err := s.st.RecentChanges(ctx, 20)
	if err != nil {
		return nil, internalErr(err)
	}
	for _, c := range ch {
		f.Changes = append(f.Changes, describeChange(c))
	}
	return f, nil
}

func describeChange(c store.Change) Change {
	x := Change{Seq: c.Seq, Time: c.TS.UTC(), Actor: c.Actor, Action: c.Action, Subject: c.SubjectID}
	switch c.Action {
	case "KEY_CREATED":
		x.Summary, x.Meaning = "Key "+c.SubjectID+" created", "If it is pending, verifiers should fetch the bundle now so they know it before it signs."
	case "KEY_ROTATED":
		x.Summary, x.Meaning = "Key "+c.SubjectID+" became the primary", "Callers that omit key_id switched automatically. The previous key signs only until its overlap ends."
	case "KEY_RETIRED":
		x.Summary, x.Meaning = "Key "+c.SubjectID+" retired", "Verify-only from now on. Its signatures stay valid."
	case "KEY_REVOKED":
		x.Summary, x.Meaning = "Key "+c.SubjectID+" revoked", "Signatures inside the compromise window are distrusted. Verifiers must refresh."
	case "ROTATION_HALTED":
		x.Summary, x.Meaning = "Rotation halted", "No rotation will happen until it is resumed. Signing continues."
	case "ROTATION_RESUMED":
		x.Summary, x.Meaning = "Rotation resumed", "Scheduled rotation is active again."
	case "ROTATION_POLICY_CHANGED":
		x.Summary, x.Meaning = "Rotation policy changed", "Check the next rotation time on the Rotation page."
	case "CONSUMER_REGISTERED":
		x.Summary, x.Meaning = "Verifier "+c.SubjectID+" registered", "It will now be included in rotation readiness checks."
	case "CONSUMER_REMOVED":
		x.Summary, x.Meaning = "Verifier "+c.SubjectID+" removed", "It is no longer counted in readiness checks."
	}
	return x
}
