package hopper

import (
	"context"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper/store"
)

// DiscoverySource configures an audited source revision. Scopes are exact
// PURL types prefixed by pkg:, or sha256. An empty config awards no badges.
type DiscoverySource struct {
	Operator             string   `json:"operator,omitempty"`
	Revision             string   `json:"revision"`
	Scopes               []string `json:"scopes"`
	FreshForSeconds      int64    `json:"fresh_for_seconds"`
	ClockSkewSeconds     int64    `json:"clock_skew_seconds"`
	TrustPublicationDate bool     `json:"trust_publication_date"`
	CompleteSnapshot     bool     `json:"complete_snapshot"`
}

// DiscoveryPolicy maps each approved source to its evidence and coverage rules.
type DiscoveryPolicy map[string]DiscoverySource

// DefaultDiscoveryPolicy returns the built-in monitored source policy used when
// HOPPER_DISCOVERY_SOURCES is unset. Operators can override it (or set "{}" to
// disable discovery) via HOPPER_DISCOVERY_SOURCES.
func DefaultDiscoveryPolicy() DiscoveryPolicy {
	const (
		freshHourly = 6 * 3600  // 6h budget for frequently polled feeds
		freshDaily  = 48 * 3600 // 48h budget for daily/slower feeds
		skew        = 60
	)
	return DiscoveryPolicy{
		"aikido": {
			Revision: "aikido-lists-v1", Operator: "aikido",
			Scopes: []string{
				"pkg:npm", "pkg:pypi", "pkg:nuget", "pkg:composer",
				"pkg:maven", "pkg:cargo", "pkg:gem", "pkg:golang",
			},
			FreshForSeconds: freshHourly, ClockSkewSeconds: skew, CompleteSnapshot: true,
		},
		"datadog": {
			Revision: "datadog-dataset-v1", Operator: "datadog",
			Scopes:          []string{"pkg:npm", "pkg:pypi"},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew, CompleteSnapshot: true,
		},
		"vsxsentry": {
			Revision: "vsxsentry-v1", Operator: "vsxsentry",
			Scopes:          []string{"pkg:vscode", "pkg:vscode-extension", "pkg:openvsx"},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew, CompleteSnapshot: true,
		},
		"vsmarketplace": {
			Revision: "vsmarketplace-v1", Operator: "microsoft",
			Scopes:          []string{"pkg:vscode", "pkg:vscode-extension"},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew, CompleteSnapshot: true,
		},
		"extsentry": {
			Revision: "extsentry-v1", Operator: "extsentry",
			Scopes:          []string{"pkg:chrome", "pkg:chrome-extension"},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew, CompleteSnapshot: true,
		},
		"malext": {
			Revision: "malext-v1", Operator: "malext",
			Scopes:          []string{"pkg:chrome", "pkg:chrome-extension"},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew, CompleteSnapshot: true,
		},
		"osv": {
			Revision: "osv-public-export-v1", Operator: "ossf-malpkgs",
			Scopes: []string{
				"pkg:npm", "pkg:pypi", "pkg:cargo", "pkg:golang", "pkg:maven",
				"pkg:nuget", "pkg:composer", "pkg:gem", "pkg:hex", "pkg:pub",
			},
			FreshForSeconds: freshHourly, ClockSkewSeconds: skew, TrustPublicationDate: true,
		},
		"ghsa": {
			Revision: "ghsa-malware-v1", Operator: "github-advisories",
			Scopes: []string{
				"pkg:npm", "pkg:pypi", "pkg:golang", "pkg:cargo", "pkg:gem", "pkg:maven",
				"pkg:nuget", "pkg:composer", "pkg:hex", "pkg:pub", "pkg:swift", "pkg:github",
			},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew, TrustPublicationDate: true,
		},
		"ossf": {
			Revision: "ossf-pr-v1", Operator: "ossf-malpkgs",
			Scopes: []string{
				"pkg:cargo", "pkg:golang", "pkg:maven", "pkg:npm", "pkg:nuget", "pkg:composer",
				"pkg:pypi", "pkg:gem", "pkg:vscode", "pkg:vscode-extension", "pkg:openvsx",
			},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew,
		},
		"bazaar": {
			Revision: "bazaar-recent-v1", Operator: "abuse.ch",
			Scopes:          []string{"sha256"},
			FreshForSeconds: freshHourly, ClockSkewSeconds: skew, TrustPublicationDate: true,
		},
		"malshare": {
			Revision: "malshare-24h-v1", Operator: "malshare",
			Scopes:          []string{"sha256"},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew,
		},
		"wordfence": {
			Revision: "wordfence-v1", Operator: "wordfence",
			Scopes:          []string{"pkg:wordpress"},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew,
		},
		"manifest": {
			Revision: "manifest-v1", Operator: "manifold-manifest",
			Scopes:          []string{"pkg:clawhub", "pkg:github"},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew,
		},
		"wormsign": {
			Revision: "wormsign-v1", Operator: "wormsign",
			Scopes:          []string{"pkg:npm", "pkg:pypi", "pkg:gem", "pkg:composer", "sha256"},
			FreshForSeconds: freshHourly, ClockSkewSeconds: skew, TrustPublicationDate: true,
		},
		"safedep": {
			Revision: "safedep-v1", Operator: "safedep",
			Scopes: []string{
				"pkg:npm", "pkg:pypi", "pkg:golang", "pkg:cargo", "pkg:gem",
				"pkg:maven", "pkg:nuget", "pkg:composer", "pkg:github",
			},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew, TrustPublicationDate: true,
		},
		"stepsecurity": {
			Revision: "stepsecurity-v1", Operator: "stepsecurity",
			Scopes:          []string{"pkg:npm"},
			FreshForSeconds: freshHourly, ClockSkewSeconds: skew, TrustPublicationDate: true,
		},
		"osm": {
			Revision: "osm-v1", Operator: "opensourcemalware",
			Scopes: []string{
				"pkg:npm", "pkg:pypi", "pkg:golang", "pkg:cargo", "pkg:gem", "pkg:maven",
				"pkg:nuget", "pkg:composer", "pkg:github", "pkg:git", "pkg:vscode",
				"pkg:vscode-extension", "pkg:openvsx", "pkg:oci",
			},
			FreshForSeconds: freshHourly, ClockSkewSeconds: skew, TrustPublicationDate: true,
		},
		"lpm": {
			Revision: "lpm-v1", Operator: "lpm",
			Scopes:          []string{"pkg:npm"},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew,
		},
		"bitbison": {
			Revision: "bitbison-v1", Operator: "bitbison",
			Scopes: []string{
				"pkg:cargo", "pkg:gem", "pkg:golang", "pkg:maven", "pkg:npm", "pkg:nuget",
				"pkg:openvsx", "pkg:pypi", "pkg:terraform", "pkg:vscode", "pkg:vscode-extension",
			},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew,
		},
		"kmsec": {
			Revision: "kmsec-v1", Operator: "kmsec",
			Scopes:          []string{"pkg:npm", "sha256"},
			FreshForSeconds: freshDaily, ClockSkewSeconds: skew, TrustPublicationDate: true,
		},
		"triage": {
			Revision: "triage-v1", Operator: "hatching-triage",
			Scopes:          []string{"sha256"},
			FreshForSeconds: freshHourly, ClockSkewSeconds: skew, TrustPublicationDate: true,
		},
	}
}

// Discovery is the current discovery decision and its supporting evidence.
type Discovery struct {
	Evidence    *store.SightingTiming `json:"evidence,omitempty"`
	DetectedAt  time.Time             `json:"detected_at,omitzero"`
	CheckedAt   time.Time             `json:"checked_at,omitzero"`
	ExpiresAt   time.Time             `json:"expires_at,omitzero"`
	Status      string                `json:"status"`
	Reason      string                `json:"reason,omitempty"`
	Scope       string                `json:"scope,omitempty"`
	Source      string                `json:"source,omitempty"`
	Sources     []string              `json:"sources,omitempty"`
	Disputes    []PublicationDispute  `json:"disputes,omitempty"`
	LeadSeconds int64                 `json:"lead_seconds,omitempty"`
}

// PublicationDispute explains how a claimed date conflicts with other evidence.
type PublicationDispute struct {
	Source   string               `json:"source"`
	Subject  string               `json:"subject"`
	Affected string               `json:"affected,omitempty"`
	URL      string               `json:"url,omitempty"`
	Reason   string               `json:"reason"`
	Timing   store.SightingTiming `json:"timing"`
}

// DiscoveryHashes names the artifacts in a batched discovery request.
type DiscoveryHashes struct {
	SHA256 []string `json:"sha256"`
}

// DiscoveryPoll identifies one traversal of an approved source revision.
type DiscoveryPoll struct {
	StartedAt time.Time `json:"started_at"`
	Source    string    `json:"source"`
	Revision  string    `json:"revision"`
}

// Assess compares the requested artifacts with the current authoritative ledger.
func (p DiscoveryPolicy) Assess(ctx context.Context, st *store.Store, hashes []string) (map[string]Discovery, error) {
	out := make(map[string]Discovery)
	if len(p) == 0 || st == nil || len(hashes) == 0 {
		return out, nil
	}
	var ids [][]byte
	for _, hash := range hashes {
		if id, err := hex.DecodeString(hash); err == nil && len(id) == 32 {
			ids = append(ids, id)
		}
	}
	var sources []string
	for source := range p {
		sources = append(sources, source)
	}
	inputs, err := st.DiscoveryEvidence(ctx, ids, sources)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for _, s := range inputs.Samples {
		g := append(slices.Clone(inputs.Claims[s.SHA]), inputs.Claims[s.Name]...)
		out[s.SHA] = p.assess(s, g, inputs.Coverage, now)
	}
	return out, nil
}

func discoveryScope(subject string) string {
	if strings.HasPrefix(subject, "pkg:") {
		scope, _, _ := strings.Cut(subject, "/")
		return scope
	}
	return "sha256"
}

// fallbackBounds brackets when a claim was made from the dates every sighting
// carries. Hopper holding a claim proves it had been made, so first_seen caps hi
// whatever date the source gives.
func fallbackBounds(g *store.Sighting) (lo, hi time.Time) {
	const fallbackSkew = time.Minute
	reported := g.PublishedAt
	if !reported.IsZero() && reported.After(time.Unix(0, 0)) {
		utc := reported.UTC()
		// A date-only timestamp (exact midnight UTC) spans the whole day;
		// prefer first_seen when available so midnight doesn't falsely beat same-day catches.
		if utc.Hour() == 0 && utc.Minute() == 0 && utc.Second() == 0 && utc.Nanosecond() == 0 {
			if !g.FirstSeen.IsZero() && g.FirstSeen.After(time.Unix(0, 0)) {
				return g.FirstSeen.Add(-fallbackSkew), g.FirstSeen.Add(fallbackSkew)
			}
			return utc.Add(-fallbackSkew), utc.Add(24*time.Hour + fallbackSkew)
		}
		hi = reported.Add(fallbackSkew)
		if !g.FirstSeen.IsZero() && g.FirstSeen.After(time.Unix(0, 0)) {
			hi = earlierBound(hi, g.FirstSeen.Add(fallbackSkew))
		}
		return reported.Add(-fallbackSkew), hi
	}
	if !g.FirstSeen.IsZero() && g.FirstSeen.After(time.Unix(0, 0)) {
		return g.FirstSeen.Add(-fallbackSkew), g.FirstSeen.Add(fallbackSkew)
	}
	return time.Time{}, time.Time{}
}

func (p DiscoveryPolicy) assess(
	sample store.DiscoverySample, claims []store.Sighting, coverage map[string]store.DiscoveryCoverage, now time.Time,
) Discovery {
	result := Discovery{Status: "unknown", Reason: "detection_unverified", Scope: discoveryScope(sample.Name)}
	var threats, uncertain int
	// Hopper timestamps its acceptance of the initial verdict. Use one
	// second of uncertainty for database/application clock differences.
	detectionSkew := time.Second
	var detected time.Time
	if sample.DetectedAt != nil {
		detected = *sample.DetectedAt
	}
	var minimum time.Duration
	beaten := false
	for i := range claims {
		g := &claims[i]
		c := Sighting{Subject: g.Subject, Affected: g.Affected}
		if !c.Covers(sample.Version) {
			continue
		}
		threats++
		source := p[g.Source]
		if !slices.Contains(source.Scopes, discoveryScope(g.Subject)) {
			source = DiscoverySource{}
		}
		operator := source.Operator
		if operator == "" {
			operator = g.Source
		}
		if operator != g.Operator {
			source.CompleteSnapshot, source.TrustPublicationDate = false, false
		}
		lo, hi, dispute := publicationBounds(g.Discovery, source)
		if dispute != "" {
			result.Disputes = append(result.Disputes, PublicationDispute{g.Source, g.Subject, g.Affected, g.URL, dispute, *g.Discovery})
		}
		// When rich discovery timing lacks a lower bound (e.g. first baseline
		// snapshot of an undated feed, historical sightings, or RSS feeds),
		// fall back to published_at / first_seen with a 60s skew margin.
		if lo.IsZero() && dispute == "" {
			fbLo, fbHi := fallbackBounds(g)
			lo = fbLo
			hi = earlierBound(hi, fbHi)
			// A source can date, or re-date, a claim after it was already
			// held. Such a date says nothing about when the claim was made.
			if lo.After(hi) {
				lo = time.Time{}
			}
		}
		if !isSHA256Hex(g.Subject) &&
			(sample.Version == "" || (g.Affected != AllVersions && !slices.Contains(namedVersions(g.Affected), sample.Version))) {
			uncertain++
			continue
		}
		switch {
		case !hi.IsZero() && hi.Before(detected.Add(-detectionSkew)):
			beaten = true
		case !lo.IsZero() && lo.After(detected.Add(detectionSkew)):
			lead := lo.Sub(detected.Add(detectionSkew))
			if minimum == 0 || lead < minimum || (lead == minimum && g.Source < result.Source) {
				minimum, result.Source, result.Evidence = lead, g.Source, g.Discovery
			}
		default:
			uncertain++
		}
	}
	if sample.Excluded {
		result.Status, result.Reason = "ineligible", "acquisition_or_review"
		return result
	}
	if !sample.Eligible || detected.IsZero() || !detected.Before(now) {
		return result
	}
	result.DetectedAt = detected
	if beaten {
		result.Status, result.Reason = "beaten", "earlier_public_accusation"
		return result
	}
	if uncertain > 0 {
		result.Reason = "claim_timing_unknown"
		return result
	}
	if strings.HasPrefix(sample.Name, "pkg:") && sample.Version == "" {
		result.Reason = "version_unknown"
		return result
	}
	scope := result.Scope
	// Collect every healthy, fresh monitored source covering this scope.
	// At least one healthy, fresh source is required; one degraded feed does
	// not hide verified coverage from the healthy ones, and result.Sources
	// names only the feeds that were actually checked.
	var stale, unavailable bool
	for source, policy := range p {
		if !slices.Contains(policy.Scopes, scope) || policy.FreshForSeconds <= 0 {
			continue
		}
		c := coverage[source]
		if !c.Healthy || c.Revision != policy.Revision || c.CheckedAt == nil {
			unavailable = true
			continue
		}
		skew := time.Duration(policy.ClockSkewSeconds) * time.Second
		checked := c.CheckedAt.Add(-skew)
		expiry := checked.Add(time.Duration(policy.FreshForSeconds) * time.Second)
		if !checked.After(detected.Add(detectionSkew)) || checked.After(now) || !expiry.After(now) {
			stale = true
			continue
		}
		result.CheckedAt, result.ExpiresAt = earlierBound(result.CheckedAt, checked), earlierBound(result.ExpiresAt, expiry)
		result.Sources = append(result.Sources, source)
	}
	if len(result.Sources) == 0 {
		switch {
		case stale:
			result.Reason = "coverage_stale"
		case unavailable:
			result.Reason = "coverage_unavailable"
		default:
			result.Reason = "scope_uncovered"
		}
		return result
	}
	slices.Sort(result.Sources)
	result.Sources = slices.Compact(result.Sources)
	result.Reason = ""
	if threats == 0 {
		result.Status = "exclusive"
	} else {
		result.Status, result.LeadSeconds = "first", int64(minimum/time.Second)
	}
	return result
}

func earlierBound(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func publicationBounds(g *store.SightingTiming, p DiscoverySource) (lo, hi time.Time, dispute string) {
	if g == nil || p.Revision == "" || g.Revision != p.Revision {
		return lo, hi, dispute
	}
	if g.Conflict {
		return time.Time{}, time.Time{}, "inconsistent_observations"
	}
	skew := time.Duration(p.ClockSkewSeconds) * time.Second
	if p.CompleteSnapshot && !g.LastAbsentAt.IsZero() {
		lo = g.LastAbsentAt.Add(-skew)
	}
	if !g.ObservedAt.IsZero() {
		hi = g.ObservedAt.Add(skew)
	}
	if !lo.IsZero() && !hi.IsZero() && !lo.Before(hi) {
		return time.Time{}, time.Time{}, "inconsistent_observations"
	}
	if g.ReportedAt.IsZero() || !g.ReportedAt.After(time.Unix(0, 0)) {
		if !g.ChangedAt.IsZero() {
			dispute = "reported_date_changed"
		}
		return lo, hi, dispute
	}
	a := g.ReportedAt.Add(-skew)
	b := g.ReportedAt.Add(skew)
	if !g.ReportedUntil.IsZero() {
		b = g.ReportedUntil.Add(skew)
	}
	switch {
	case b.Before(a):
		dispute = "invalid_reported_date"
	case !lo.IsZero() && b.Before(lo):
		dispute = "reported_before_verified_absence"
	case !hi.IsZero() && a.After(hi):
		dispute = "reported_after_observation"
	case !g.ChangedAt.IsZero():
		dispute = "reported_date_changed"
	case p.TrustPublicationDate:
		if lo.Before(a) {
			lo = a
		}
		hi = earlierBound(hi, b)
	default:
		// Keep the observation bounds when the date is untrusted.
	}
	return lo, hi, dispute
}

// PublicationReport summarizes checkable dates and discrepancies for one source.
type PublicationReport struct {
	Source            string               `json:"source"`
	Revision          string               `json:"revision"`
	Disputes          []PublicationDispute `json:"disputes"`
	CheckedForEarly   int                  `json:"checked_for_early"`
	CheckedForFuture  int                  `json:"checked_for_future"`
	Early             int                  `json:"early"`
	Future            int                  `json:"future"`
	Changed           int                  `json:"changed"`
	LargestGapSeconds int64                `json:"largest_gap_seconds"`
}

// PublicationReport checks the dates retained from one source and revision.
func (p DiscoveryPolicy) PublicationReport(ctx context.Context, st *store.Store, source string) (PublicationReport, error) {
	cfg := p[source]
	report := PublicationReport{Source: source, Revision: cfg.Revision}
	if cfg.Revision == "" || st == nil {
		return report, nil
	}
	err := st.WalkDiscoveryTimings(ctx, source, func(g store.Sighting) {
		t := g.Discovery
		if t == nil || t.Revision != cfg.Revision ||
			!slices.Contains(cfg.Scopes, discoveryScope(g.Subject)) {
			return
		}
		sourceCfg := cfg
		operator := cfg.Operator
		if operator == "" {
			operator = source
		}
		if g.Operator != operator {
			sourceCfg.CompleteSnapshot, sourceCfg.TrustPublicationDate = false, false
		}
		lo, hi, issue := publicationBounds(t, sourceCfg)
		hasDate := t.ReportedAt.After(time.Unix(0, 0))
		if hasDate && sourceCfg.CompleteSnapshot && !t.LastAbsentAt.IsZero() && !t.Conflict {
			report.CheckedForEarly++
		}
		if hasDate && !t.ObservedAt.IsZero() && !t.Conflict {
			report.CheckedForFuture++
		}
		skew := time.Duration(cfg.ClockSkewSeconds) * time.Second
		var gap time.Duration
		switch issue {
		case "reported_before_verified_absence":
			report.Early++
			end := t.ReportedUntil
			if end.IsZero() {
				end = t.ReportedAt
			}
			gap = lo.Sub(end.Add(skew))
		case "reported_after_observation":
			report.Future++
			gap = t.ReportedAt.Add(-skew).Sub(hi)
		default:
			// Other discrepancies have no measurable gap.
		}
		if !t.ChangedAt.IsZero() {
			report.Changed++
		}
		report.LargestGapSeconds = max(report.LargestGapSeconds, int64(gap/time.Second))
		if issue != "" && len(report.Disputes) < 100 {
			report.Disputes = append(report.Disputes, PublicationDispute{source, g.Subject, g.Affected, g.URL, issue, *t})
		}
	})
	return report, err
}
