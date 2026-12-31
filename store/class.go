package store

import "strings"

// decidedByJuror selects the atomscan verdicts, aliased v, that one of
// atomdrift's own jurors decided: every name in scanresult.Jurors. A verdict an
// outside scanner decided is that scanner's discovery, not ours.
const decidedByJuror = `v.summary->>'by' IN ('floor', 'ml', 'llm', 'drift_traits', 'drift_heuristic', 'drift_llm', 'drift_ml')`

// assignsClass is mirrored in the indexed default-class SQL below. drift_ml
// and drift_traits are left out: their verdicts always carry a level that
// grades to the class they name, so the index need not be rebuilt for them.
func assignsClass(juror string) bool {
	switch juror {
	case "floor", "llm", "drift_heuristic", "drift_llm", "package_context", "uplink":
		return true
	}
	return false
}

// defaultClassExpr classifies the atomscan verdict at its recorded model FPR.
// Legacy verdicts retain Hopper's 25/3000 cutoffs. Unmeasured opinions keep
// their recorded class. This is the expression in verdicts_default_flagged.
const defaultClassExpr = `(CASE
	WHEN fires_at IS NULL OR summary->>'by' IN ('floor', 'llm', 'drift_heuristic', 'drift_llm', 'package_context', 'uplink') THEN class
	WHEN fires_at < 0 THEN 'benign'
	WHEN jsonb_typeof(summary->'cutoff') = 'number'
	THEN CASE
		WHEN fires_at <= (summary->>'cutoff')::numeric THEN 'hostile'::class
		WHEN fires_at <= least(32767, greatest(500, 100 * (summary->>'cutoff')::numeric)) THEN 'suspicious'::class
		ELSE 'benign'::class END
	WHEN fires_at <= 25 THEN 'hostile'
	WHEN fires_at <= 3000 THEN 'suspicious'
	ELSE 'benign'
END)`

func defaultClassSQL(alias string, fpr string) string {
	expr := defaultClassExpr
	if fpr != "" {
		// An explicit exact budget, including zero, overrides the recommendation,
		// but not the calibrated extent of the suspicious band.
		expr = strings.ReplaceAll(expr, "(summary->>'cutoff')::numeric", fpr+"::integer")
		expr = strings.Replace(expr, "fires_at <= 25", "fires_at <= "+fpr+"::integer", 1)
	}
	if alias != "" {
		expr = strings.NewReplacer("fires_at", alias+".fires_at", "summary", alias+".summary",
			"THEN class", "THEN "+alias+".class").Replace(expr)
	}
	return expr
}
