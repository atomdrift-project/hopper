package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// A description is what the operator who last ruled on a file said it is
// (hopper mv -description). It is what readers show for the file ahead of the
// LLM's reading, which is the thing a ruling most often corrects ("legitimate
// vendor file" for what triage found to be a dropper). It holds only while
// the file still carries the label it carried when the description was
// written: a later relabel by anything else makes it stale, and the LLM's
// reading shows again. One row per file; a new description replaces the old.
//
// Callers have always read a file's description from its reason, in
// /v1/lookup and /v1/analyze alike, so a lookup serves the description there
// (hopper.RecordOfStore) rather than in a field no caller reads.

// descriptionsDDL makes the table, for Upgrade; schema.sql spells the same
// table for a new database.
const descriptionsDDL = `CREATE TABLE descriptions (
	sample_id    bigint NOT NULL PRIMARY KEY REFERENCES samples (id) ON DELETE CASCADE,
	label        label  NOT NULL,
	description  text   NOT NULL,
	described_at timestamptz NOT NULL DEFAULT now())`

// descriptionJoin joins the description (d) of the sample s while it holds.
const descriptionJoin = `LEFT JOIN descriptions d ON d.sample_id = s.id AND d.label = s.label`

// Who a file's description is from (Sample.DescribedBy, FeedRow.DescribedBy).
const (
	DescribedByRuling = "ruling" // the operator who ruled on it
	DescribedByLLM    = "llm"    // the LLM's reading, when no ruling describes it
)

// MaxDescription is the longest description, in bytes, Describe takes.
const MaxDescription = 4096

// Describe records text as the description of the file with digest sha256,
// replacing any earlier one, and ties it to the label the file carries now.
// A file hopper does not hold is ErrNotFound.
//
// A lookup serves the description as the file's reason, so it is announced
// as a review's change (OnChange): cached answers are replaced even when the
// description is all that changed.
func (st *Store) Describe(ctx context.Context, sha256 []byte, text string) error {
	if text == "" || len(text) > MaxDescription {
		return fmt.Errorf("store: describe: description must be 1-%d bytes, got %d", MaxDescription, len(text))
	}
	var (
		id    int64
		label string
	)
	err := st.pool.QueryRow(ctx, `INSERT INTO descriptions (sample_id, label, description)
		SELECT id, label, $2 FROM samples WHERE sha256 = $1
		ON CONFLICT (sample_id) DO UPDATE
		SET label = EXCLUDED.label, description = EXCLUDED.description, described_at = now()
		RETURNING sample_id, label::text`, sha256, text).Scan(&id, &label)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: describe: %w", err)
	}
	st.notify(ctx, "label", []moved{{id: id, from: label, to: label}})
	return nil
}

// described picks what a reader shows for a file: the ruling's description,
// else the LLM's reading (the reason in its verdict summary), and says which.
func described(ruling string, llmSummary []byte) (text, by string) {
	if ruling != "" {
		return ruling, DescribedByRuling
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if len(llmSummary) > 0 && json.Unmarshal(llmSummary, &in) == nil && in.Reason != "" {
		return in.Reason, DescribedByLLM
	}
	return "", ""
}
