package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// A description is what the operator who last ruled on a file said it is
// (hopper mv -identity -description): its identity, what the file is ("RegScale
// compliance CLI"), and the description proper, why it got its verdict ("shell
// commands come only from its own config"). Readers show it ahead of the LLM's
// reading, which is the thing a ruling most often corrects ("legitimate vendor
// file" for what triage found to be a dropper). It holds only while the file
// still carries the label it carried when it was written: a later relabel by
// anything else makes it stale, and the LLM's reading shows again. One row per
// file; a new description replaces the old.
//
// Callers have always read a file's description from its reason, in
// /v1/lookup and /v1/analyze alike, so a lookup serves the two there as one
// sentence (Sentence, hopper.RecordOfStore) rather than in fields no caller
// reads.

// descriptionsDDL makes the table, for Upgrade; schema.sql spells the same
// table for a new database.
const descriptionsDDL = `CREATE TABLE descriptions (
	sample_id    bigint NOT NULL PRIMARY KEY REFERENCES samples (id) ON DELETE CASCADE,
	label        label  NOT NULL,
	description  text   NOT NULL,
	described_at timestamptz NOT NULL DEFAULT now(),
	identity     text   NOT NULL DEFAULT '')`

// descriptionJoin joins the description (d) of the sample s while it holds.
const descriptionJoin = `LEFT JOIN descriptions d ON d.sample_id = s.id AND d.label = s.label`

// Who a file's description is from (Sample.DescribedBy, FeedRow.DescribedBy).
const (
	DescribedByRuling = "ruling" // the operator who ruled on it
	DescribedByLLM    = "llm"    // the LLM's reading, when no ruling describes it
)

// MaxDescription is the longest description or identity, in bytes, Describe
// takes.
const MaxDescription = 4096

// Sentence is a description as one line, "<identity>: <description>", or the
// description alone.
func Sentence(identity, description string) string {
	if identity == "" || description == "" {
		return description
	}
	return identity + ": " + description
}

// Reason is the ruling's description as a lookup serves it, for a file
// labelled label: a file ruled good is named by its identity alone, since why
// it is not malicious is the review's business, not the caller's; any other is
// "<identity>: <description>" (Sentence). A good file described without an
// identity keeps its description. "" when there is no description.
func Reason(label, identity, description string) string {
	if label == "good" && identity != "" && description != "" {
		return identity
	}
	return Sentence(identity, description)
}

// Describe records description, and identity when not empty, as what the file
// with digest sha256 is, replacing any earlier one, and ties them to the label
// the file carries now. A file hopper does not hold is ErrNotFound.
//
// A lookup serves the description as the file's reason, so it is announced
// as a review's change (OnChange): cached answers are replaced even when the
// description is all that changed.
func (st *Store) Describe(ctx context.Context, sha256 []byte, identity, description string) error {
	if description == "" || len(description) > MaxDescription || len(identity) > MaxDescription {
		return fmt.Errorf("store: describe: description must be 1-%d bytes and identity at most that, got %d and %d",
			MaxDescription, len(description), len(identity))
	}
	var (
		id    int64
		label string
	)
	err := st.pool.QueryRow(ctx, `INSERT INTO descriptions (sample_id, label, description, identity)
		SELECT id, label, $2, $3 FROM samples WHERE sha256 = $1
		ON CONFLICT (sample_id) DO UPDATE
		SET label = EXCLUDED.label, description = EXCLUDED.description, identity = EXCLUDED.identity, described_at = now()
		RETURNING sample_id, label::text`, sha256, description, identity).Scan(&id, &label)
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
