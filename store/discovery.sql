ALTER TABLE samples
	ADD COLUMN IF NOT EXISTS acquired_independently boolean,
	ADD COLUMN IF NOT EXISTS first_hostile_at timestamptz,
	ADD COLUMN IF NOT EXISTS discovery_identity_ambiguous boolean;
ALTER TABLE sightings ADD COLUMN IF NOT EXISTS discovery jsonb;
CREATE TABLE IF NOT EXISTS discovery_coverage (
	source text PRIMARY KEY,
	revision text NOT NULL,
	started_at timestamptz NOT NULL,
	checked_at timestamptz,
	healthy boolean NOT NULL
);
CREATE TABLE IF NOT EXISTS discovery_withdrawals (
	subject text NOT NULL,
	source text NOT NULL,
	affected text NOT NULL,
	PRIMARY KEY (subject, source, affected)
);

CREATE OR REPLACE FUNCTION merge_sighting_discovery(old_evidence jsonb, new_evidence jsonb)
RETURNS jsonb LANGUAGE sql STABLE AS $$
	SELECT CASE
		WHEN new_evidence IS NULL THEN old_evidence
		WHEN old_evidence IS NULL THEN new_evidence - 'last_absent_at'
		ELSE (old_evidence || jsonb_strip_nulls(jsonb_build_object(
			'observed_at', CASE WHEN (new_evidence->>'observed_at')::timestamptz < (old_evidence->>'observed_at')::timestamptz
				THEN new_evidence->>'observed_at' ELSE old_evidence->>'observed_at' END,
			'changed_at', coalesce(old_evidence->>'changed_at',
				CASE WHEN (old_evidence->>'reported_at', old_evidence->>'reported_until')
					IS DISTINCT FROM (new_evidence->>'reported_at', new_evidence->>'reported_until')
					THEN coalesce(new_evidence->>'reported_at', new_evidence->>'observed_at') END),
			'conflict', CASE WHEN old_evidence->>'revision' <> new_evidence->>'revision' THEN true END
		))) - CASE WHEN (new_evidence->>'observed_at')::timestamptz <= (old_evidence->>'last_absent_at')::timestamptz
			THEN 'last_absent_at' ELSE '' END
	END
$$;

CREATE OR REPLACE FUNCTION remember_discovery_withdrawal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF OLD.claim IN ('malicious', 'suspicious') AND
		(TG_OP = 'DELETE' OR NEW.claim NOT IN ('malicious', 'suspicious')
		 OR OLD.operator <> NEW.operator OR OLD.url <> NEW.url) THEN
		INSERT INTO discovery_withdrawals VALUES (OLD.subject, OLD.source, OLD.affected)
			ON CONFLICT DO NOTHING;
	END IF;
	RETURN NULL;
END
$$;
CREATE TRIGGER discovery_withdrawal AFTER DELETE OR UPDATE OF claim, operator, url
	ON sightings FOR EACH ROW EXECUTE FUNCTION remember_discovery_withdrawal();

CREATE OR REPLACE FUNCTION clear_discovery_on_review() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	NEW.first_hostile_at := NULL;
	RETURN NEW;
END
$$;
CREATE TRIGGER discovery_review BEFORE UPDATE OF label ON samples FOR EACH ROW
	WHEN (OLD.label IS DISTINCT FROM NEW.label AND NEW.label IN ('good', 'dual-use', 'inconclusive', 'purgatory'))
	EXECUTE FUNCTION clear_discovery_on_review();
