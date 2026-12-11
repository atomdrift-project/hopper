package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper"
)

// triageFetchQueues are the queues `hopper triage` downloads, one directory each:
// bad files that scan clean, files rated more severe than their label allows,
// and those awaiting review.
var triageFetchQueues = []string{"bad", "unconvicted-hostile", "unconvicted-suspicious", "review"}

// cmdTriage downloads the head of each triage queue from a hopper server.
func cmdTriage(ctx context.Context) error {
	f := flag.NewFlagSet("triage", flag.ExitOnError)
	count := f.Int("count", 40, "maximum files per queue")
	baseURL := f.String("url", "http://127.0.0.1:8081", "hopper API base URL")
	out := f.String("out", "/var/tmp/hopper-triage", "output root directory, cleared first")
	types := f.String("types", "", "comma-separated file types to fetch, e.g. pe,elf (default: every type)")
	popular := f.Bool("popular", false, "fetch only releases of popular packages")
	parseFlags(f, os.Args[2:])
	base := strings.TrimRight(*baseURL, "/")
	fileTypes, err := parseTriageTypes(*types)
	if err != nil {
		return err
	}

	// Reuse connections across the serial run for throughput, and bound each
	// attempt with its own context deadline rather than a single client Timeout:
	// a blanket timeout would also abort a legitimately large download, while a
	// per-attempt deadline lets a slow sample finish yet still caps a true hang.
	client := &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     90 * time.Second,
		},
	}

	// Every selection first: a server that cannot answer leaves the last
	// run's files in place.
	selected := make([][]hopper.Sample, len(triageFetchQueues))
	for i, queue := range triageFetchQueues {
		if selected[i], err = selectTriage(ctx, client, base, queue, *count, fileTypes, *popular); err != nil {
			return fmt.Errorf("%s: %w", queue, err)
		}
	}
	if err := os.RemoveAll(*out); err != nil {
		return fmt.Errorf("clear output dir: %w", err)
	}

	var totalOK, totalFail int
	for i, queue := range triageFetchQueues {
		writeStdoutf("%s: fetching %d samples...\n", queue, len(selected[i]))
		for j := range selected[i] {
			s := &selected[i][j]
			if !validSHA256(s.SHA256) {
				return fmt.Errorf("%s: server named a file %q, not a SHA-256", queue, s.SHA256)
			}
			// The server's strings come from collected files, so each is
			// held to a single path element.
			bucket, name := "unknown", s.SHA256
			for _, v := range []string{s.Source, s.Feed, s.Ecosystem} {
				if b := filepath.Base(v); filepath.IsLocal(b) && b != "." {
					bucket = b
				}
			}
			if b := filepath.Base(s.Filename); filepath.IsLocal(b) && b != "." {
				name = b
			}
			destDir := filepath.Join(*out, queue, bucket)
			if err := os.MkdirAll(destDir, 0o750); err != nil {
				return fmt.Errorf("mkdir %s: %w", destDir, err)
			}
			detail, ok := fetchSample(ctx, client, base+"/v1/files/"+s.SHA256, filepath.Join(destDir, name))
			if !ok {
				writeStdoutf("  err %-64s  %s\n", s.SHA256, detail)
				totalFail++
				continue
			}
			writeStdoutf("  ok  %-64s  %s/%s/%s\n", s.SHA256, queue, bucket, name)
			totalOK++
		}
	}

	writeStdoutf("\nSummary: %d ok, %d failed\n", totalOK, totalFail)
	return nil
}

// parseTriageTypes reads -types: comma-separated file types, lowercased, nil
// for none. An empty entry is refused rather than skipped, as a stray comma
// is more likely a typo than a request.
func parseTriageTypes(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	types := strings.Split(strings.ToLower(raw), ",")
	for i, t := range types {
		if types[i] = strings.TrimSpace(t); !validFileType(types[i]) {
			return nil, fmt.Errorf("-types: %q is not a file type", t)
		}
	}
	return types, nil
}

// selectTriage reads the head of one queue, held to types when there are any
// and to popular packages when popular is set.
func selectTriage(ctx context.Context, client *http.Client, base, queue string, limit int, types []string, popular bool) ([]hopper.Sample, error) {
	ctx, cancel := context.WithTimeout(ctx, triageAttemptTimeout)
	defer cancel()
	u := base + "/v1/triage/" + url.PathEscape(queue) + "?limit=" + strconv.Itoa(limit)
	if len(types) > 0 {
		u += "&file_type=" + url.QueryEscape(strings.Join(types, ","))
	}
	if popular {
		u += "&popular=true"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, err
	}
	authorizeRequest(req)
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New(classifyNetErr(err))
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%d %s", resp.StatusCode, errBodySnippet(resp.Body))
	}
	var body struct {
		Samples []hopper.Sample `json:"samples"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("reading the queue: %w", err)
	}
	return body.Samples, nil
}
