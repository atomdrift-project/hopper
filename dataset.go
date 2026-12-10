package hopper

// Dataset registry metadata — see cmd/hopper/datasetmeta.go for the layout.
//
// A curated corpus laid out as datasets/<…>/samples/<registry>/<name>/<version>/
// keeps each artifact next to the registry document it was published with.
// The walk turns those documents into the artifact's provenance sidecar; the
// helpers here are the repair side, for rows written before it learned to.

// DatasetMetadataNames are the per-artifact registry documents a dataset
// directory may hold beside the artifact. They are provenance, never samples.
var DatasetMetadataNames = []string{"meta.json.zst", "metadata.json", "maintainers.json"}
