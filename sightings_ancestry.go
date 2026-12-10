package hopper

// AncestrySighting identifies the file or ancestor a sighting actually names.
type AncestrySighting struct {
	SHA256   string   `json:"sha256"`
	Sighting Sighting `json:"sighting"`
}

// SightingsAncestry is a completed existence check, with witnesses when any
// applicable sightings exist. It is not an enumeration of every sighting.
type SightingsAncestry struct {
	Sightings []AncestrySighting `json:"sightings"`
	Checked   bool               `json:"checked"`
}
