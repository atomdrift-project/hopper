package hopper

// PopularPackage is one package identity worth extra scrutiny, and how much.
//
// PURLBase is version-less on purpose — see the popular_packages migration.
// Rank is popularity order within Ecosystem, 1 being the most used.
type PopularPackage struct {
	PURLBase  string
	Ecosystem string
	Source    string
	Rank      int
}
