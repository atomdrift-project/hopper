package store

import (
	"slices"
	"strings"
)

// knownHashArchitecture normalizes a feed's target architecture. An empty
// result means the feed did not identify a recognized target for the artifact.
func knownHashArchitecture(source, raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	var targets []string
	for label := range strings.FieldsFuncSeq(raw, func(r rune) bool { return r == ',' || r == '+' }) {
		target := knownHashTarget(source, strings.TrimSpace(label))
		if target == "" {
			return ""
		}
		for name := range strings.SplitSeq(target, "+") {
			targets = append(targets, name)
		}
	}
	slices.Sort(targets)
	targets = slices.Compact(targets)
	if len(targets) > 1 && slices.Contains(targets, "noarch") {
		return ""
	}
	return strings.Join(targets, "+")
}

var knownHashArchAliases = map[string]map[string]string{
	"openbsd": {
		"luna88k": "m88k", "macppc": "ppc", "landisk": "sh4le",
		"octeon": "mips64", "loongson": "mips64le",
	},
	"conda": {
		"linux-64": "amd64", "osx-64": "amd64", "win-64": "amd64",
		"linux-32": "386", "win-32": "386",
	},
	"scoop":  {"64bit": "amd64", "32bit": "386"},
	"debian": {"armhf": "arm-v7-hardfloat"},
	"ubuntu": {"armhf": "arm-v7-hardfloat"},
	"fdroid": {"x86": "386-android", "x86_64": "amd64-v2-android"},
}

func knownHashTarget(source, label string) string {
	const variantMarker = " variant "
	if base, variant, ok := strings.Cut(label, variantMarker); ok {
		label = base + "-" + variant
	}
	if alias := knownHashArchAliases[source][label]; alias != "" {
		return alias
	}
	if source == "conda" {
		for _, prefix := range []string{"linux-", "osx-", "win-"} {
			label = strings.TrimPrefix(label, prefix)
		}
	}
	switch label {
	case "amd64", "386", "arm", "arm64", "armbe", "arm64be", "loong64", "mips", "mipsle", "mips64", "mips64le",
		"ppc64", "ppc64le", "riscv64", "s390x", "wasm", "alpha", "hppa", "m68k", "m88k", "ppc",
		"sh4le", "sparc", "sparc64", "ia64", "s390", "noarch", "amd64-x32", "386-android",
		"amd64-v2-android", "arm64-v8a-android", "arm-v7a-android", "arm-eabi-softfloat", "arm-v7-hardfloat",
		"arm64-ec", "arm64-x", "arm64-e", "arm-hardfloat", "arm-thumb2",
		"arm-v5", "arm-v6", "arm-v7", "arm-v8", "arm64-v8", "amd64-v1", "amd64-v2", "amd64-v3", "amd64-v4",
		"ppc64le-power8", "ppc64le-power9", "ppc64le-power10", "riscv64-rva20u64", "riscv64-rva22u64", "riscv64-rva23u64",
		"386-i486", "386-i586", "386-i686":
		return label
	case "all", "neutral":
		return "noarch"
	case "x86_64", "x64":
		return "amd64"
	case "i386", "x86", "ia32":
		return "386"
	case "i486", "i586", "i686":
		return "386-" + label
	case "x86_64_v1", "x86_64_v2", "x86_64_v3", "x86_64_v4", "x86_64-v1", "x86_64-v2", "x86_64-v3", "x86_64-v4":
		return "amd64-" + label[len(label)-2:]
	case "aarch64":
		return "arm64"
	case "aarch64_be":
		return "arm64be"
	case "armeb":
		return "armbe"
	case "loongarch64":
		return "loong64"
	case "mipsel", "mips64el":
		return strings.TrimSuffix(label, "el") + "le"
	case "powerpc":
		return "ppc"
	case "powerpc64":
		return "ppc64"
	case "ppc64el", "powerpc64le":
		return "ppc64le"
	case "arm64ec":
		return "arm64-ec"
	case "arm64x":
		return "arm64-x"
	case "arm64e":
		return "arm64-e"
	case "armel":
		return "arm-eabi-softfloat"
	case "armhf":
		return "arm-hardfloat"
	case "armv7hl":
		return "arm-v7-hardfloat"
	case "armv5", "armv6", "armv7", "armv8", "armv5l", "armv6l", "armv7l", "armv8l":
		return "arm-" + strings.TrimSuffix(strings.TrimPrefix(label, "arm"), "l")
	case "armeabi-v7a":
		return "arm-v7a-android"
	case "arm64-v8.0":
		return "arm64-v8"
	case "arm64-v8a":
		return "arm64-v8a-android"
	case "x32":
		return "amd64-x32"
	case "universal2":
		return "amd64+arm64"
	default:
		if version, ok := strings.CutPrefix(label, "arm64-v"); ok {
			major, minor, dotted := strings.Cut(version, ".")
			if dotted && (major == "8" || major == "9") && len(minor) == 1 && minor[0] >= '0' && minor[0] <= '9' {
				return label
			}
		}
		return ""
	}
}
