package buildinfo

import "runtime/debug"

var (
	Version  string
	Revision string
)

func init() {
	v, rev := buildVersion()
	if Version == "" {
		Version = v
	}
	if Revision == "" {
		Revision = rev
	}
}

func buildVersion() (string, string) {
	v, rev := "devel", "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.Main.Version != "" && info.Main.Version != "(devel)" {
			v = info.Main.Version
		}
		dirty := false
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				dirty = s.Value == "true"
			}
		}
		if dirty {
			rev += "-dirty"
		}
	}
	return v, rev
}
