//go:build windows

package collect

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var (
	profilesOnce  sync.Once
	profilesCache []string
)

// UserProfiles returns existing user profile directories (best effort). A
// result is cached since several collectors need it.
func UserProfiles() []string {
	profilesOnce.Do(func() {
		k, err := openRegKey(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`)
		if err != nil {
			return
		}
		defer k.Close()
		for _, sid := range k.Subkeys(80) {
			sk, err := openRegKey(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\` + sid)
			if err != nil {
				continue
			}
			v, ok := sk.Get("ProfileImagePath")
			sk.Close()
			if !ok {
				continue
			}
			p := strings.TrimPrefix(expandEnv(v.Str()), `\??\`)
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				profilesCache = append(profilesCache, p)
			}
		}
	})
	out := make([]string, len(profilesCache))
	copy(out, profilesCache)
	return out
}

// LoadedUserSIDs lists SIDs with a currently loaded hive (logged-on users).
func LoadedUserSIDs() []string {
	k, err := openRegKey("HKU")
	if err != nil {
		return nil
	}
	defer k.Close()
	var out []string
	for _, s := range k.Subkeys(100) {
		if strings.HasPrefix(s, "S-1-5-21-") {
			out = append(out, s)
		}
	}
	return out
}

// ProfileFilePath joins a path inside a user profile.
func ProfileFilePath(profile string, rel string) string {
	return filepath.Join(profile, filepath.FromSlash(rel))
}
