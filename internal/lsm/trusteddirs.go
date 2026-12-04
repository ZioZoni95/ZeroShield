package lsm

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"syscall"
)

const maxDirExecutables = 200

// dirExecutables: gli eseguibili dell'utente dentro una cartella fidata (fino a 2 livelli: root del progetto e bin/).
// La cartella deve stare dentro la home e non essere la home: fidarsi di tutta la home annullerebbe la protezione.
// shortcut: niente scansione piu' profonda, .git e node_modules saltati; si alza se i progetti mettono i binari piu' in basso.
func (m *Manager) dirExecutables(dir string, owner int64) ([]key, bool) {
	home := filepath.Clean(m.home)
	if !strings.HasPrefix(dir, home+"/") {
		m.warnOnce("dir-outside:"+dir, fmt.Sprintf("⛔ allow_dirs: %q non e' dentro %s: ignorata", dir, home))
		return nil, false
	}
	var keys []key
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != dir && (d.Name() == ".git" || d.Name() == "node_modules" || strings.Count(strings.TrimPrefix(p, dir), "/") > 1) {
				return filepath.SkipDir
			}
			return nil
		}
		var st syscall.Stat_t
		// Lstat: un collegamento simbolico verso un binario di altri non diventa fidato.
		if d.Type() != 0 || syscall.Lstat(p, &st) != nil || st.Mode&0111 == 0 || (owner >= 0 && int64(st.Uid) != owner) {
			return nil
		}
		if k, ok := fileKey(p); ok && len(keys) < maxDirExecutables {
			keys = append(keys, k)
		}
		return nil
	})
	return keys, true
}
