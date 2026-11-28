//go:build darwin

package checks

import (
	"os"
	"syscall"
)

func fileKeyOf(info os.FileInfo) fileKey {
	k := fileKey{Size: info.Size(), Mtime: info.ModTime().UnixNano()}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		k.Ctime = st.Ctimespec.Sec*1e9 + st.Ctimespec.Nsec
		k.Ino = st.Ino
	}
	return k
}
