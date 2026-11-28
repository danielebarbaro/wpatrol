//go:build linux

package checks

import (
	"os"
	"syscall"
)

// fileKeyOf identifies a file version. The change time (ctime) cannot be set
// back by touch, unlike the modification time, so a modified file never
// keeps its old key.
func fileKeyOf(info os.FileInfo) fileKey {
	k := fileKey{Size: info.Size(), Mtime: info.ModTime().UnixNano()}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		k.Ctime = st.Ctim.Sec*1e9 + st.Ctim.Nsec
		k.Ino = st.Ino
	}
	return k
}
