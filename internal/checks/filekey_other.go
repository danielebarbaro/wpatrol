//go:build !linux && !darwin

package checks

import "os"

func fileKeyOf(info os.FileInfo) fileKey {
	return fileKey{Size: info.Size(), Mtime: info.ModTime().UnixNano()}
}
