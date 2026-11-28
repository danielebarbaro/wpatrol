//go:build unix

package checks

import (
	"os/user"
	"strconv"
)

func lookupGroup(gid uint32) (string, error) {
	g, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10))
	if err != nil {
		return "", errNoGroup
	}
	return g.Name, nil
}
