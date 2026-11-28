//go:build !unix

package discovery

func ownerOf(string) string { return "" }
