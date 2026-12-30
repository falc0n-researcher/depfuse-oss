package lockfile

import "strings"

func isYarnBerryLock(content string) bool {
	return strings.Contains(content, "__metadata:")
}
