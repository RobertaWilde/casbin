package permissioncache

import (
	"strconv"
	"strings"
)

// KeyProvider is implemented by request parameters that provide their own
// stable cache key fragment.
type KeyProvider interface {
	GetCacheKey() string
}

type keyPart struct {
	kind  byte
	value string
}

// EncodeKey length-prefixes each parameter so distinct requests cannot share a
// key through separator ambiguity.
func EncodeKey(params ...interface{}) (string, bool) {
	parts := make([]keyPart, 0, len(params))
	size := 0
	for _, param := range params {
		var part keyPart
		switch typed := param.(type) {
		case string:
			part = keyPart{kind: 's', value: typed}
		case KeyProvider:
			part = keyPart{kind: 'c', value: typed.GetCacheKey()}
		default:
			return "", false
		}
		parts = append(parts, part)
		size += len(part.value) + decimalLength(len(part.value)) + 2
	}

	key := strings.Builder{}
	key.Grow(size)
	var lengthBuffer [20]byte
	for _, part := range parts {
		key.WriteByte(part.kind)
		key.Write(strconv.AppendInt(lengthBuffer[:0], int64(len(part.value)), 10))
		key.WriteByte(':')
		key.WriteString(part.value)
	}
	return key.String(), true
}

func decimalLength(value int) int {
	length := 1
	for ; value >= 10; value /= 10 {
		length++
	}
	return length
}
