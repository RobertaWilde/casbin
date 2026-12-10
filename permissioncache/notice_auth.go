package permissioncache

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"io"
)

// NoticeValidator authenticates and authorizes an external invalidation notice.
// Returning an error rejects the notice and makes the rejection observable.
type NoticeValidator func(Notice) error

// NewHMACNoticeValidator creates a validator for HMAC-SHA256 signed notices.
// When trustedSources is non-empty, only notices from those sources pass.
func NewHMACNoticeValidator(secret []byte, trustedSources ...string) NoticeValidator {
	allowedSources := make(map[string]struct{}, len(trustedSources))
	for _, source := range trustedSources {
		allowedSources[source] = struct{}{}
	}

	return func(notice Notice) error {
		if len(secret) == 0 {
			return ErrInvalidNotice
		}
		if len(notice.Signature) == 0 {
			return ErrInvalidNotice
		}
		if len(allowedSources) > 0 {
			if _, ok := allowedSources[notice.Source]; !ok {
				return ErrInvalidNotice
			}
		}
		expected := SignNotice(secret, notice)
		if !hmac.Equal(expected, notice.Signature) {
			return ErrInvalidNotice
		}
		return nil
	}
}

// SignNotice returns the canonical HMAC-SHA256 signature for a notice.
// The Signature field itself is excluded.
func SignNotice(secret []byte, notice Notice) []byte {
	mac := hmac.New(sha256.New, secret)
	writeCanonicalNotice(mac, notice)
	return mac.Sum(nil)
}

func writeCanonicalNotice(writer io.Writer, notice Notice) {
	writeCanonicalString(writer, notice.ID)
	writeCanonicalString(writer, notice.Source)
	writeCanonicalString(writer, string(notice.Scope))
	writeCanonicalString(writer, notice.Reason)
	writeCanonicalString(writer, notice.Subject)
	writeCanonicalString(writer, notice.Role)
	writeCanonicalString(writer, notice.Policy)
	writeCanonicalUint64(writer, notice.Revision)
	writeCanonicalUint64(writer, notice.Sequence)
	writeCanonicalUint64(writer, uint64(notice.Timestamp.UnixNano()))
	writeCanonicalStrings(writer, notice.Subjects)
	writeCanonicalStrings(writer, notice.Keys)
	writeCanonicalStrings(writer, notice.Tags)
}

func writeCanonicalString(writer io.Writer, value string) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	_, _ = writer.Write(length[:])
	_, _ = io.WriteString(writer, value)
}

func writeCanonicalUint64(writer io.Writer, value uint64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	_, _ = writer.Write(encoded[:])
}

func writeCanonicalStrings(writer io.Writer, values []string) {
	writeCanonicalUint64(writer, uint64(len(values)))
	for _, value := range values {
		writeCanonicalString(writer, value)
	}
}
