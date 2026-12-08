package vault

import "strings"

// A mount and a role are put into the path of a request, so what is accepted as one is exactly what Vault accepts as a
// path segment of a mount and of a role, and never anything that could change which path a request is for.

// CleanMount returns the path of a secrets engine mount without the slashes around it, as `vault secrets list` shows a
// mount with a trailing one and a person may write a leading one.
func CleanMount(mount string) string { return strings.Trim(strings.TrimSpace(mount), "/") }

// ValidMount says whether the text is the path of a mount: segments of letters, digits, hyphens, underscores and dots,
// separated by single slashes, and none of them "." or "..".
func ValidMount(mount string) bool {
	if mount == "" || len(mount) > 128 {
		return false
	}
	for _, segment := range strings.Split(mount, "/") {
		if segment == "" || segment == "." || segment == ".." || !word(segment, true) {
			return false
		}
	}
	return true
}

// ValidRole says whether the text is the name of a role of a secrets engine: Vault's own rule is that it starts and ends
// with a letter, a digit or an underscore, and holds hyphens and dots between.
func ValidRole(role string) bool {
	if role == "" || len(role) > 128 {
		return false
	}
	return word(role, true) && !strings.ContainsAny(role[:1], ".-") && !strings.ContainsAny(role[len(role)-1:], ".-")
}

// word says whether the text holds only letters, digits, underscores, hyphens and (when dots is true) dots.
func word(text string, dots bool) bool {
	for i := range len(text) {
		c := text[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
		case c == '.' && dots:
		default:
			return false
		}
	}
	return true
}

// CheckAddress says whether the text can be the address of a Vault server, and why not if it cannot.
func CheckAddress(address string) error {
	_, err := checkedAddress(address)
	return err
}
