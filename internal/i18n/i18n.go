// Package i18n keeps the command line output short and bilingual.
package i18n

import (
	"fmt"
	"strings"
)

// Lang selects the output language.
type Lang int

const (
	// Both prints the Indonesian line and the English line.
	Both Lang = iota
	// ID prints Indonesian only.
	ID
	// EN prints English only.
	EN
)

// Parse turns a flag value into a Lang.
func Parse(s string) Lang {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "id", "in", "indonesia", "indonesian":
		return ID
	case "en", "english":
		return EN
	default:
		return Both
	}
}

// String returns the name of the language.
func (l Lang) String() string {
	switch l {
	case ID:
		return "id"
	case EN:
		return "en"
	default:
		return "both"
	}
}

// T formats a bilingual message. The message uses the arguments of the
// matching line only.
func (l Lang) T(id, en string, args ...any) string {
	form := func(s string) string {
		if len(args) > 0 {
			return fmt.Sprintf(s, args...)
		}
		return s
	}
	switch l {
	case ID:
		return form(id)
	case EN:
		return form(en)
	default:
		return "ID: " + form(id) + "\nEN: " + form(en)
	}
}
