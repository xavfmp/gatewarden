package caddylog

import (
	"reflect"
	"strings"
	"testing"
)

// TestLines : les lignes sont rendues entières quel que soit le découpage, et une
// ligne trop longue n'empêche pas de lire la suivante.
func TestLines(t *testing.T) {
	text := "un\n\ndeux trois\n" + strings.Repeat("x", 3*maxLine) + "\nquatre\nsans fin"
	for _, size := range []int{1, 7, 1000, len(text)} {
		var lines []string
		var long []int
		l := Lines{Line: func(b []byte) { lines = append(lines, string(b)) }, TooLong: func(b []byte) { long = append(long, len(b)) }}
		for rest := text; rest != ""; {
			n := min(size, len(rest))
			l.Write([]byte(rest[:n]))
			rest = rest[n:]
		}
		if !reflect.DeepEqual(lines, []string{"un", "", "deux trois", "quatre"}) || !reflect.DeepEqual(long, []int{maxLine}) {
			t.Errorf("par %d : %q %v", size, lines, long)
		}
		if len(l.partial) > maxLine {
			t.Errorf("%d octets gardés", len(l.partial))
		}
	}
}
