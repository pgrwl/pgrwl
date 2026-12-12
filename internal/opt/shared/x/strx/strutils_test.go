package strx

import (
	"bufio"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

const (
	oldestTS = "20260101T000000Z"
	middleTS = "20260102T060000Z"
	newestTS = "20260103T120000Z"
)

func TestSortDesc(t *testing.T) {
	tests := []struct {
		name string
		in   map[string]bool
		want []string
	}{
		{
			name: "descending timestamps with false retained",
			in:   map[string]bool{oldestTS: true, newestTS: false, middleTS: true},
			want: []string{newestTS, middleTS, oldestTS},
		},
		{
			name: "single key",
			in:   map[string]bool{oldestTS: false},
			want: []string{oldestTS},
		},
		{name: "empty map", in: map[string]bool{}, want: []string{}},
		{name: "nil map", in: nil, want: []string{}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, SortDesc(tc.in))
		})
	}
}

func TestIsInList(t *testing.T) {
	tests := []struct {
		name string
		id   string
		list []string
		want bool
	}{
		{
			name: "exact match",
			id:   middleTS,
			list: []string{newestTS, middleTS},
			want: true,
		},
		{
			name: "duplicate match",
			id:   middleTS,
			list: []string{middleTS, middleTS},
			want: true,
		},
		{
			name: "missing id",
			id:   oldestTS,
			list: []string{newestTS, middleTS},
			want: false,
		},
		{
			name: "case sensitive",
			id:   "20260102t060000z",
			list: []string{middleTS},
			want: false,
		},
		{name: "empty id missing", id: "", list: []string{middleTS}, want: false},
		{
			name: "empty id present",
			id:   "",
			list: []string{"", middleTS},
			want: true,
		},
		{name: "empty list", id: middleTS, list: []string{}, want: false},
		{name: "nil list", id: middleTS, list: nil, want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, IsInList(tc.id, tc.list))
		})
	}
}

func TestHeredocTrim(t *testing.T) {
	oversized := "  " + strings.Repeat("a", bufio.MaxScanTokenSize) + "  "
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "indented multiline help",
			in:   "\n\t  restore basebackup\n\t\t--id latest  \n  ",
			want: "restore basebackup\n--id latest",
		},
		{
			name: "internal blank lines",
			in:   "  first line\n   \n\t\n  second line  ",
			want: "first line\n\n\nsecond line",
		},
		{
			name: "crlf lines",
			in:   "  line one  \r\n\tline two\t\r\n",
			want: "line one\nline two",
		},
		{name: "empty input", in: "", want: ""},
		{name: "whitespace only", in: " \t\r\n  \n ", want: ""},
		{name: "scanner token too long", in: oversized, want: oversized},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, HeredocTrim(tc.in))
		})
	}
}
