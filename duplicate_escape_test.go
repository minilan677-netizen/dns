package dns

import "testing"

func TestDuplicateEscapedNames(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"a.example.com.", "\\097.example.com.", true},
		{"A.example.com.", "\\097.EXAMPLE.com.", true},
		{"a\\065.example.com.", "aA.example.com.", true},
		{"a\\.example.com.", "a\\046example.com.", true},
		{"a\\.example.com.", "a.example.com.", false},
		{"\\092.example.com.", "\\\\.example.com.", true},
		{string([]byte{'\\', '2', '5', '5', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', '.'}), string([]byte{255, '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', '.'}), true},
		{"\\065.example.com.", "b.example.com.", false},
		{"WWW.example.com.", "www.example.com.", true},
		{"", "", true},
		{"relative", "relative", true},
		{"rel\\ative", "relative", false},
	}
	for _, tt := range tests {
		for _, pair := range [][2]string{{tt.a, tt.b}, {tt.b, tt.a}} {
			a := &CNAME{
				Hdr:    RR_Header{Name: pair[0], Rrtype: TypeCNAME, Class: ClassINET},
				Target: "target.example.",
			}
			b := &CNAME{
				Hdr:    RR_Header{Name: pair[1], Rrtype: TypeCNAME, Class: ClassINET},
				Target: "target.example.",
			}
			if got := IsDuplicate(a, b); got != tt.want {
				t.Errorf("owner names %q and %q: IsDuplicate = %v, want %v", pair[0], pair[1], got, tt.want)
			}
			a.Hdr.Name, b.Hdr.Name = "owner.example.", "owner.example."
			a.Target, b.Target = pair[0], pair[1]
			if got := IsDuplicate(a, b); got != tt.want {
				t.Errorf("target names %q and %q: IsDuplicate = %v, want %v", pair[0], pair[1], got, tt.want)
			}
		}
	}
}
