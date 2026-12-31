package dns

import "strings"

//go:generate go run duplicate_generate.go

// IsDuplicate checks of r1 and r2 are duplicates of each other, excluding the TTL.
// So this means the header data is equal *and* the RDATA is the same. Returns true
// if so, otherwise false. It's a protocol violation to have identical RRs in a message.
func IsDuplicate(r1, r2 RR) bool {
	// Check whether the record header is identical.
	if !r1.Header().isDuplicate(r2.Header()) {
		return false
	}

	// Check whether the RDATA is identical.
	return r1.isDuplicate(r2)
}

func (r1 *RR_Header) isDuplicate(_r2 RR) bool {
	r2, ok := _r2.(*RR_Header)
	if !ok {
		return false
	}
	if r1.Class != r2.Class {
		return false
	}
	if r1.Rrtype != r2.Rrtype {
		return false
	}
	if !isDuplicateName(r1.Name, r2.Name) {
		return false
	}
	// ignore TTL
	return true
}

// isDuplicateName checks if the domain names s1 and s2 are equal.
func isDuplicateName(s1, s2 string) bool {
	if equal(s1, s2) {
		return true
	}
	if strings.IndexByte(s1, '\\') < 0 && strings.IndexByte(s2, '\\') < 0 {
		return false
	}

	// Different presentation formats can encode the same domain name.
	var buf1, buf2 [256]byte
	b1, b2 := buf1[:], buf2[:]
	if len(s1)+2 > len(b1) {
		b1 = make([]byte, len(s1)+2)
	}
	if len(s2)+2 > len(b2) {
		b2 = make([]byte, len(s2)+2)
	}
	n1, err1 := PackDomainName(s1, b1, 0, nil, false)
	n2, err2 := PackDomainName(s2, b2, 0, nil, false)
	if err1 != nil || err2 != nil || n1 != n2 {
		return false
	}
	for i := 0; i < n1; i++ {
		c1, c2 := b1[i], b2[i]
		if c1 >= 'A' && c1 <= 'Z' {
			c1 += 'a' - 'A'
		}
		if c2 >= 'A' && c2 <= 'Z' {
			c2 += 'a' - 'A'
		}
		if c1 != c2 {
			return false
		}
	}
	return true
}
