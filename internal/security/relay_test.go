package security

import "testing"

func TestCheckRelay(t *testing.T) {
	t.Parallel()
	for _, addr := range []string{
		"smtp.example.com:587", "smtp.example.com.:25", "relay:25", "my_relay.example.com:smtp", "xn--mnchen-3ya.example:25",
		"192.0.2.1:25", "[2001:db8::1]:25", "[fe80::1%eth0]:25", ":2525",
	} {
		if err := CheckRelay(addr, false, false); err != nil {
			t.Errorf("refused %q: %v", addr, err)
		}
	}
	for _, addr := range []string{
		"", "smtp.example.com", "smtp.example.com:", "smtp.example.com:abc", "smtp.example.com:0", "smtp.example.com:-1",
		"smtp.example.com:99999", "smtp://smtp.example.com:25", "user@smtp.example.com:25", "smtp.example.com :25",
		"smtp.example.com:25 ", "smtp.example.com:25\r\n", "smtp.exa\nmple.com:25", "münchen.example:25", "2001:db8::1:25", "[smtp.example.com:25",
		"a..b.example:25", ".:25", ".example.com:25", "-.-:25", "relay-.example.com:25", "300.1.1.1:25", "127.1:25",
	} {
		if CheckRelay(addr, true, false) == nil {
			t.Errorf("accepted %q", addr)
		}
	}
	for addr, ok := range map[string]bool{"smtp.example.com:587": false, "smtp.example.com:465": true, "127.0.0.1:25": true} {
		if err := CheckRelay(addr, false, true); (err == nil) != ok {
			t.Errorf("credentials without STARTTLS to %s: %v", addr, err)
		}
		if err := CheckRelay(addr, true, true); err != nil {
			t.Errorf("credentials with STARTTLS to %s: %v", addr, err)
		}
	}
	for addr, want := range map[string]bool{"smtp.example.com:465": true, "[2001:db8::1]:465": true, "smtp.example.com:587": false, "smtp.example.com": false} {
		if ImplicitTLSRelay(addr) != want {
			t.Errorf("implicit TLS %s: want %v", addr, want)
		}
	}
}
