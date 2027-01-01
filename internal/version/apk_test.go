package version

import "testing"

func TestAPKCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.4.55-r0", "2.4.55-r1", -1},
		{"2.4.55-r2", "2.4.55-r10", -1},
		{"2.4.55-r0", "2.4.55-r0", 0},
		{"1.9.0-r0", "1.10.0-r0", -1},
		{"1.2.3_alpha1-r0", "1.2.3_beta1-r0", -1},
		{"1.2.3_rc1-r0", "1.2.3-r0", -1},
		{"1.2.3-r0", "1.2.3_p1-r0", -1},
		{"9.6_p1-r0", "9.6_p1-r2", -1},
		{"3.1.0-r0", "3.0.12-r5", 1},
	}
	for _, tc := range cases {
		va, err := ParseAPK(tc.a)
		if err != nil {
			t.Fatalf("ParseAPK(%q): %v", tc.a, err)
		}
		vb, err := ParseAPK(tc.b)
		if err != nil {
			t.Fatalf("ParseAPK(%q): %v", tc.b, err)
		}
		if got := CompareAPK(va, vb); got != tc.want {
			t.Errorf("CompareAPK(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	if _, err := ParseAPK("1.0-rbad"); err == nil {
		t.Error("invalid revision accepted")
	}
}
