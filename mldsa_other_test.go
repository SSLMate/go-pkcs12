// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !go1.27

package pkcs12

import (
	"os"
	"strings"
	"testing"
)

// TestMLDSAUnsupported checks that ML-DSA keys fail cleanly before Go 1.27.
func TestMLDSAUnsupported(t *testing.T) {
	pfxData, err := os.ReadFile("testdata/mldsa44.p12")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = Decode(pfxData, "password")
	if err == nil {
		t.Fatal("expected an error")
	}
	if want := "pkcs12: error parsing PKCS#8 private key: x509: "; !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("got error %q, want prefix %q", err, want)
	}
}
