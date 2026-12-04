// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27

package pkcs12

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// The ML-DSA fixtures in testdata were generated with OpenSSL by
// testdata/mldsa-openssl.sh, which describes each of them.

func skipIfNoMLDSA(t *testing.T) {
	t.Helper()
	if _, err := mldsa.GenerateKey(mldsa.MLDSA44()); err != nil {
		t.Skipf("ML-DSA is unavailable: %v", err)
	}
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func checkMLDSAKey(t *testing.T, key interface{}, cert *x509.Certificate, params mldsa.Parameters) {
	t.Helper()
	sk, ok := key.(*mldsa.PrivateKey)
	if !ok {
		t.Fatalf("got key of type %T, want *mldsa.PrivateKey", key)
	}
	if got := sk.PublicKey().Parameters(); got != params {
		t.Fatalf("got parameters %v, want %v", got, params)
	}
	if !sk.PublicKey().Equal(cert.PublicKey) {
		t.Fatal("private key does not match certificate")
	}
	msg := []byte("hello")
	sig, err := sk.Sign(nil, msg, &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(cert.PublicKey.(*mldsa.PublicKey), msg, sig, nil); err != nil {
		t.Fatal(err)
	}
}

func TestMLDSAOpenSSL(t *testing.T) {
	skipIfNoMLDSA(t)
	tests := []struct {
		file     string
		password string
		params   mldsa.Parameters
		caCerts  int
	}{
		{"mldsa44.p12", "password", mldsa.MLDSA44(), 0},
		{"mldsa65.p12", "password", mldsa.MLDSA65(), 0},
		{"mldsa87.p12", "password", mldsa.MLDSA87(), 0},
		{"mldsa44-emptypass.p12", "", mldsa.MLDSA44(), 0},
		{"mldsa44-chain.p12", "password", mldsa.MLDSA44(), 1},
		{"mldsa44-unencrypted.p12", "", mldsa.MLDSA44(), 0},
		{"mldsa44-pbmac1.p12", "password", mldsa.MLDSA44(), 0},
		{"mldsa44-seedonly.p12", "password", mldsa.MLDSA44(), 0},
	}
	for _, test := range tests {
		t.Run(test.file, func(t *testing.T) {
			key, cert, caCerts, err := DecodeChain(readTestdata(t, test.file), test.password)
			if err != nil {
				t.Fatal(err)
			}
			if len(caCerts) != test.caCerts {
				t.Fatalf("got %d CA certificates, want %d", len(caCerts), test.caCerts)
			}
			for _, caCert := range caCerts {
				if err := cert.CheckSignatureFrom(caCert); err != nil {
					t.Fatal(err)
				}
			}
			checkMLDSAKey(t, key, cert, test.params)
		})
	}
}

func TestMLDSAOpenSSLExpandedKeyOnly(t *testing.T) {
	skipIfNoMLDSA(t)
	_, _, err := Decode(readTestdata(t, "mldsa44-privonly.p12"), "password")
	if err == nil {
		t.Fatal("expected an error for a private key without a seed")
	}
	// The error must come from x509.ParsePKCS8PrivateKey, not from
	// decryption or the ML-DSA fallback.
	if want := "pkcs12: error parsing PKCS#8 private key: x509: "; !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("got error %q, want prefix %q", err, want)
	}
}

// TestMLDSAEncodeRoundTrip checks that a key decoded from the seed and
// expanded key format can be encoded (in the seed-only format) and decoded.
func TestMLDSAEncodeRoundTrip(t *testing.T) {
	skipIfNoMLDSA(t)
	key, cert, err := Decode(readTestdata(t, "mldsa44.p12"), "password")
	if err != nil {
		t.Fatal(err)
	}
	pfxData, err := Modern.Encode(key, cert, nil, DefaultPassword)
	if err != nil {
		t.Fatal(err)
	}
	decoded, _, err := Decode(pfxData, DefaultPassword)
	if err != nil {
		t.Fatal(err)
	}
	decodedKey, ok := decoded.(*mldsa.PrivateKey)
	if !ok {
		t.Fatalf("got key of type %T, want *mldsa.PrivateKey", decoded)
	}
	if !decodedKey.Equal(key) {
		t.Fatal("round-tripped key differs")
	}
}

// tlv returns the DER encoding of an element with the given tag and contents.
func tlv(t *testing.T, tag cbasn1.Tag, contents ...[]byte) []byte {
	t.Helper()
	var b cryptobyte.Builder
	b.AddASN1(tag, func(b *cryptobyte.Builder) {
		for _, c := range contents {
			b.AddBytes(c)
		}
	})
	der, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func marshalASN1(t *testing.T, v interface{}) []byte {
	t.Helper()
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// mldsaKey builds a PKCS#8 ML-DSA private key (a OneAsymmetricKey).
type mldsaKey struct {
	version    int64
	oid        asn1.ObjectIdentifier
	params     []byte // DER of the algorithm parameters; nil if absent
	privateKey []byte // contents of the privateKey OCTET STRING
	optional   []byte // DER of the elements after privateKey
}

func (k mldsaKey) marshal(t *testing.T) []byte {
	t.Helper()
	return tlv(t, cbasn1.SEQUENCE,
		marshalASN1(t, k.version),
		tlv(t, cbasn1.SEQUENCE, marshalASN1(t, k.oid), k.params),
		tlv(t, cbasn1.OCTET_STRING, k.privateKey),
		k.optional)
}

func TestMLDSAKeyVariants(t *testing.T) {
	skipIfNoMLDSA(t)

	// testdata/mldsa44.key.der is the key in testdata/mldsa44.p12, as written
	// by OpenSSL: version 0, no parameters and no optional fields.
	der := readTestdata(t, "mldsa44.key.der")
	key, err := parsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	_, cert, err := Decode(readTestdata(t, "mldsa44.p12"), "password")
	if err != nil {
		t.Fatal(err)
	}
	checkMLDSAKey(t, key, cert, mldsa.MLDSA44())
	publicKey := key.(*mldsa.PrivateKey).PublicKey().Bytes()

	input := cryptobyte.String(der)
	var oneAsymmetricKey, algorithm, privateKey, both, seed, expandedKey cryptobyte.String
	var version int64
	if !input.ReadASN1(&oneAsymmetricKey, cbasn1.SEQUENCE) ||
		!oneAsymmetricKey.ReadASN1Integer(&version) ||
		!oneAsymmetricKey.ReadASN1(&algorithm, cbasn1.SEQUENCE) ||
		!oneAsymmetricKey.ReadASN1(&privateKey, cbasn1.OCTET_STRING) ||
		!privateKey.ReadASN1(&both, cbasn1.SEQUENCE) ||
		!both.ReadASN1(&seed, cbasn1.OCTET_STRING) ||
		!both.ReadASN1(&expandedKey, cbasn1.OCTET_STRING) {
		t.Fatal("unable to parse testdata/mldsa44.key.der")
	}

	flip := func(b []byte, i int) []byte {
		b = append([]byte(nil), b...)
		b[i] ^= 1
		return b
	}
	bothFormat := func(seed, expandedKey []byte, extra ...[]byte) []byte {
		return tlv(t, cbasn1.SEQUENCE, append([][]byte{
			tlv(t, cbasn1.OCTET_STRING, seed),
			tlv(t, cbasn1.OCTET_STRING, expandedKey),
		}, extra...)...)
	}
	null := marshalASN1(t, asn1.NullRawValue)
	attributesTag := cbasn1.Tag(0).ContextSpecific().Constructed()
	publicKeyTag := cbasn1.Tag(1).ContextSpecific()
	// A friendlyName attribute (RFC 2985).
	attributes := tlv(t, attributesTag, tlv(t, cbasn1.SEQUENCE,
		marshalASN1(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}),
		tlv(t, cbasn1.SET, tlv(t, cbasn1.Tag(30), []byte{0, 'a'}))))
	publicKeyField := tlv(t, publicKeyTag, []byte{0}, publicKey)

	key44 := func(privateKey []byte) mldsaKey {
		return mldsaKey{oid: oidMLDSA44, privateKey: privateKey}
	}
	valid := key44(bothFormat(seed, expandedKey))
	with := func(f func(k *mldsaKey)) []byte {
		k := valid
		f(&k)
		return k.marshal(t)
	}

	if got := valid.marshal(t); string(got) != string(der) {
		t.Fatal("re-encoding testdata/mldsa44.key.der does not round-trip")
	}

	for _, test := range []struct {
		name string
		der  []byte
	}{
		{"empty attributes", with(func(k *mldsaKey) { k.optional = tlv(t, attributesTag) })},
		{"attributes", with(func(k *mldsaKey) { k.optional = attributes })},
		{"public key", with(func(k *mldsaKey) { k.version, k.optional = 1, publicKeyField })},
		{"attributes and public key", with(func(k *mldsaKey) {
			k.version, k.optional = 1, append(append([]byte(nil), attributes...), publicKeyField...)
		})},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := parsePKCS8PrivateKey(test.der)
			if err != nil {
				t.Fatal(err)
			}
			if !got.(*mldsa.PrivateKey).Equal(key) {
				t.Fatal("got a different key")
			}
		})
	}

	for _, test := range []struct {
		name    string
		der     []byte
		wantErr string // empty if the error must come from x509.ParsePKCS8PrivateKey
	}{
		// Inconsistent keys.
		{"wrong seed", key44(bothFormat(flip(seed, 0), expandedKey)).marshal(t), "seed and expanded key do not match"},
		{"wrong rho", key44(bothFormat(seed, flip(expandedKey, 0))).marshal(t), "seed and expanded key do not match"},
		{"wrong K", key44(bothFormat(seed, flip(expandedKey, 40))).marshal(t), "seed and expanded key do not match"},
		{"wrong tr", key44(bothFormat(seed, flip(expandedKey, 100))).marshal(t), "seed and expanded key do not match"},
		{"wrong public key", with(func(k *mldsaKey) {
			k.version, k.optional = 1, tlv(t, publicKeyTag, []byte{0}, flip(publicKey, 0))
		}), "seed and public key do not match"},
		{"empty public key", with(func(k *mldsaKey) { k.version, k.optional = 1, tlv(t, publicKeyTag) }), "seed and public key do not match"},
		{"public key with unused bits", with(func(k *mldsaKey) {
			k.version, k.optional = 1, tlv(t, publicKeyTag, []byte{1}, publicKey)
		}), "seed and public key do not match"},

		// Malformed seed and expanded key.
		{"short seed", key44(bothFormat(seed[:31], expandedKey)).marshal(t), "seed is 31 bytes, want 32"},
		{"short expanded key", key44(bothFormat(seed, expandedKey[:2559])).marshal(t), "expanded key is 2559 bytes, want 2560"},
		{"wrong parameter set", with(func(k *mldsaKey) { k.oid = oidMLDSA65 }), "expanded key is 2560 bytes, want 4032"},
		{"extra element in both", key44(bothFormat(seed, expandedKey, null)).marshal(t), "malformed seed and expanded key"},
		{"tagged seed in both", key44(tlv(t, cbasn1.SEQUENCE,
			tlv(t, cbasn1.Tag(0).ContextSpecific(), seed),
			tlv(t, cbasn1.OCTET_STRING, expandedKey))).marshal(t), "malformed seed and expanded key"},
		{"trailing data after both", key44(append(bothFormat(seed, expandedKey), 0)).marshal(t), "malformed seed and expanded key"},

		// Malformed OneAsymmetricKey.
		{"trailing data", append(valid.marshal(t), 0), "trailing data"},
		{"extra element", with(func(k *mldsaKey) { k.optional = null }), "trailing data"},
		{"reordered optional fields", with(func(k *mldsaKey) {
			k.version, k.optional = 1, append(append([]byte(nil), publicKeyField...), attributes...)
		}), "trailing data"},
		{"primitive attributes", with(func(k *mldsaKey) { k.optional = tlv(t, cbasn1.Tag(0).ContextSpecific()) }), "trailing data"},
		{"constructed public key", with(func(k *mldsaKey) {
			k.version, k.optional = 1, tlv(t, publicKeyTag.Constructed(), tlv(t, cbasn1.BIT_STRING, []byte{0}, publicKey))
		}), "trailing data"},
		{"public key with version 0", with(func(k *mldsaKey) { k.optional = publicKeyField }), "public key requires version 1"},
		{"version 2", with(func(k *mldsaKey) { k.version = 2 }), "unsupported version 2"},
		{"algorithm parameters", with(func(k *mldsaKey) { k.params = null }), "algorithm parameters must be absent"},

		// Not the "both" format.
		{"expanded key only", key44(tlv(t, cbasn1.OCTET_STRING, expandedKey)).marshal(t), ""},
		{"unknown algorithm", with(func(k *mldsaKey) { k.oid = asn1.ObjectIdentifier{1, 2, 3} }), ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := parsePKCS8PrivateKey(test.der)
			if err == nil {
				t.Fatal("expected an error")
			}
			if test.wantErr == "" {
				if !strings.HasPrefix(err.Error(), "x509: ") {
					t.Fatalf("got error %q, want the error from x509.ParsePKCS8PrivateKey", err)
				}
			} else if want := "invalid ML-DSA private key: " + test.wantErr; err.Error() != want {
				t.Fatalf("got error %q, want %q", err, want)
			}
		})
	}
}
