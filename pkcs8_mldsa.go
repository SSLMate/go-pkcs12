// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27

package pkcs12

import (
	"crypto/mldsa"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/asn1"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	// see https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
	oidMLDSA44 = asn1.ObjectIdentifier([]int{2, 16, 840, 1, 101, 3, 4, 3, 17})
	oidMLDSA65 = asn1.ObjectIdentifier([]int{2, 16, 840, 1, 101, 3, 4, 3, 18})
	oidMLDSA87 = asn1.ObjectIdentifier([]int{2, 16, 840, 1, 101, 3, 4, 3, 19})
)

// mldsaParameterSet describes an ML-DSA parameter set: k and l are the
// dimensions of the matrix A (FIPS 204, Table 1), and expandedKeySize is the
// size of the skEncode encoding of the private key.
type mldsaParameterSet struct {
	params          mldsa.Parameters
	k, l            byte
	expandedKeySize int
}

func mldsaParameterSetFromOID(oid asn1.ObjectIdentifier) (mldsaParameterSet, bool) {
	switch {
	case oid.Equal(oidMLDSA44):
		return mldsaParameterSet{mldsa.MLDSA44(), 4, 4, 2560}, true
	case oid.Equal(oidMLDSA65):
		return mldsaParameterSet{mldsa.MLDSA65(), 6, 5, 4032}, true
	case oid.Equal(oidMLDSA87):
		return mldsaParameterSet{mldsa.MLDSA87(), 8, 7, 4896}, true
	}
	return mldsaParameterSet{}, false
}

func errInvalidMLDSAKey(reason string) error {
	return errors.New("invalid ML-DSA private key: " + reason)
}

// parseMLDSAPrivateKey parses a PKCS#8 ML-DSA private key whose privateKey
// field holds the "both" alternative of ML-DSA-PrivateKey, as defined in
// draft-ietf-lamps-dilithium-certificates:
//
//	ML-DSA-PrivateKey ::= CHOICE {
//	    seed [0] OCTET STRING (SIZE (32)),
//	    expandedKey OCTET STRING (SIZE (2560 | 4032 | 4896)),
//	    both SEQUENCE {
//	        seed OCTET STRING (SIZE (32)),
//	        expandedKey OCTET STRING (SIZE (2560 | 4032 | 4896))
//	    }
//	}
//
// x509.ParsePKCS8PrivateKey supports only the "seed" alternative.  ok is
// false if der is not an ML-DSA key in the "both" format, in which case the
// caller should report its own error.
//
// The key is reconstructed from the seed.  The expanded key is not used,
// but its first three fields (rho, K and tr, see FIPS 204 skEncode) are
// checked against the seed.  The remaining fields (s1, s2 and t0) are not
// checked, because crypto/mldsa does not expose them.  If the
// OneAsymmetricKey (RFC 5958) contains a public key, it must match the key
// derived from the seed.
func parseMLDSAPrivateKey(der []byte) (key interface{}, ok bool, err error) {
	input := cryptobyte.String(der)
	var (
		oneAsymmetricKey, algorithm cryptobyte.String
		version                     int64
		oid                         asn1.ObjectIdentifier
		privateKey                  cryptobyte.String
	)
	if !input.ReadASN1(&oneAsymmetricKey, cbasn1.SEQUENCE) ||
		!oneAsymmetricKey.ReadASN1Integer(&version) ||
		!oneAsymmetricKey.ReadASN1(&algorithm, cbasn1.SEQUENCE) ||
		!algorithm.ReadASN1ObjectIdentifier(&oid) {
		return nil, false, nil
	}
	set, ok := mldsaParameterSetFromOID(oid)
	if !ok {
		return nil, false, nil
	}
	if !oneAsymmetricKey.ReadASN1(&privateKey, cbasn1.OCTET_STRING) ||
		len(privateKey) == 0 || privateKey[0] != byte(cbasn1.SEQUENCE) {
		// Not the "both" format: x509.ParsePKCS8PrivateKey's error stands.
		return nil, false, nil
	}

	// This is an ML-DSA key in the "both" format, so report our own errors.
	var publicKey cryptobyte.String
	var hasPublicKey bool
	switch {
	case !input.Empty():
		return nil, true, errInvalidMLDSAKey("trailing data")
	case !algorithm.Empty():
		return nil, true, errInvalidMLDSAKey("algorithm parameters must be absent")
	case version != 0 && version != 1:
		return nil, true, errInvalidMLDSAKey(fmt.Sprintf("unsupported version %d", version))
	case !oneAsymmetricKey.SkipOptionalASN1(cbasn1.Tag(0).ContextSpecific().Constructed()):
		return nil, true, errInvalidMLDSAKey("malformed attributes")
	case !oneAsymmetricKey.ReadOptionalASN1(&publicKey, &hasPublicKey, cbasn1.Tag(1).ContextSpecific()):
		return nil, true, errInvalidMLDSAKey("malformed public key")
	case !oneAsymmetricKey.Empty():
		return nil, true, errInvalidMLDSAKey("trailing data")
	case hasPublicKey && version != 1:
		return nil, true, errInvalidMLDSAKey("public key requires version 1")
	}

	var both, seed, expandedKey cryptobyte.String
	if !privateKey.ReadASN1(&both, cbasn1.SEQUENCE) || !privateKey.Empty() ||
		!both.ReadASN1(&seed, cbasn1.OCTET_STRING) ||
		!both.ReadASN1(&expandedKey, cbasn1.OCTET_STRING) || !both.Empty() {
		return nil, true, errInvalidMLDSAKey("malformed seed and expanded key")
	}
	if len(seed) != mldsa.PrivateKeySize {
		return nil, true, errInvalidMLDSAKey(fmt.Sprintf("seed is %d bytes, want %d", len(seed), mldsa.PrivateKeySize))
	}
	if len(expandedKey) != set.expandedKeySize {
		return nil, true, errInvalidMLDSAKey(fmt.Sprintf("expanded key is %d bytes, want %d", len(expandedKey), set.expandedKeySize))
	}

	sk, err := mldsa.NewPrivateKey(set.params, seed)
	if err != nil {
		return nil, true, errors.New("unable to construct ML-DSA private key: " + err.Error())
	}
	pk := sk.PublicKey().Bytes()

	// FIPS 204 KeyGen_internal: (rho, rho', K) = H(seed || k || l, 128),
	// with rho, rho' and K of 32, 64 and 32 bytes, and tr = H(pk, 64).
	// skEncode starts with rho || K || tr.
	h := sha3.SumSHAKE256(append(append([]byte(nil), seed...), set.k, set.l), 128)
	tr := sha3.SumSHAKE256(pk, 64)
	if subtle.ConstantTimeCompare(expandedKey[:32], h[:32]) != 1 ||
		subtle.ConstantTimeCompare(expandedKey[32:64], h[96:128]) != 1 ||
		subtle.ConstantTimeCompare(expandedKey[64:128], tr) != 1 {
		return nil, true, errInvalidMLDSAKey("seed and expanded key do not match")
	}

	if hasPublicKey {
		// A BIT STRING whose first byte is the number of unused bits.
		if len(publicKey) == 0 || publicKey[0] != 0 || subtle.ConstantTimeCompare(publicKey[1:], pk) != 1 {
			return nil, true, errInvalidMLDSAKey("seed and public key do not match")
		}
	}

	return sk, true, nil
}
