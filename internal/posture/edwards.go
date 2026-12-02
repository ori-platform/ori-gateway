// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package posture

import "math/big"

// Affine edwards25519 arithmetic over math/big, used only to admit public
// keys under ed25519-key-admission/v1. Keys are public, so nothing here needs
// to run in constant time; signatures are verified by crypto/ed25519, which
// implements ed25519-verification/v1's cofactorless equation with strict
// decoding.

var (
	fieldP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	// curveD is -121665/121666 mod p.
	curveD = func() *big.Int {
		num := new(big.Int).Sub(fieldP, big.NewInt(121665))
		den := new(big.Int).ModInverse(big.NewInt(121666), fieldP)
		return num.Mul(num, den).Mod(num, fieldP)
	}()
	// sqrtM1 is a square root of -1 mod p: 2^((p-1)/4).
	sqrtM1 = new(big.Int).Exp(big.NewInt(2), new(big.Int).Rsh(new(big.Int).Sub(fieldP, big.NewInt(1)), 2), fieldP)
	// groupL is the prime order of the base point.
	groupL, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
)

type point struct{ x, y *big.Int }

func identity() point { return point{x: big.NewInt(0), y: big.NewInt(1)} }

func (a point) isIdentity() bool { return a.x.Sign() == 0 && a.y.Cmp(big.NewInt(1)) == 0 }

func modP(v *big.Int) *big.Int { return v.Mod(v, fieldP) }

// add is the complete twisted Edwards addition law for a = -1.
func add(a, b point) point {
	x1y2 := modP(new(big.Int).Mul(a.x, b.y))
	y1x2 := modP(new(big.Int).Mul(a.y, b.x))
	y1y2 := modP(new(big.Int).Mul(a.y, b.y))
	x1x2 := modP(new(big.Int).Mul(a.x, b.x))
	dxy := modP(new(big.Int).Mul(curveD, modP(new(big.Int).Mul(x1x2, y1y2))))
	xDen := modP(new(big.Int).Add(big.NewInt(1), dxy))
	yDen := modP(new(big.Int).Sub(big.NewInt(1), dxy))
	x3 := modP(new(big.Int).Mul(modP(new(big.Int).Add(x1y2, y1x2)), new(big.Int).ModInverse(xDen, fieldP)))
	y3 := modP(new(big.Int).Mul(modP(new(big.Int).Add(y1y2, x1x2)), new(big.Int).ModInverse(yDen, fieldP)))
	return point{x: x3, y: y3}
}

func scalarMult(k *big.Int, a point) point {
	result := identity()
	for i := k.BitLen() - 1; i >= 0; i-- {
		result = add(result, result)
		if k.Bit(i) == 1 {
			result = add(result, a)
		}
	}
	return result
}

// admitKey applies ed25519-key-admission/v1's refusal clauses, in order, to a
// 32-byte encoding. It returns the first clause that holds, or "" when the
// key is admitted.
func admitKey(encoded [32]byte) string {
	le := encoded
	sign := le[31] >> 7
	le[31] &= 0x7f
	be := make([]byte, 32)
	for i := range le {
		be[31-i] = le[i]
	}
	y := new(big.Int).SetBytes(be)
	if y.Cmp(fieldP) >= 0 {
		return "non_canonical"
	}
	yy := modP(new(big.Int).Mul(y, y))
	u := modP(new(big.Int).Sub(yy, big.NewInt(1)))
	v := modP(new(big.Int).Add(modP(new(big.Int).Mul(curveD, yy)), big.NewInt(1)))
	x2 := modP(new(big.Int).Mul(u, new(big.Int).ModInverse(v, fieldP)))
	var x *big.Int
	if x2.Sign() == 0 {
		x = big.NewInt(0)
	} else {
		// x2 is a square exactly when its Legendre symbol is 1.
		if new(big.Int).Exp(x2, new(big.Int).Rsh(new(big.Int).Sub(fieldP, big.NewInt(1)), 1), fieldP).Cmp(big.NewInt(1)) != 0 {
			return "off_curve"
		}
		x = new(big.Int).Exp(x2, new(big.Int).Rsh(new(big.Int).Add(fieldP, big.NewInt(3)), 3), fieldP)
		if modP(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
			x = modP(x.Mul(x, sqrtM1))
		}
	}
	if x.Sign() == 0 && sign == 1 {
		return "invalid_sign"
	}
	if x.Sign() != 0 && uint(x.Bit(0)) != uint(sign) {
		x = new(big.Int).Sub(fieldP, x)
	}
	a := point{x: x, y: y}
	if scalarMult(big.NewInt(8), a).isIdentity() {
		return "small_order"
	}
	if !scalarMult(groupL, a).isIdentity() {
		return "mixed_order"
	}
	return ""
}
