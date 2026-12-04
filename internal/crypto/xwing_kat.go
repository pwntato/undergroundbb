package crypto

import (
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
)

// encapsulate768Derandomized is ML-KEM-768 encapsulation with fixed coins,
// reachable only through HybridWrapDeterministic for the test vectors.
// mlkemtest documents it as for known-answer tests only, and that is the
// only path that reaches it.
func encapsulate768Derandomized(ek *mlkem.EncapsulationKey768, coins []byte) (sharedKey, ciphertext []byte, err error) {
	return mlkemtest.Encapsulate768(ek, coins)
}
