// Package hybridtest holds the tests of hybrid chain heads. They live here, outside package verify, because that
// package imports only the standard library and these tests use the ML-DSA-65 implementation and the throwaway-key
// fixture builder.
package hybridtest
