// Package baklava is Baklava, version 1: who signed this, and what were they
// allowed?
//
// SPEC.md is the definition; section numbers here are its own. The package
// keeps nothing and calls nobody: no network, no clock, no files. The caller
// gives the time, the organization's [Trust] record, what is [Revoked], the
// names it answers to, and its [App]. Only [GenerateKey] and [NewNonce] use
// the system's randomness.
//
// To check, make a [Verifier]. [Verifier.Action] gives a [Checked]: an action
// that stands may be done, and one used once only after [Unrecorded.Record].
// Functions that act should take an [Allowed], which only this package fills.
//
// To sign, make a [Grant], or a [Signed] of anything else, sign its [Message]
// with a [SecretKey] or anywhere outside ([SigFromOutside]), and Add the
// signatures.
//
// What a person is asked to sign must be shown to them whole (section 7). That
// is for the software that asks, not for this package.
//
// Go cannot promise to wipe memory, so secrets stay in it until it is reused.
package baklava
