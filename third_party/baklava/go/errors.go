package baklava

import (
	"errors"
	"fmt"
)

// Code is why something was refused: one of the codes of section 10.
type Code string

const (
	// Malformed: not written the one way there is, or not of the shape the
	// spec gives.
	Malformed    Code = "malformed"
	WrongVersion Code = "wrong_version"
	WrongOrg     Code = "wrong_org"
	WrongApp     Code = "wrong_app"
	// WrongPlace: the action's `at` is not a name this verifier answers to.
	WrongPlace Code = "wrong_place"
	// UnknownAlg: a key of a kind this package lacks, or this app does not take.
	UnknownAlg Code = "unknown_alg"
	// BadSignature: a signature that is not good, not by a key of the signer,
	// or for something else than what it came with.
	BadSignature Code = "bad_signature"
	// NotEnough: every signature is good, and more are needed.
	NotEnough        Code = "not_enough"
	NotYet           Code = "not_yet"
	Expired          Code = "expired"
	LastsTooLong     Code = "lasts_too_long"
	NotAllowedToPass Code = "not_allowed_to_pass"
	WrongProof       Code = "wrong_proof"
	IsRevoked        Code = "revoked"
	ListTooOld       Code = "list_too_old"
	UnknownTerm      Code = "unknown_term"
	UnknownType      Code = "unknown_type"
	AlreadyUsed      Code = "already_used"
)

// Codes gives every code of section 10, in its order.
func Codes() []Code {
	return []Code{
		Malformed, WrongVersion, WrongOrg, WrongApp, WrongPlace, UnknownAlg,
		BadSignature, NotEnough, NotYet, Expired, LastsTooLong,
		NotAllowedToPass, WrongProof, IsRevoked, ListTooOld, UnknownTerm,
		UnknownType, AlreadyUsed,
	}
}

// Refusal is the error for whatever the spec refuses. Detail is for a log: it
// names fields, never a secret, and at most a short, escaped piece of an
// unknown name.
type Refusal struct {
	Code   Code
	Detail string
}

func (r *Refusal) Error() string { return string(r.Code) + ": " + r.Detail }

// AppSaysNo is the error for what is signed as it must be and the app does not
// allow. Baklava has no code for that.
type AppSaysNo struct {
	// Err is the app's own reason.
	Err error
}

func (n *AppSaysNo) Error() string { return fmt.Sprintf("the app says no: %v", n.Err) }
func (n *AppSaysNo) Unwrap() error { return n.Err }

// CodeOf gives the code of a refusal, or "" if err is anything else, such as an
// app's own no.
func CodeOf(err error) Code {
	var no *AppSaysNo
	var refusal *Refusal
	if errors.As(err, &no) || !errors.As(err, &refusal) {
		return ""
	}
	return refusal.Code
}

func refuse(code Code, format string, a ...any) error {
	return &Refusal{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// printable makes a name from outside short and safe to print.
func printable(name string) string {
	runes := []rune(name)
	if len(runes) > 40 {
		runes = runes[:40]
	}
	return fmt.Sprintf("%+q", string(runes))
}
