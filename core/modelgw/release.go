package modelgw

import "github.com/yangguangdijia/warden/core/releasegate"

func routeSubject(parent string, providers []Provider) (releasegate.Subject, error) {
	// Use the ordered routing config, without hashing or exposing credentials.
	// A trusted synthetic result does not attest to the validity of a live key.
	candidate := append([]Provider(nil), providers...)
	for i := range candidate {
		candidate[i].APIKey = ""
	}
	return releasegate.Bind(releasegate.Route, "global", parent, candidate)
}
