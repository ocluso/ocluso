package checks

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

// JWTClaims holds the time claims of a JWT (signature NOT verified: ocluso
// only reads expiry; validity against the issuer needs a custom check).
type JWTClaims struct {
	Exp *time.Time
	Nbf *time.Time
	Iat *time.Time
	Sub string
	Iss string
	Scp string // JFrog's scope claim
}

// LooksLikeJWT reports whether v is a compact JWS with a JSON header.
func LooksLikeJWT(v string) bool {
	_, err := ParseJWT(v)
	return err == nil
}

func b64(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	return base64.RawURLEncoding.DecodeString(s)
}

type errString string

func (e errString) Error() string { return string(e) }

// ParseJWT decodes header and claims.
func ParseJWT(v string) (*JWTClaims, error) {
	parts := strings.Split(strings.TrimSpace(v), ".")
	if len(parts) != 3 {
		return nil, errString("not a JWT")
	}
	hb, err := b64(parts[0])
	if err != nil {
		return nil, errString("not a JWT")
	}
	var hdr map[string]any
	if json.Unmarshal(hb, &hdr) != nil || hdr["alg"] == nil {
		return nil, errString("not a JWT")
	}
	pb, err := b64(parts[1])
	if err != nil {
		return nil, errString("JWT payload is not base64url")
	}
	var claims map[string]any
	if err := json.Unmarshal(pb, &claims); err != nil {
		return nil, errString("JWT payload is not JSON")
	}
	c := &JWTClaims{}
	num := func(k string) *time.Time {
		if f, ok := claims[k].(float64); ok {
			t := time.Unix(int64(f), 0).UTC()
			return &t
		}
		return nil
	}
	c.Exp, c.Nbf, c.Iat = num("exp"), num("nbf"), num("iat")
	c.Sub, _ = claims["sub"].(string)
	c.Iss, _ = claims["iss"].(string)
	c.Scp, _ = claims["scp"].(string)
	return c, nil
}

func jwtCheck(value string, now time.Time) Result {
	c, err := ParseJWT(value)
	if err != nil {
		return Result{Status: "invalid", Message: err.Error()}
	}
	r := Result{Status: "valid", ExpiresAt: c.Exp, Identity: c.Sub}
	if c.Iss != "" {
		r.Identity = strings.TrimSpace(c.Sub + " @ " + c.Iss)
	}
	switch {
	case c.Exp != nil && !now.Before(*c.Exp):
		r.Status, r.Message = "invalid", "JWT expired at "+c.Exp.Format(time.RFC3339)
	case c.Nbf != nil && now.Before(*c.Nbf):
		r.Status, r.Message = "invalid", "JWT not valid before "+c.Nbf.Format(time.RFC3339)
	case c.Exp == nil:
		r.NoExpiry = true
		r.Message = "JWT has no exp claim (signature not verified; add --check-url to verify with the issuer)"
	default:
		r.Message = "JWT not expired (signature not verified; add --check-url to verify with the issuer)"
	}
	return r
}
