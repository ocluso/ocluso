package dotenv

import "regexp"

// settingRe ends names that say what they hold, and it isn't a secret:
// OAUTH2_TOKEN_ENDPOINT is an address, TOKEN_ISSUER a name. Shell files, .env
// files and commands all ask here, so that they agree.
var settingRe = regexp.MustCompile(`(?i)_(?:FILE|PATH|DIR|URLS?|URIS?|ENDPOINTS?|HOST|HOSTNAME|PORT|DOMAIN|ADDRESS|ID|NAME|ISSUER|AUDIENCE|SCOPES?|REGION|TTL|EXPIRY|EXPIRES|EXPIRES_AT|EXPIRES_IN|EXPIRATION)$`)

// SettingName reports whether a variable's name says that it holds a setting,
// such as an address, and not a secret. Only the name: a value in a known key
// format is a key whatever it is called, and callers look at that first.
func SettingName(name string) bool { return settingRe.MatchString(name) }
