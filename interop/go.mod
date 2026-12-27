// Isolated module: pulls golang-jwt/jwt/v5 and go-jose/go-jose/v4 for
// cross-library interop tests only. Nothing here is reachable from
// github.com/NyeKo-ItL/jwt, so importers never see these dependencies.
module github.com/NyeKo-ItL/jwt/interop

go 1.27.5

require (
	github.com/MichaelFraser99/go-sd-jwt v1.4.0
	github.com/NyeKo-ItL/jwt v0.0.0
	github.com/go-jose/go-jose/v4 v4.1.9
	github.com/golang-jwt/jwt/v5 v5.4.0
)

replace github.com/NyeKo-ItL/jwt => ../
