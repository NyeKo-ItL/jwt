package jwt

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"

	jsonv2 "encoding/json/v2"
)

// SD-JWT VC Type Metadata (draft-ietf-oauth-sd-jwt-vc-28 §5): parsing,
// "extends" resolution with integrity and cycle checks (§5.4, §6, §7.4), claim
// metadata merging (§5.6.5) and validation of a credential against it (§5.6).
//
// Nothing here touches the network. A TypeMetadataSource supplies documents:
// the HTTPS fetcher in sdjwtvc_fetch.go, an offline registry, or a cache.

const (
	defaultMaxExtendsDepth   = 8
	maxTypeMetadataBytes     = 1 << 20
	maxTypeMetadataClaims    = 1024
	maxClaimPathLength       = 32
	maxClaimPathStringLength = 1024
)

// ErrTypeMetadata reports Type Metadata that could not be retrieved or
// processed: a fetch failure, a malformed document, a "vct" that does not
// match its reference, a circular or too deep "extends" chain, or an extension
// that breaks the rules of §5.6.5.1. Integrity failures also wrap ErrIntegrity.
var ErrTypeMetadata = errors.New("jwt: SD-JWT VC type metadata")

// ErrClaimConstraint reports a credential that does not satisfy the claim
// metadata of its type (§5.6): a mandatory claim that was not issued, a claim
// that is not selectively disclosable when the type requires it, or one that
// is when the type forbids it.
var ErrClaimConstraint = errors.New("jwt: SD-JWT VC claim constraint violated")

// TypeMetadataSource supplies Type Metadata documents. reference is the "vct"
// of the credential or the "extends" value of the child type; integrity is the
// matching "vct#integrity" or "extends#integrity", or empty. It returns the
// document exactly as published: the caller checks the integrity metadata, the
// "vct" and the structure, so a source need not.
//
// A source decides where a reference may be looked up. It must never fetch an
// arbitrary URL taken from a token: see TypeMetadataFetcher.
type TypeMetadataSource interface {
	TypeMetadata(ctx context.Context, reference, integrity string) ([]byte, error)
}

// TypeMetadataSourceFunc adapts a function to TypeMetadataSource.
type TypeMetadataSourceFunc func(ctx context.Context, reference, integrity string) ([]byte, error)

// TypeMetadata implements TypeMetadataSource.
func (f TypeMetadataSourceFunc) TypeMetadata(ctx context.Context, reference, integrity string) ([]byte, error) {
	return f(ctx, reference, integrity)
}

// TypeMetadataSet is a TypeMetadataSource over documents the application
// already holds, keyed by their "vct": a registry (§5.3.2) or a pre-populated
// cache (§5.3.4). It never uses the network, so it also serves offline.
type TypeMetadataSet map[string][]byte

// TypeMetadata implements TypeMetadataSource.
func (s TypeMetadataSet) TypeMetadata(_ context.Context, reference, _ string) ([]byte, error) {
	doc, ok := s[reference]
	if !ok {
		return nil, fmt.Errorf("%w: no document for %q", ErrTypeMetadata, reference)
	}

	return doc, nil
}

// TypeMetadata is a parsed Type Metadata document (§5.2). Use
// ResolveTypeMetadata to obtain the effective metadata of a type, which has
// its "extends" chain applied.
type TypeMetadata struct {
	// VCT is the type the document describes.
	VCT string
	// Name and Description are for developers (§5.2).
	Name        string
	Description string
	// Extends is the type this one extends; ExtendsIntegrity its integrity
	// metadata. In effective metadata they are those of the document itself.
	Extends          string
	ExtendsIntegrity string
	// Display is the "display" array as published (§5.5), unparsed: rendering
	// is the application's concern. In effective metadata it is the closest
	// definition in the chain (§5.5.2).
	Display json.RawMessage
	// Claims is the claim metadata (§5.6). In effective metadata it is the
	// merge of the whole chain (§5.6.5).
	Claims []ClaimMetadata
}

// Selective disclosure rules of a claim (§5.6.4).
const (
	// SDAlways: the Issuer MUST make the claim selectively disclosable.
	SDAlways = "always"
	// SDAllowed: the Issuer MAY. This is the default.
	SDAllowed = "allowed"
	// SDNever: the Issuer MUST NOT.
	SDNever = "never"
)

// ClaimMetadata describes one claim or set of claims (§5.6).
type ClaimMetadata struct {
	// Path selects the claims (§5.6.1): each element is a string (an object
	// key), nil (every element of an array) or an int (an array index).
	Path []any
	// Mandatory means the Issuer must include the claim (§5.6.3).
	Mandatory bool
	// SD is SDAlways, SDAllowed or SDNever; empty means SDAllowed (§5.6.4).
	SD string
	// Display is the claim's "display" array as published.
	Display json.RawMessage

	// mandatorySet records that "mandatory" was written, even as false: an
	// extending type may not write false over a mandatory claim.
	mandatorySet bool
}

// ParseTypeMetadata parses and validates a Type Metadata document (§5.2): a
// JSON object without duplicate members, with a "vct", and whose "claims" are
// well-formed (§5.6). Properties it does not know are ignored. The document is
// limited to 1 MiB, 1024 claims and 32-element paths.
func ParseTypeMetadata(data []byte) (*TypeMetadata, error) {
	if len(data) > maxTypeMetadataBytes {
		return nil, fmt.Errorf("%w: document exceeds %d bytes", ErrTypeMetadata, maxTypeMetadataBytes)
	}

	var doc map[string]jsontext.Value
	if err := decodeObject(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: not a JSON object: %w", ErrTypeMetadata, err)
	}

	var m TypeMetadata

	for _, f := range []struct {
		name     string
		dst      *string
		required bool
	}{
		{"vct", &m.VCT, true},
		{"name", &m.Name, false},
		{"description", &m.Description, false},
		{"extends", &m.Extends, false},
		{"extends#integrity", &m.ExtendsIntegrity, false},
	} {
		raw, ok := doc[f.name]
		if !ok {
			if f.required {
				return nil, fmt.Errorf("%w: %q is required (§5.2)", ErrTypeMetadata, f.name)
			}

			continue
		}

		if err := decodeStrict(raw, f.dst); err != nil || raw.Kind() != '"' {
			return nil, fmt.Errorf("%w: %q must be a string", ErrTypeMetadata, f.name)
		}
	}

	if m.VCT == "" {
		return nil, fmt.Errorf("%w: %q is empty", ErrTypeMetadata, "vct")
	}

	if err := checkExtends(&m); err != nil {
		return nil, err
	}

	if raw, ok := doc["display"]; ok {
		if raw.Kind() != '[' {
			return nil, fmt.Errorf("%w: \"display\" must be an array (§5.5)", ErrTypeMetadata)
		}

		m.Display = raw
	}

	if raw, ok := doc["claims"]; ok {
		claims, err := parseClaimMetadata(raw)
		if err != nil {
			return nil, err
		}

		m.Claims = claims
	}

	return &m, nil
}

func checkExtends(m *TypeMetadata) error {
	if m.ExtendsIntegrity != "" && m.Extends == "" {
		return fmt.Errorf("%w: \"extends#integrity\" without \"extends\" (§6)", ErrTypeMetadata)
	}

	if m.Extends == "" {
		return nil
	}

	if _, err := url.Parse(m.Extends); err != nil {
		return fmt.Errorf("%w: \"extends\" is not a URI: %w", ErrTypeMetadata, err)
	}

	if m.ExtendsIntegrity != "" {
		if _, err := parseIntegrity(m.ExtendsIntegrity); err != nil {
			return fmt.Errorf("%w: \"extends#integrity\": %w", ErrTypeMetadata, err)
		}
	}

	return nil
}

func parseClaimMetadata(raw jsontext.Value) ([]ClaimMetadata, error) {
	var list []jsontext.Value
	if err := decodeStrict(raw, &list); err != nil || list == nil {
		return nil, fmt.Errorf("%w: \"claims\" must be an array of objects (§5.6)", ErrTypeMetadata)
	}

	if len(list) > maxTypeMetadataClaims {
		return nil, fmt.Errorf("%w: more than %d claim metadata objects", ErrTypeMetadata, maxTypeMetadataClaims)
	}

	out := make([]ClaimMetadata, 0, len(list))

	for i, item := range list {
		var obj map[string]jsontext.Value
		if err := decodeObject(item, &obj); err != nil {
			return nil, fmt.Errorf("%w: claims[%d] is not an object", ErrTypeMetadata, i)
		}

		cm, err := parseClaimMetadataObject(obj)
		if err != nil {
			return nil, fmt.Errorf("claims[%d]: %w", i, err)
		}

		out = append(out, cm)
	}

	return out, nil
}

func parseClaimMetadataObject(obj map[string]jsontext.Value) (ClaimMetadata, error) {
	var cm ClaimMetadata

	rawPath, ok := obj["path"]
	if !ok {
		return cm, fmt.Errorf("%w: \"path\" is required (§5.6)", ErrTypeMetadata)
	}

	path, err := parseClaimPath(rawPath)
	if err != nil {
		return cm, err
	}

	cm.Path = path

	if raw, ok := obj["mandatory"]; ok {
		if raw.Kind() != 't' && raw.Kind() != 'f' {
			return cm, fmt.Errorf("%w: \"mandatory\" must be a boolean (§5.6.3)", ErrTypeMetadata)
		}

		cm.Mandatory = raw.Kind() == 't'
		cm.mandatorySet = true
	}

	if raw, ok := obj["sd"]; ok {
		if err := decodeStrict(raw, &cm.SD); err != nil || raw.Kind() != '"' {
			return cm, fmt.Errorf("%w: \"sd\" must be a string (§5.6.4)", ErrTypeMetadata)
		}

		if cm.SD != SDAlways && cm.SD != SDAllowed && cm.SD != SDNever {
			return cm, fmt.Errorf("%w: \"sd\" is %q, not always, allowed or never (§5.6.4)", ErrTypeMetadata, cm.SD)
		}
	}

	if raw, ok := obj["display"]; ok && raw.Kind() == '[' {
		cm.Display = raw
	}

	return cm, nil
}

// parseClaimPath reads a claim path (§5.6.1): a non-empty array of strings,
// nulls and non-negative integers.
func parseClaimPath(raw jsontext.Value) ([]any, error) {
	var elems []jsontext.Value
	if err := decodeStrict(raw, &elems); err != nil || len(elems) == 0 {
		return nil, fmt.Errorf("%w: \"path\" must be a non-empty array (§5.6.1)", ErrTypeMetadata)
	}

	if len(elems) > maxClaimPathLength {
		return nil, fmt.Errorf("%w: \"path\" has more than %d elements", ErrTypeMetadata, maxClaimPathLength)
	}

	path := make([]any, 0, len(elems))

	for _, e := range elems {
		switch e.Kind() {
		case '"':
			var s string
			if err := decodeStrict(e, &s); err != nil || len(s) > maxClaimPathStringLength {
				return nil, fmt.Errorf("%w: invalid string in \"path\"", ErrTypeMetadata)
			}

			path = append(path, s)
		case 'n':
			path = append(path, nil)
		case '0':
			n, err := strconv.ParseUint(string(e), 10, 31)
			if err != nil {
				return nil, fmt.Errorf("%w: \"path\" holds a number that is not a non-negative integer (§5.6.1)", ErrTypeMetadata)
			}

			path = append(path, int(n))
		default:
			return nil, fmt.Errorf("%w: \"path\" elements are strings, null or non-negative integers (§5.6.1)", ErrTypeMetadata)
		}
	}

	return path, nil
}

func pathEqual(a, b []any) bool {
	return slices.Equal(a, b)
}

// ResolveTypeMetadata retrieves the Type Metadata of vct from source, then
// that of every type it extends (§5.4), and returns the effective metadata
// (§5.6.5, §5.5.2). It enforces, for every document:
//
//   - the integrity metadata (§6) the referencing credential or document
//     gives, before the document is parsed;
//   - that the document's "vct" equals the reference it was retrieved with
//     (§5.3);
//   - that the "extends" chain has no cycle (§7.4) and at most maxDepth
//     documents (zero means 8);
//   - that no extension relaxes "sd" or "mandatory" (§5.6.5.1).
//
// Every failure wraps ErrTypeMetadata; integrity failures also wrap
// ErrIntegrity.
func ResolveTypeMetadata(ctx context.Context, source TypeMetadataSource, vct, integrity string, maxDepth int) (*TypeMetadata, error) {
	if source == nil {
		return nil, fmt.Errorf("%w: no source", ErrTypeMetadata)
	}

	if maxDepth <= 0 {
		maxDepth = defaultMaxExtendsDepth
	}

	var chain []*TypeMetadata // most derived first

	seen := map[string]struct{}{}
	ref, integ := vct, integrity

	for {
		if _, loop := seen[ref]; loop {
			return nil, fmt.Errorf("%w: %q extends itself, directly or not (§7.4)", ErrTypeMetadata, ref)
		}

		if len(chain) >= maxDepth {
			return nil, fmt.Errorf("%w: the \"extends\" chain is longer than %d", ErrTypeMetadata, maxDepth)
		}

		seen[ref] = struct{}{}

		doc, err := source.TypeMetadata(ctx, ref, integ)
		if err != nil {
			if errors.Is(err, ErrTypeMetadata) {
				return nil, err
			}

			return nil, fmt.Errorf("%w: retrieving %q: %w", ErrTypeMetadata, ref, err)
		}

		if integ != "" {
			if err := VerifyIntegrity(doc, integ); err != nil {
				return nil, fmt.Errorf("%w: %q: %w", ErrTypeMetadata, ref, err)
			}
		}

		meta, err := ParseTypeMetadata(doc)
		if err != nil {
			return nil, fmt.Errorf("type %q: %w", ref, err)
		}

		if meta.VCT != ref {
			return nil, fmt.Errorf("%w: the document retrieved for %q describes %q (§5.3)", ErrTypeMetadata, ref, meta.VCT)
		}

		chain = append(chain, meta)

		if meta.Extends == "" {
			break
		}

		ref, integ = meta.Extends, meta.ExtendsIntegrity
	}

	return mergeTypeMetadata(chain)
}

// mergeTypeMetadata applies chain (most derived first) from the base up.
func mergeTypeMetadata(chain []*TypeMetadata) (*TypeMetadata, error) {
	eff := *chain[0]
	eff.Display = nil
	eff.Claims = nil

	for i := len(chain) - 1; i >= 0; i-- {
		doc := chain[i]

		if doc.Display != nil {
			eff.Display = doc.Display // §5.5.2: the child's display replaces the base's
		}

		for _, c := range doc.Claims {
			idx := slices.IndexFunc(eff.Claims, func(have ClaimMetadata) bool { return pathEqual(have.Path, c.Path) })
			if idx < 0 {
				eff.Claims = append(eff.Claims, c)

				continue
			}

			merged, err := extendClaimMetadata(eff.Claims[idx], c)
			if err != nil {
				return nil, fmt.Errorf("%w: type %q: %w", ErrTypeMetadata, doc.VCT, err)
			}

			eff.Claims[idx] = merged
		}
	}

	return &eff, nil
}

// extendClaimMetadata combines a base claim definition with the extending
// type's (§5.6.5): the child's properties win, except that "sd" and
// "mandatory" cannot be relaxed (§5.6.5.1).
func extendClaimMetadata(base, child ClaimMetadata) (ClaimMetadata, error) {
	out := base

	if child.Display != nil {
		out.Display = child.Display // contents are never merged
	}

	baseSD := base.SD
	if baseSD == "" {
		baseSD = SDAllowed
	}

	if child.SD != "" {
		if baseSD != SDAllowed && child.SD != baseSD {
			return ClaimMetadata{}, fmt.Errorf("a claim marked sd=%s cannot become sd=%s (§5.6.5.1)", baseSD, child.SD)
		}

		out.SD = child.SD
	}

	if base.Mandatory && child.mandatorySet && !child.Mandatory {
		return ClaimMetadata{}, errors.New("a mandatory claim cannot become optional (§5.6.5.1)")
	}

	out.Mandatory = base.Mandatory || child.Mandatory

	return out, nil
}

// claimItem is a position reached while evaluating a claim path.
type claimItem struct {
	value any
	path  string
	// hidden: an array element that was issued but not disclosed; its
	// contents are unknown.
	hidden bool
	// sd: revealed by a Disclosure (or hidden, which implies one).
	sd bool
}

// ValidateClaims checks the credential against the claim metadata (§5.6):
//
//   - a claim path must be evaluable: a string component needs an object and
//     null or an index needs an array (§5.6.1.2);
//   - a mandatory claim must have been issued. A claim that the Holder did not
//     disclose cannot be told from one that was never issued, so absence is
//     only a violation where the credential shows nothing could be hidden: the
//     object has no undisclosed digest, or the array index is past the issued
//     length (§5.6);
//   - a claim must be selectively disclosable when sd is "always" and must not
//     be when it is "never", judged on the claim itself, not on its ancestors
//     (§5.6.4). Undisclosed array elements count as selectively disclosable.
//
// Failures wrap ErrClaimConstraint.
func (m *TypeMetadata) ValidateClaims(res *SDResult) error {
	if len(m.Claims) == 0 {
		return nil
	}

	var root any
	if err := jsonv2.Unmarshal(res.Payload, &root); err != nil {
		return fmt.Errorf("%w: payload: %w", ErrClaimConstraint, err)
	}

	disclosed := make(map[string]struct{}, len(res.Disclosures))
	for _, d := range res.Disclosures {
		disclosed[d.Path] = struct{}{}
	}

	layout := res.layout
	if layout == nil {
		layout = &sdLayout{hidden: map[string]int{}, arrays: map[string][]sdSlot{}}
	}

	for _, c := range m.Claims {
		items, missing, err := selectClaims(root, c.Path, disclosed, layout)
		if err != nil {
			return err
		}

		if c.Mandatory && missing {
			return fmt.Errorf("%w: the mandatory claim %s was not issued (§5.6.3)", ErrClaimConstraint, describePath(c.Path))
		}

		for _, it := range items {
			isSD := it.sd || it.hidden

			switch c.SD {
			case SDAlways:
				if !isSD {
					return fmt.Errorf("%w: %s must be selectively disclosable (sd=always, §5.6.4)", ErrClaimConstraint, describePath(c.Path))
				}
			case SDNever:
				if isSD {
					return fmt.Errorf("%w: %s must not be selectively disclosable (sd=never, §5.6.4)", ErrClaimConstraint, describePath(c.Path))
				}
			}
		}
	}

	return nil
}

// selectClaims evaluates a claim path (§5.6.1.2). missing reports that a key
// or index of the path is certainly absent from the credential as issued.
func selectClaims(root any, path []any, disclosed map[string]struct{}, layout *sdLayout) (items []claimItem, missing bool, err error) {
	cur := []claimItem{{value: root}}

	for _, comp := range path {
		var next []claimItem

		for _, it := range cur {
			if it.hidden {
				continue // contents unknown: deeper components select nothing
			}

			sel, miss, err := selectComponent(it, comp, disclosed, layout)
			if err != nil {
				return nil, false, err
			}

			missing = missing || miss

			next = append(next, sel...)
		}

		cur = next
	}

	return cur, missing, nil
}

func selectComponent(it claimItem, comp any, disclosed map[string]struct{}, layout *sdLayout) (sel []claimItem, missing bool, err error) {
	switch c := comp.(type) {
	case string:
		obj, ok := it.value.(map[string]any)
		if !ok {
			return nil, false, fmt.Errorf("%w: the path component %q is applied to something that is not an object (§5.6.1.2)", ErrClaimConstraint, c)
		}

		child, ok := obj[c]
		if !ok {
			return nil, layout.hidden[it.path] == 0, nil
		}

		childPath := it.path + "/" + escapePointerToken(c)
		_, sd := disclosed[childPath]

		return []claimItem{{value: child, path: childPath, sd: sd}}, false, nil
	case nil:
		arr, slots, ok := arraySlots(it, layout)
		if !ok {
			return nil, false, fmt.Errorf("%w: a null path component is applied to something that is not an array (§5.6.1.2)", ErrClaimConstraint)
		}

		for _, s := range slots {
			sel = append(sel, slotItem(it, arr, s))
		}

		return sel, false, nil
	case int:
		arr, slots, ok := arraySlots(it, layout)
		if !ok {
			return nil, false, fmt.Errorf("%w: the index %d is applied to something that is not an array (§5.6.1.2)", ErrClaimConstraint, c)
		}

		if c >= len(slots) {
			return nil, true, nil
		}

		return []claimItem{slotItem(it, arr, slots[c])}, false, nil
	}

	return nil, false, fmt.Errorf("%w: unsupported path component", ErrClaimConstraint)
}

func arraySlots(it claimItem, layout *sdLayout) ([]any, []sdSlot, bool) {
	arr, ok := it.value.([]any)
	if !ok {
		return nil, nil, false
	}

	slots, ok := layout.arrays[it.path]
	if !ok {
		slots = make([]sdSlot, len(arr))
		for i := range arr {
			slots[i] = sdSlot{index: i}
		}
	}

	return arr, slots, true
}

func slotItem(parent claimItem, arr []any, s sdSlot) claimItem {
	if s.index < 0 || s.index >= len(arr) {
		return claimItem{hidden: true, sd: true}
	}

	return claimItem{value: arr[s.index], path: parent.path + "/" + strconv.Itoa(s.index), sd: s.fromDisclosure}
}

func describePath(path []any) string {
	b, _ := jsonv2.Marshal(path) // a path holds only strings, integers and nulls

	return string(b)
}
