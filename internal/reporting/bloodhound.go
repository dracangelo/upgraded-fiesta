package reporting

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"

	"enumscan/internal/models"
)

// BloodHound-compatible export. The output mirrors the JSON collections emitted
// by SharpHound v4/v5 (`users.json`, `groups.json`, `computers.json`,
// `domains.json`) so an operator can load an authorized assessment's directory
// enumeration directly into BloodHound. Only objects actually observed during
// LDAP/SMB enumeration are emitted; identifiers are never fabricated.

// BloodHoundSchemaVersion is the default meta.version written to collections.
const BloodHoundSchemaVersion = 5

type bloodHoundMeta struct {
	Count   int    `json:"count"`
	Type    string `json:"type"`
	Version int    `json:"version"`
}

type bloodHoundCollection struct {
	Meta bloodHoundMeta   `json:"meta"`
	Data []map[string]any `json:"data"`
}

// BloodHoundArchive is the full set of BloodHound JSON collections for a scan.
type BloodHoundArchive struct {
	Users     bloodHoundCollection `json:"users"`
	Groups    bloodHoundCollection `json:"groups"`
	Computers bloodHoundCollection `json:"computers"`
	Domains   bloodHoundCollection `json:"domains"`
}

// ExportBloodHoundJSON returns the whole archive as a single indented JSON
// document. Retained for callers that persist one combined artifact.
func ExportBloodHoundJSON(assets []models.Asset) ([]byte, error) {
	return json.MarshalIndent(BuildBloodHoundArchive(assets, BloodHoundSchemaVersion), "", "  ")
}

// ExportBloodHoundArchive returns the four SharpHound-compatible files keyed by
// their canonical filenames.
func ExportBloodHoundArchive(assets []models.Asset) (map[string][]byte, error) {
	archive := BuildBloodHoundArchive(assets, BloodHoundSchemaVersion)
	files := map[string][]byte{}
	for name, collection := range map[string]bloodHoundCollection{
		"users.json":     archive.Users,
		"groups.json":    archive.Groups,
		"computers.json": archive.Computers,
		"domains.json":   archive.Domains,
	} {
		encoded, err := json.MarshalIndent(collection, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("encode %s: %w", name, err)
		}
		files[name] = encoded
	}
	return files, nil
}

// BuildBloodHoundArchive converts persisted enumeration assets into the four
// BloodHound collections. version selects the SharpHound schema meta.version.
func BuildBloodHoundArchive(assets []models.Asset, version int) BloodHoundArchive {
	if version <= 0 {
		version = BloodHoundSchemaVersion
	}
	var users, groups, computers, domains []map[string]any
	seen := map[string]bool{}
	domainsByValue := map[string]string{}

	for _, asset := range assets {
		metadata := parseAssetMetadata(asset.Metadata)
		kind := strings.ToLower(strings.TrimSpace(asset.Type))
		value := strings.TrimSpace(asset.Value)
		if value == "" {
			continue
		}

		switch kind {
		case "active_directory_domain", "ldap_naming_context":
			domain := bloodHoundDomainName(value)
			if domain == "" || seen["domain:"+domain] {
				continue
			}
			seen["domain:"+domain] = true
			domainsByValue[strings.ToLower(value)] = domain
			entry := map[string]any{
				"ObjectIdentifier": bloodHoundObjectID(metadata, domain),
				"Name":             domain,
				"ObjectType":       "Domain",
				"NamingContext":    value,
			}
			if sid := bloodHoundSID(metadata); sid != "" {
				entry["ObjectIdentifier"] = sid
			}
			domains = append(domains, entry)
		case "ldap_user", "ad_user", "domain_user":
			if seen["user:"+value] {
				continue
			}
			seen["user:"+value] = true
			users = append(users, bloodHoundPrincipal("User", value, metadata))
		case "ldap_group", "ad_group", "domain_group":
			if seen["group:"+value] {
				continue
			}
			seen["group:"+value] = true
			groups = append(groups, bloodHoundPrincipal("Group", value, metadata))
		case "smb_service", "kerberos_service", "host", "active_directory_host":
			host := bloodHoundHostName(value)
			if host == "" || seen["computer:"+host] {
				continue
			}
			seen["computer:"+host] = true
			entry := map[string]any{
				"ObjectIdentifier": bloodHoundObjectID(metadata, host),
				"Name":             host,
				"ObjectType":       "Computer",
			}
			if sid := bloodHoundSID(metadata); sid != "" {
				entry["ObjectIdentifier"] = sid
			}
			computers = append(computers, entry)
		}
	}

	// Naming contexts observed elsewhere (for example RootDSE only) still prove
	// the domain exists, so record them without duplicating host entries.
	for _, asset := range assets {
		if strings.EqualFold(asset.Type, "active_directory_domain") {
			continue
		}
		if domain := bloodHoundDomainName(asset.Value); strings.Contains(strings.ToLower(asset.Value), "dc=") && domain != "" {
			if _, ok := domainsByValue[strings.ToLower(asset.Value)]; !ok && !seen["domain:"+domain] {
				seen["domain:"+domain] = true
				domains = append(domains, map[string]any{
					"ObjectIdentifier": bloodHoundObjectID(parseAssetMetadata(asset.Metadata), domain),
					"Name":             domain,
					"ObjectType":       "Domain",
					"NamingContext":    asset.Value,
				})
			}
		}
	}

	sortBloodHound(users)
	sortBloodHound(groups)
	sortBloodHound(computers)
	sortBloodHound(domains)

	return BloodHoundArchive{
		Users:     bloodHoundCollection{Meta: bloodHoundMeta{Count: len(users), Type: "users", Version: version}, Data: nonNil(users)},
		Groups:    bloodHoundCollection{Meta: bloodHoundMeta{Count: len(groups), Type: "groups", Version: version}, Data: nonNil(groups)},
		Computers: bloodHoundCollection{Meta: bloodHoundMeta{Count: len(computers), Type: "computers", Version: version}, Data: nonNil(computers)},
		Domains:   bloodHoundCollection{Meta: bloodHoundMeta{Count: len(domains), Type: "domains", Version: version}, Data: nonNil(domains)},
	}
}

func bloodHoundPrincipal(objectType, name string, metadata map[string]string) map[string]any {
	entry := map[string]any{
		"ObjectIdentifier": bloodHoundObjectID(metadata, name),
		"Name":             name,
		"ObjectType":       objectType,
	}
	if sid := bloodHoundSID(metadata); sid != "" {
		entry["ObjectIdentifier"] = sid
	}
	if spn := metadata["serviceprincipalname"]; spn != "" {
		entry["ServicePrincipalNames"] = splitAndClean(spn)
	}
	if enabled, ok := metadata["enabled"]; ok {
		entry["Enabled"] = strings.EqualFold(enabled, "true")
	}
	return entry
}

// parseAssetMetadata splits the durable "key=value;key=value" metadata format
// used across the store into a lowercase-keyed map.
func parseAssetMetadata(raw string) map[string]string {
	metadata := map[string]string{}
	for _, pair := range strings.Split(raw, ";") {
		key, value, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" {
			continue
		}
		metadata[key] = strings.TrimSpace(value)
	}
	return metadata
}

func bloodHoundSID(metadata map[string]string) string {
	for _, key := range []string{"sid", "object_sid", "objectsid", "objectidentifier"} {
		if value := strings.TrimSpace(metadata[key]); strings.HasPrefix(value, "S-1-") {
			return value
		}
	}
	return ""
}

func bloodHoundObjectID(metadata map[string]string, name string) string {
	if sid := bloodHoundSID(metadata); sid != "" {
		return sid
	}
	if dn := strings.TrimSpace(metadata["distinguishedname"]); dn != "" {
		return dn
	}
	return name
}

// bloodHoundDomainName turns a distinguished name such as dc=example,dc=com
// into example.com; other values are returned trimmed.
func bloodHoundDomainName(value string) string {
	value = strings.TrimSpace(value)
	if !strings.Contains(strings.ToLower(value), "dc=") {
		return value
	}
	labels := []string{}
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(strings.ToLower(part), "dc=") {
			continue
		}
		labels = append(labels, part[3:])
	}
	return strings.Join(labels, ".")
}

func bloodHoundHostName(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return strings.TrimSuffix(value, ".")
}

func splitAndClean(value string) []string {
	fields := strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' })
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		if trimmed := strings.TrimSpace(field); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func sortBloodHound(entries []map[string]any) {
	sort.Slice(entries, func(i, j int) bool {
		return fmt.Sprint(entries[i]["Name"]) < fmt.Sprint(entries[j]["Name"])
	})
}

func nonNil(entries []map[string]any) []map[string]any {
	if entries == nil {
		return []map[string]any{}
	}
	return entries
}
