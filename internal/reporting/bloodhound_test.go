package reporting

import (
	"encoding/json"
	"testing"

	"enumscan/internal/models"
)

func TestBuildBloodHoundArchive(t *testing.T) {
	assets := []models.Asset{
		{Type: "active_directory_domain", Value: "dc=example,dc=com"},
		{Type: "ldap_naming_context", Value: "dc=corp,dc=example,dc=com"},
		{Type: "smb_service", Value: "10.0.0.5:445"},
		{Type: "ldap_user", Value: "CN=alice,CN=Users,DC=example,DC=com", Metadata: "sid=S-1-5-21-1-2-3-1101;enabled=true"},
	}
	archive := BuildBloodHoundArchive(assets, 5)

	if archive.Domains.Meta.Type != "domains" || archive.Domains.Meta.Version != 5 || archive.Domains.Meta.Count != len(archive.Domains.Data) {
		t.Fatalf("unexpected domains meta: %#v", archive.Domains.Meta)
	}
	domainNames := map[string]bool{}
	for _, domain := range archive.Domains.Data {
		domainNames[domain["Name"].(string)] = true
	}
	if !domainNames["example.com"] || !domainNames["corp.example.com"] {
		t.Fatalf("expected normalized domain names, got %#v", domainNames)
	}
	if len(archive.Users.Data) != 1 || archive.Users.Data[0]["ObjectIdentifier"] != "S-1-5-21-1-2-3-1101" {
		t.Fatalf("expected the SID to be used as the user identifier, got %#v", archive.Users.Data)
	}
	if archive.Users.Data[0]["Enabled"] != true {
		t.Fatalf("expected Enabled=true, got %#v", archive.Users.Data[0])
	}
	if len(archive.Computers.Data) != 1 || archive.Computers.Data[0]["Name"] != "10.0.0.5" {
		t.Fatalf("expected a computer host derived from the SMB service, got %#v", archive.Computers.Data)
	}
	if len(archive.Groups.Data) != 0 {
		t.Fatalf("expected no fabricated groups, got %#v", archive.Groups.Data)
	}
}

func TestExportBloodHoundArchiveProducesFourValidFiles(t *testing.T) {
	files, err := ExportBloodHoundArchive([]models.Asset{
		{Type: "active_directory_domain", Value: "dc=example,dc=com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"users.json", "groups.json", "computers.json", "domains.json"} {
		raw, ok := files[name]
		if !ok {
			t.Fatalf("missing %s", name)
		}
		var collection bloodHoundCollection
		if err := json.Unmarshal(raw, &collection); err != nil {
			t.Fatalf("%s is not valid JSON: %v", name, err)
		}
		if collection.Meta.Version != BloodHoundSchemaVersion {
			t.Fatalf("%s has unexpected version %d", name, collection.Meta.Version)
		}
	}
}
