// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/go-plist"
)

func TestRepairPersonalPersona(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "private/var/keybags/persona.kb")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	encode := func(v any) []byte {
		t.Helper()
		b, err := plist.Marshal(v, plist.BinaryFormat)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	entries := []map[string]any{
		{"UserPersonaType": 5, "UserPersonaID": 200, "UserPersonaUniqueString": "FEEDEEEE-DDDD-CCCC-BBBB-5555000001F5"},
		{"UserPersonaType": 3, "UserPersonaID": 100, "UserPersonaUniqueString": "FEEDEEEE-DDDD-CCCC-BBBB-3333000001F5"},
	}
	inner := encode(map[string]any{"BLOB": encode(entries), "NUMENT": 2, "extra": "keep"})
	original := encode(map[string]any{"UsePersonaManifestVersion": 1, "UsePersonaGenerationID": 1,
		"UserPersonaDictionary": map[string]any{"primary": inner}, "extra": "keep"})
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := repairPersonalPersona(root); err != nil {
		t.Fatal(err)
	}
	repaired, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if _, err := plist.Unmarshal(repaired, &manifest); err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if _, err := plist.Unmarshal(manifest["UserPersonaDictionary"].(map[string]any)["primary"].([]byte), &record); err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	if _, err := plist.Unmarshal(record["BLOB"].([]byte), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || personaNumber(list[2]["UserPersonaType"]) != 0 ||
		personaNumber(list[2]["UserPersonaID"]) != 1000 || record["extra"] != "keep" || manifest["extra"] != "keep" {
		t.Fatalf("unexpected repaired manifest: %v %v", manifest, list)
	}
	backup, err := os.ReadFile(path + ".idroid-before-personal")
	if err != nil || !bytes.Equal(backup, original) {
		t.Fatal("backup differs", err)
	}
	if err := repairPersonalPersona(root); err != nil {
		t.Fatal(err)
	}
	again, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(again, repaired) {
		t.Fatal("repair is not idempotent", err)
	}
}
