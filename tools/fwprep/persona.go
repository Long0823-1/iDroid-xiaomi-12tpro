// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/blacktop/go-plist"
	"golang.org/x/sys/unix"
)

// repairPersonalPersona adds the missing primary personal persona to an
// existing manifest. Leave uninitialized and unfamiliar manifests untouched.
func repairPersonalPersona(root string) error {
	path := filepath.Join(root, "private/var/keybags/persona.kb")
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("persona manifest is not a regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var manifest map[string]any
	if _, err := plist.Unmarshal(raw, &manifest); err != nil {
		return err
	}
	if personaNumber(manifest["UsePersonaManifestVersion"]) != 1 {
		return nil
	}
	users, ok := manifest["UserPersonaDictionary"].(map[string]any)
	if !ok {
		return nil
	}
	var target string
	var record map[string]any
	var entries []map[string]any
	for key, value := range users {
		if strings.EqualFold(key, "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF") {
			continue
		}
		blob, ok := value.([]byte)
		if !ok {
			continue
		}
		var inner map[string]any
		if _, err := plist.Unmarshal(blob, &inner); err != nil {
			return err
		}
		data, ok := inner["BLOB"].([]byte)
		if !ok {
			continue
		}
		var list []map[string]any
		if _, err := plist.Unmarshal(data, &list); err != nil {
			return err
		}
		var def, sys bool
		for _, item := range list {
			if personaNumber(item["UserPersonaType"]) == 0 && item["UserPersonaType"] != nil {
				// A personal persona already exists for this user.
				def, sys = false, false
				break
			}
			u, _ := item["UserPersonaUniqueString"].(string)
			if personaNumber(item["UserPersonaType"]) == 5 && personaNumber(item["UserPersonaID"]) == 200 &&
				u == "FEEDEEEE-DDDD-CCCC-BBBB-5555000001F5" {
				def = true
			}
			if personaNumber(item["UserPersonaType"]) == 3 && personaNumber(item["UserPersonaID"]) == 100 &&
				u == "FEEDEEEE-DDDD-CCCC-BBBB-3333000001F5" {
				sys = true
			}
		}
		if def && sys {
			if target != "" {
				return fmt.Errorf("multiple primary persona manifests")
			}
			target, record, entries = key, inner, list
		}
	}
	if target == "" {
		return nil
	}
	for _, item := range entries {
		if personaNumber(item["UserPersonaID"]) == 1000 {
			return fmt.Errorf("personal persona ID already in use")
		}
	}
	entries = append(entries, map[string]any{
		"UserPersonaType": 0, "UserPersonaID": 1000, "UserPersonaNickName": "Personal",
		"UserPersonaUniqueString": "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5",
	})
	record["BLOB"], err = plist.Marshal(entries, plist.BinaryFormat)
	if err != nil {
		return err
	}
	record["NUMENT"] = len(entries)
	users[target], err = plist.Marshal(record, plist.BinaryFormat)
	if err != nil {
		return err
	}
	manifest["UsePersonaGenerationID"] = personaNumber(manifest["UsePersonaGenerationID"]) + 1
	out, err := plist.Marshal(manifest, plist.BinaryFormat)
	if err != nil {
		return err
	}
	// Preserve file metadata, including the guest's ownership attributes.
	attrs := map[string][]byte{}
	n, err := unix.Listxattr(path, nil)
	if err != nil {
		return err
	}
	names := make([]byte, n)
	if n > 0 {
		n, err = unix.Listxattr(path, names)
		if err != nil {
			return err
		}
		for _, name := range strings.Split(string(names[:n]), "\x00") {
			if name == "" {
				continue
			}
			size, err := unix.Getxattr(path, name, nil)
			if err != nil {
				return err
			}
			value := make([]byte, size)
			if _, err := unix.Getxattr(path, name, value); err != nil {
				return err
			}
			attrs[name] = value
		}
	}
	backup := path + ".idroid-before-personal"
	if f, err := os.OpenFile(backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, st.Mode().Perm()); err == nil {
		_, writeErr := f.Write(raw)
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	} else if !os.IsExist(err) {
		return err
	}
	return writeFileAtomicWithXattrs(path, out, st.Mode().Perm(), attrs)
}

func personaNumber(v any) uint64 {
	switch n := v.(type) {
	case uint64:
		return n
	case int64:
		if n >= 0 {
			return uint64(n)
		}
	case int:
		if n >= 0 {
			return uint64(n)
		}
	case uint:
		return uint64(n)
	}
	return ^uint64(0)
}
