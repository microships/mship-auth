package assembly

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// Only the contracts implemented by this service belong here. MUA handles
// general tooling and inspection. This package never executes catalog entries.
type manifest struct {
	Name, Version, MSA, Env string
	Format                  int
}

type port struct {
	Contract, Description, Transport, Method, Path string
	Query, Body, Operations                        []string
	Open                                           bool
}

type adapter struct {
	Direction, Transport string
	Implements           []string
	Params               map[string]string
}

type plug map[string]any

type bindings struct {
	Entries map[string]plug `toml:"entry"`
	Exits   map[string]plug `toml:"exit"`
}

type project struct {
	Env    string
	Origin string
	Exits  map[string]plug
}

func openProject(dir string) (*os.Root, error) {
	parent, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	info, err := parent.Lstat(".mship")
	if err != nil || !info.IsDir() {
		return nil, errors.New("expected .mship directory")
	}
	return parent.OpenRoot(".mship")
}

// Reject links between public and private trees as well as escapes. Avoid
// returning TOML or dotenv source lines in diagnostics.
func readFile(root *os.Root, path string) ([]byte, error) {
	parts := strings.Split(path, "/")
	for i := range parts {
		name := strings.Join(parts[:i+1], "/")
		info, err := root.Lstat(name)
		if err != nil {
			return nil, err
		}
		if i < len(parts)-1 && !info.IsDir() || i == len(parts)-1 && !info.Mode().IsRegular() {
			return nil, fmt.Errorf("invalid .mship path %s", name)
		}
	}
	return root.ReadFile(path)
}

func decode(root *os.Root, path string, dst any) error {
	data, err := readFile(root, path)
	if err != nil {
		return err
	}
	if err := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(dst); err != nil {
		return fmt.Errorf("invalid .mship/%s", path)
	}
	return nil
}

func loadProject(root *os.Root, selector string) (project, error) {
	var m manifest
	if err := decode(root, "mship.toml", &m); err != nil {
		return project{}, err
	}
	if m.Name != "mship-auth" || m.Version == "" || m.MSA != "0.2.0-draft.1" || m.Format != 2 {
		return project{}, errors.New("expected mship-auth with MSA 0.2.0-draft.1 and format 2")
	}
	p := project{Env: cmp.Or(selector, m.Env, "local")}
	switch p.Env {
	case "local", "stage", "prod":
	default:
		return project{}, errors.New("MSA_ENV must be local, stage or prod")
	}
	var entries, exits map[string]port
	var catalog map[string]adapter
	var plugs bindings
	for _, file := range []struct {
		path   string
		target any
	}{
		{"configs/ports/entries.toml", &entries},
		{"configs/ports/exits.toml", &exits},
		{"configs/adapters.toml", &catalog},
		{"configs/plugs/" + p.Env + ".toml", &plugs},
	} {
		if err := decode(root, file.path, file.target); err != nil {
			return project{}, err
		}
	}
	if len(entries) != len(plugs.Entries) || len(exits) != len(plugs.Exits) {
		return project{}, errors.New("port inventory and plugs differ")
	}
	for key, decl := range entries {
		b := plugs.Entries[key]
		if err := checkPlug("entry", key, decl, b, catalog); err != nil {
			return project{}, err
		}
		if !(decl.Transport == "http" && b["adapter"] == "httpServer" || decl.Transport == "httpManual" && b["adapter"] == "manualHTTP") {
			return project{}, errors.New("unsupported HTTP adapter")
		}
		origin, _ := b["origin"].(string)
		if origin == "" || p.Origin != "" && p.Origin != origin {
			return project{}, errors.New("HTTP entries require a single shared origin")
		}
		p.Origin = origin
	}
	if p.Origin == "" {
		return project{}, errors.New("missing HTTP entries")
	}
	for key, decl := range exits {
		if len(decl.Operations) == 0 {
			return project{}, fmt.Errorf("exit.%s requires operations", key)
		}
		if err := checkPlug("exit", key, decl, plugs.Exits[key], catalog); err != nil {
			return project{}, err
		}
	}
	p.Exits = plugs.Exits
	return p, nil
}

func checkPlug(direction, key string, decl port, b plug, catalog map[string]adapter) error {
	name, _ := b["adapter"].(string)
	a, ok := catalog[name]
	if !ok || a.Direction != direction || a.Transport != decl.Transport || !slices.Contains(a.Implements, decl.Contract) {
		return fmt.Errorf("%s.%s: missing or incompatible adapter", direction, key)
	}
	if len(b) != len(a.Params)+1 {
		return fmt.Errorf("%s.%s: unexpected parameters", direction, key)
	}
	for param, kind := range a.Params {
		switch kind {
		case "string":
			if v, ok := b[param].(string); ok && v != "" && (!strings.HasPrefix(v, "$") || direction == "entry" && param == "origin" && v == "$AUTH_PUBLIC_URL") {
				continue
			}
		case "boolean":
			if _, ok := b[param].(bool); ok {
				continue
			}
		case "secret":
			// Authorize the exact input before reading any private file.
			if direction == "exit" && key == "google" && name == "googleOIDC" &&
				(param == "clientID" && b[param] == "$GOOGLE_CLIENT_ID" || param == "clientSecret" && b[param] == "$GOOGLE_CLIENT_SECRET") {
				continue
			}
		}
		return fmt.Errorf("%s.%s: invalid or unauthorized parameter", direction, key)
	}
	return nil
}

func (p project) validateExits(reader bool) error {
	if reader && len(p.Exits) == 2 {
		if p.Exits["profileStore"]["adapter"] != "sqlite" || p.Exits["accessToken"]["adapter"] != "rs256" {
			return errors.New("reader requires profileStore and accessToken")
		}
		return nil
	}
	expected := map[string]string{
		"identityStore": "sqlite", "profileStore": "sqlite", "accessToken": "rs256",
		"apple": "appleOAuth", "facebook": "facebookOAuth", "google": "googleOIDC",
		"confirmationMail": "smtp",
	}
	switch p.Env {
	case "local":
		if p.Exits["confirmationMail"]["adapter"] == "outbox" {
			expected["confirmationMail"] = "outbox"
		}
		if p.Exits["google"]["adapter"] == "googleMock" {
			expected["google"] = "googleMock"
		}
	case "stage":
		expected["confirmationMail"] = "stageMail"
	}
	if expected["google"] == "googleOIDC" && (p.param("google", "clientID") != "$GOOGLE_CLIENT_ID" || p.param("google", "clientSecret") != "$GOOGLE_CLIENT_SECRET") {
		return errors.New("exit.google requires the registered Google input names")
	}
	if len(p.Exits) != len(expected) {
		return errors.New("unexpected Auth exit inventory")
	}
	for key, adapter := range expected {
		if p.Exits[key]["adapter"] != adapter {
			return fmt.Errorf("exit.%s requires %s in %s", key, adapter, p.Env)
		}
	}
	return nil
}

func (p project) param(port, name string) string {
	s, _ := p.Exits[port][name].(string)
	return s
}

func readPrivate(root *os.Root, env string) (map[string]string, error) {
	data, err := readFile(root, "secrets/"+env+".env")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parsePrivate(data)
}
