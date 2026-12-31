package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

func cmdBrowser(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) >= 2 && args[0] == "workflow" {
		return cmdBrowserWorkflow(args[1:], getenv, stdin, stdout, stderr)
	}
	if len(args) < 2 || args[0] != "template" {
		fmt.Fprintln(stderr, "unknown command")
		return 2
	}
	switch args[1] {
	case "create":
		return cmdBrowserTemplateMutate(false, args[2:], getenv, stdin, stdout, stderr)
	case "update":
		return cmdBrowserTemplateMutate(true, args[2:], getenv, stdin, stdout, stderr)
	case "list":
		return cmdBrowserTemplateList(args[2:], getenv, stdin, stdout, stderr)
	case "delete":
		return cmdBrowserTemplateDelete(args[2:], getenv, stdin, stdout, stderr)
	default:
		fmt.Fprintln(stderr, "unknown command")
		return 2
	}
}

func parseSuccessStatusList(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		v, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			return nil, vault.ErrInvalid
		}
		out = append(out, v)
	}
	return out, nil
}

func cmdBrowserTemplateMutate(update bool, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	name := "browser template create"
	usageLine := browserTemplateCreateUsage
	if update {
		name = "browser template update"
		usageLine = browserTemplateUpdateUsage
	}
	fs := newHumanFlagSet(name)
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	id := fs.String("id", "", "template id (update only)")
	label := fs.String("label", "", "template label")
	loginURL := fs.String("login-url", "", "canonical HTTPS login page URL")
	actionURL := fs.String("action-url", "", "canonical HTTPS same-origin form action URL")
	formID := fs.String("form-id", "", "exact top-level form id attribute")
	formName := fs.String("form-name", "", "exact top-level form name attribute")
	username := fs.String("username", "", "optional non-secret username")
	userFieldID := fs.String("username-field-id", "", "exact username input id attribute")
	userFieldName := fs.String("username-field-name", "", "exact username input name attribute")
	passFieldID := fs.String("password-field-id", "", "exact password input id attribute")
	passFieldName := fs.String("password-field-name", "", "exact password input name attribute")
	submitID := fs.String("submit-id", "", "exact submit control id attribute")
	submitName := fs.String("submit-name", "", "exact submit control name attribute")
	tlsPin := fs.String("tls-pin-sha256", "", "optional 64-hex leaf SPKI SHA-256 pin")
	allowSubres := fs.Bool("allow-subresources", false, "allow same-origin CSS/JS subresources during initial load")
	successStatus := fs.String("success-status", "200", "comma-separated subset of 200,201,204")
	successElem := fs.String("success-element-id", "", "optional post-submit element id marker")

	if err := parseHumanFlags(fs, usageLine, stderr, args); err != nil {
		return 2
	}
	if *path == "" || fs.NArg() != 0 || (update && *id == "") || (!update && *id != "") {
		fmt.Fprintln(stderr, usageLine)
		return 2
	}
	statuses, err := parseSuccessStatusList(*successStatus)
	if err != nil {
		fmt.Fprintln(stderr, usageLine)
		return 2
	}
	spec := vault.BrowserLoginTemplate{
		Label:                       *label,
		LoginURL:                    *loginURL,
		ActionURL:                   *actionURL,
		Method:                      "POST",
		Enctype:                     vault.BrowserLoginEnctypeForm,
		FormID:                      *formID,
		FormName:                    *formName,
		Username:                    *username,
		UsernameFieldID:             *userFieldID,
		UsernameFieldName:           *userFieldName,
		PasswordFieldID:             *passFieldID,
		PasswordFieldName:           *passFieldName,
		SubmitControlID:             *submitID,
		SubmitControlName:           *submitName,
		TLSPinSHA256:                *tlsPin,
		AllowSameOriginSubresources: *allowSubres,
		SuccessStatus:               statuses,
		SuccessElementID:            *successElem,
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		var saved vault.BrowserLoginTemplate
		var err error
		if update {
			saved, err = session.UpdateBrowserTemplate(*id, spec)
		} else {
			saved, err = session.CreateBrowserTemplate(spec)
		}
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(struct {
			ID       string `json:"id"`
			Revision uint64 `json:"revision"`
			Label    string `json:"label"`
			LoginURL string `json:"login_url"`
		}{
			ID:       saved.ID,
			Revision: saved.Revision,
			Label:    saved.Label,
			LoginURL: saved.LoginURL,
		})
	})
}

func cmdBrowserTemplateList(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("browser template list")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	if err := parseHumanFlags(fs, browserTemplateListUsage, stderr, args); err != nil {
		return 2
	}
	if *path == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, browserTemplateListUsage)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		list, err := session.ListBrowserTemplates()
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(list)
	})
}

func cmdBrowserTemplateDelete(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newHumanFlagSet("browser template delete")
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "independent rollback witness file")
	id := fs.String("id", "", "template id")
	if err := parseHumanFlags(fs, browserTemplateDeleteUsage, stderr, args); err != nil {
		return 2
	}
	if *path == "" || *id == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, browserTemplateDeleteUsage)
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(session *vault.Session) error {
		if err := session.DeleteBrowserTemplate(*id); err != nil {
			return err
		}
		_, err := fmt.Fprintln(stdout, *id)
		return err
	})
}

func cmdBrowserWorkflow(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	const usage = "browser workflow create|update|list|delete --path PATH --witness PATH [--id ID] [--definition JSON]"
	if len(args) < 1 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	op := args[0]
	if op != "create" && op != "update" && op != "list" && op != "delete" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	fs := newHumanFlagSet("browser workflow " + op)
	path := fs.String("path", "", "vault file")
	witness := fs.String("witness", "", "witness file")
	id := fs.String("id", "", "workflow ID")
	definition := fs.String("definition", "", "JSON definition")
	if err := parseHumanFlags(fs, usage, stderr, args[1:]); err != nil || fs.NArg() != 0 || *path == "" {
		return 2
	}
	return withSession(*path, resolveWitness(*witness, getenv), getenv, stdin, stderr, &vault.Redactor{}, func(s *vault.Session) error {
		switch op {
		case "list":
			if *id != "" || *definition != "" {
				return s.RejectBrowserWorkflowChange(op)
			}
			v, e := s.ListBrowserWorkflows()
			if e != nil {
				return e
			}
			return json.NewEncoder(stdout).Encode(v)
		case "delete":
			if *id == "" || *definition != "" {
				return s.RejectBrowserWorkflowChange(op)
			}
			return s.DeleteBrowserWorkflow(*id)
		default:
			if (op == "create") != (*id == "") || len(*definition) > 16384 {
				return s.RejectBrowserWorkflowChange(op)
			}
			w, e := vault.ParseBrowserWorkflowDefinition([]byte(*definition))
			if e != nil {
				return s.RejectBrowserWorkflowChange(op)
			}
			v, e := s.SaveBrowserWorkflow(*id, w)
			if e != nil {
				return e
			}
			return json.NewEncoder(stdout).Encode(v)
		}
	})
}
