package acpagent

import (
	"context"
	"fmt"
	"strings"

	acp "github.com/coder/acp-go-sdk"

	"acpchat/internal/config"
	"acpchat/internal/debuglog"
)

func (w *AgentWorker) handleSessionStateUpdate(n acp.SessionNotification) {
	u := n.Update
	if u.ConfigOptionUpdate == nil && u.CurrentModeUpdate == nil {
		return
	}
	sid := string(n.SessionId)
	w.procMu.Lock()
	defer w.procMu.Unlock()

	state := w.liveSessions[sid]
	if state == nil {
		return
	}
	if state.appliedValues == nil {
		state.appliedValues = make(map[string]string)
	}
	if u.ConfigOptionUpdate != nil {
		state.configOptions = cloneConfigOptions(u.ConfigOptionUpdate.ConfigOptions)
		syncAppliedValuesFromConfigOptions(state.appliedValues, state.configOptions)
	}
	if u.CurrentModeUpdate != nil {
		if state.modes == nil {
			state.modes = &acp.SessionModeState{}
		}
		state.modes.CurrentModeId = u.CurrentModeUpdate.CurrentModeId
		state.appliedValues["mode"] = string(u.CurrentModeUpdate.CurrentModeId)
	}
}

func (w *AgentWorker) inspectAndPrintStartupOptions(ctx context.Context, conn *acp.ClientSideConnection, caps acp.AgentCapabilities) {
	if caps.SessionCapabilities.Options == nil {
		w.debug.PrintSessionOptions(debuglog.SessionOptionsInfo{
			Agent:  w.cfg.Name,
			Source: "initialize",
			Note:   "agent does not advertise sessionCapabilities.options; options will be printed on session/new, session/resume, or session/load",
		})
		return
	}
	optResp, err := conn.UnstableSessionOptions(ctx, acp.UnstableSessionOptionsRequest{
		Cwd: w.cfg.Cwd,
	})
	if err != nil {
		w.debug.PrintSessionOptions(debuglog.SessionOptionsInfo{
			Agent:  w.cfg.Name,
			Source: "session/options",
			Note:   fmt.Sprintf("failed to query session/options: %v", err),
		})
		return
	}
	w.debug.PrintSessionOptions(debuglog.SessionOptionsInfo{
		Agent:         w.cfg.Name,
		Source:        "session/options",
		ConfigOptions: formatDebugConfigOptions(optResp.ConfigOptions),
		Modes:         formatDebugModes(optResp.Modes),
	})
}

type debugSelectValue struct {
	Value       string `json:"value"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Group       string `json:"group,omitempty"`
}

type debugConfigOption struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	Category      string `json:"category,omitempty"`
	Description   string `json:"description,omitempty"`
	CurrentValue  any    `json:"current_value"`
	AllowedValues any    `json:"allowed_values"`
}

type debugModesInfo struct {
	CurrentModeID  string           `json:"current_mode_id"`
	AvailableModes []debugModeEntry `json:"available_modes"`
}

type debugModeEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

func formatDebugConfigOptions(opts []acp.SessionConfigOption) []debugConfigOption {
	if len(opts) == 0 {
		return nil
	}
	out := make([]debugConfigOption, 0, len(opts))
	for _, opt := range opts {
		switch {
		case opt.Select != nil:
			s := opt.Select
			out = append(out, debugConfigOption{
				ID:            string(s.Id),
				Name:          s.Name,
				Type:          "select",
				Category:      categoryToString(s.Category),
				Description:   derefString(s.Description),
				CurrentValue:  string(s.CurrentValue),
				AllowedValues: extractAllowedSelectValues(s.Options),
			})
		case opt.Boolean != nil:
			b := opt.Boolean
			out = append(out, debugConfigOption{
				ID:            string(b.Id),
				Name:          b.Name,
				Type:          "boolean",
				Category:      categoryToString(b.Category),
				Description:   derefString(b.Description),
				CurrentValue:  b.CurrentValue,
				AllowedValues: []bool{true, false},
			})
		}
	}
	return out
}

func extractAllowedSelectValues(opts acp.SessionConfigSelectOptions) []debugSelectValue {
	var vals []debugSelectValue
	if opts.Ungrouped != nil {
		for _, item := range *opts.Ungrouped {
			vals = append(vals, debugSelectValue{
				Value:       string(item.Value),
				Name:        item.Name,
				Description: derefString(item.Description),
			})
		}
	}
	if opts.Grouped != nil {
		for _, grp := range *opts.Grouped {
			groupLabel := grp.Name
			if groupLabel == "" {
				groupLabel = string(grp.Group)
			}
			for _, item := range grp.Options {
				vals = append(vals, debugSelectValue{
					Value:       string(item.Value),
					Name:        item.Name,
					Description: derefString(item.Description),
					Group:       groupLabel,
				})
			}
		}
	}
	return vals
}

func formatDebugModes(modes *acp.SessionModeState) *debugModesInfo {
	if modes == nil {
		return nil
	}
	avail := make([]debugModeEntry, 0, len(modes.AvailableModes))
	for _, m := range modes.AvailableModes {
		avail = append(avail, debugModeEntry{
			ID:          string(m.Id),
			Name:        m.Name,
			Description: derefString(m.Description),
		})
	}
	return &debugModesInfo{
		CurrentModeID:  string(modes.CurrentModeId),
		AvailableModes: avail,
	}
}

func categoryToString(cat *acp.SessionConfigOptionCategory) string {
	if cat == nil {
		return ""
	}
	return string(*cat)
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func syncSessionOptions(
	ctx context.Context,
	conn *acp.ClientSideConnection,
	sessionID string,
	configOptions []acp.SessionConfigOption,
	modes *acp.SessionModeState,
	appliedValues map[string]string,
	options []config.ConfigOption,
) (
	nextConfigOptions []acp.SessionConfigOption,
	nextModes *acp.SessionModeState,
	nextAppliedValues map[string]string,
	applied []config.ConfigOption,
	skipped []string,
	err error,
) {
	if appliedValues == nil {
		appliedValues = make(map[string]string)
	}
	for _, opt := range options {
		curOpt, found := findConfigOption(configOptions, opt.Key)
		if !found && opt.Key == "mode" && modes != nil {
			valStr := fmt.Sprint(opt.Value)
			if string(modes.CurrentModeId) == valStr {
				appliedValues["mode"] = valStr
				skipped = append(skipped, fmt.Sprintf("%s=%s", opt.Key, valStr))
				continue
			}
			if _, err := conn.SetSessionMode(ctx, acp.SetSessionModeRequest{
				SessionId: acp.SessionId(sessionID),
				ModeId:    acp.SessionModeId(valStr),
			}); err != nil {
				return configOptions, modes, appliedValues, applied, skipped, fmt.Errorf("set session mode %q: %w", valStr, err)
			}
			modes.CurrentModeId = acp.SessionModeId(valStr)
			appliedValues["mode"] = valStr
			applied = append(applied, opt)
			continue
		}

		var desiredVal any = fmt.Sprint(opt.Value)
		if found && curOpt.Select != nil {
			want := fmt.Sprint(opt.Value)
			if string(curOpt.Select.CurrentValue) == want {
				appliedValues[opt.Key] = want
				skipped = append(skipped, fmt.Sprintf("%s=%s", opt.Key, want))
				continue
			}
			desiredVal = want
		} else if found && curOpt.Boolean != nil {
			wantBool, ok := parseOptionBool(opt.Value)
			if !ok {
				return configOptions, modes, appliedValues, applied, skipped, fmt.Errorf("set boolean session option %q: invalid boolean value %v", opt.Key, opt.Value)
			}
			if curOpt.Boolean.CurrentValue == wantBool {
				appliedValues[opt.Key] = fmt.Sprint(wantBool)
				skipped = append(skipped, fmt.Sprintf("%s=%v", opt.Key, wantBool))
				continue
			}
			desiredVal = wantBool
		} else {
			if b, ok := opt.Value.(bool); ok {
				desiredVal = b
			}
			wantStr := fmt.Sprint(desiredVal)
			if prevVal, ok := appliedValues[opt.Key]; ok && prevVal == wantStr {
				skipped = append(skipped, fmt.Sprintf("%s=%s", opt.Key, wantStr))
				continue
			}
		}

		updated, err := applySingleConfigOption(ctx, conn, sessionID, opt.Key, desiredVal)
		if err != nil {
			return configOptions, modes, appliedValues, applied, skipped, err
		}
		if len(updated) > 0 {
			configOptions = cloneConfigOptions(updated)
			syncAppliedValuesFromConfigOptions(appliedValues, configOptions)
		} else if found {
			updateCachedConfigOptionValue(configOptions, opt.Key, desiredVal)
		}
		appliedValues[opt.Key] = fmt.Sprint(desiredVal)
		applied = append(applied, opt)
	}
	return configOptions, modes, appliedValues, applied, skipped, nil
}

func cloneConfigOptions(opts []acp.SessionConfigOption) []acp.SessionConfigOption {
	if len(opts) == 0 {
		return nil
	}
	out := make([]acp.SessionConfigOption, len(opts))
	for i, opt := range opts {
		if opt.Select != nil {
			cp := *opt.Select
			out[i].Select = &cp
		}
		if opt.Boolean != nil {
			cp := *opt.Boolean
			out[i].Boolean = &cp
		}
	}
	return out
}

func cloneModes(modes *acp.SessionModeState) *acp.SessionModeState {
	if modes == nil {
		return nil
	}
	cp := *modes
	if len(modes.AvailableModes) > 0 {
		cp.AvailableModes = append([]acp.SessionMode(nil), modes.AvailableModes...)
	}
	return &cp
}

func cloneStringMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func syncAppliedValuesFromConfigOptions(applied map[string]string, configOptions []acp.SessionConfigOption) {
	if applied == nil {
		return
	}
	for _, opt := range configOptions {
		if opt.Select != nil {
			applied[string(opt.Select.Id)] = string(opt.Select.CurrentValue)
		} else if opt.Boolean != nil {
			applied[string(opt.Boolean.Id)] = fmt.Sprint(opt.Boolean.CurrentValue)
		}
	}
}

func updateCachedConfigOptionValue(configOptions []acp.SessionConfigOption, key string, val any) {
	for _, opt := range configOptions {
		if opt.Select != nil && string(opt.Select.Id) == key {
			opt.Select.CurrentValue = acp.SessionConfigValueId(fmt.Sprint(val))
			return
		}
		if opt.Boolean != nil && string(opt.Boolean.Id) == key {
			if b, ok := val.(bool); ok {
				opt.Boolean.CurrentValue = b
			}
			return
		}
	}
}

func applySingleConfigOption(ctx context.Context, conn *acp.ClientSideConnection, sessionID, key string, val any) ([]acp.SessionConfigOption, error) {
	var req acp.SetSessionConfigOptionRequest
	switch v := val.(type) {
	case bool:
		req = acp.SetSessionConfigOptionRequest{
			Boolean: &acp.SetSessionConfigOptionBoolean{
				ConfigId:  acp.SessionConfigId(key),
				SessionId: acp.SessionId(sessionID),
				Type:      "boolean",
				Value:     v,
			},
		}
	default:
		valStr := fmt.Sprint(v)
		req = acp.SetSessionConfigOptionRequest{
			ValueId: &acp.SetSessionConfigOptionValueId{
				ConfigId:  acp.SessionConfigId(key),
				SessionId: acp.SessionId(sessionID),
				Value:     acp.SessionConfigValueId(valStr),
			},
		}
	}
	resp, err := conn.SetSessionConfigOption(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("set session option %q=%v: %w", key, val, err)
	}
	return resp.ConfigOptions, nil
}

func findConfigOption(configOptions []acp.SessionConfigOption, id string) (acp.SessionConfigOption, bool) {
	for _, opt := range configOptions {
		if opt.Select != nil && string(opt.Select.Id) == id {
			return opt, true
		}
		if opt.Boolean != nil && string(opt.Boolean.Id) == id {
			return opt, true
		}
	}
	return acp.SessionConfigOption{}, false
}

func parseOptionBool(v any) (bool, bool) {
	switch val := v.(type) {
	case bool:
		return val, true
	case string:
		if strings.EqualFold(strings.TrimSpace(val), "true") {
			return true, true
		}
		if strings.EqualFold(strings.TrimSpace(val), "false") {
			return false, true
		}
		return false, false
	default:
		return false, false
	}
}
