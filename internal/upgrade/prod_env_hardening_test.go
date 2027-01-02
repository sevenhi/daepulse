//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTempFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestValidateInitCommandFormStrict(t *testing.T) {
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	cfgP := filepath.Join(base, "config.yaml")
	if err := os.WriteFile(cfgP, []byte("server:\n  host: 127.0.0.1\n  port: 8765\n"), 0600); err != nil {
		t.Fatal(err)
	}
	formB := func(confLine, cmdLine string) string {
		return "#!/bin/sh /etc/rc.common\nUSE_PROCD=1\nPROG=/usr/bin/daepulse\n" +
			confLine + "\nDATA_DIR=/etc/daepulse\nstart_service() {\n\tprocd_open_instance daepulse\n\t" +
			cmdLine + "\n\tprocd_set_param respawn 3600 5 5\n\tprocd_close_instance\n}\n"
	}
	goodFormB := formB("CONF="+cfgP, `procd_set_param command "$PROG" -config "$CONF"`)
	goodFormBQuotedVar := formB("CONF="+cfgP, `procd_set_param command "$PROG" -config "${CONF}"`)
	goodFormA := "#!/bin/sh /etc/rc.common\nBIN=\"/usr/bin/daepulse\"\nDATA_DIR=\"/etc/daepulse\"\nADDR=\"0.0.0.0:8765\"\nstart_service() {\n\tprocd_set_param command \"$BIN\" -addr \"$ADDR\" -data-dir \"$DATA_DIR\"\n}\n"

	good := []struct {
		name string
		body string
	}{
		{"install.sh Form B unquoted CONF", goodFormB},
		{"install.sh Form B braced CONF command", goodFormBQuotedVar},
		{"stock OpenWrt Form A", goodFormA},
	}
	for _, tc := range good {
		initP := writeTempFile(t, base, "init-good-"+strings.ReplaceAll(tc.name, " ", "-"), tc.body)
		e := &prodRecoverEnv{initScript: initP, configPath: cfgP, dataDir: "/etc/daepulse"}
		if err := e.validateInitCommandForm(); err != nil {
			t.Fatalf("%s: expected accepted, got %v", tc.name, err)
		}
	}

	otherCfg := filepath.Join(base, "other.yaml")
	bad := []struct {
		name string
		body string
	}{
		{"missing command", "CONF=" + cfgP + "\n"},
		{"missing CONF assignment", formB("", `procd_set_param command "$PROG" -config "$CONF"`)},
		{"CONF comment spoof only", formB("# CONF="+cfgP, `procd_set_param command "$PROG" -config "$CONF"`)},
		{"CONF comment spoof alongside valid CONF", formB("CONF="+cfgP+"\n# CONF="+cfgP, `procd_set_param command "$PROG" -config "$CONF"`)},
		{"command substring in comment cannot satisfy -addr", formB("CONF="+cfgP, `procd_set_param command "$PROG" -config "$CONF"`) + "# -addr 0.0.0.0:8765\n"},
		{"inline comment on CONF line", formB("CONF="+cfgP+" # approved", `procd_set_param command "$PROG" -config "$CONF"`)},
		{"variable-name prefix XCONF", formB("XCONF="+cfgP+"\nCONF="+cfgP, `procd_set_param command "$PROG" -config "$CONF"`)},
		{"variable-name CONF_EXTRA", formB("CONF_EXTRA=/etc/daepulse/config.yaml\nCONF="+cfgP, `procd_set_param command "$PROG" -config "$CONF"`)},
		{"same prefix suffix variable CONF2", formB("CONF2=/etc/daepulse/config.yaml\nCONF="+cfgP, `procd_set_param command "$PROG" -config "$CONF"`)},
		{"same prefix multi suffix path", formB("CONF="+cfgP+".bak", `procd_set_param command "$PROG" -config "$CONF"`)},
		{"prefix path before approved", formB("CONF="+base+"-other/config.yaml", `procd_set_param command "$PROG" -config "$CONF"`)},
		{"duplicate conflicting CONF", formB("CONF="+cfgP+"\nCONF="+otherCfg, `procd_set_param command "$PROG" -config "$CONF"`)},
		{"duplicate identical CONF", formB("CONF="+cfgP+"\nCONF="+cfgP, `procd_set_param command "$PROG" -config "$CONF"`)},
		{"wrong absolute CONF", formB("CONF=/etc/other/dir/other.yaml", `procd_set_param command "$PROG" -config "$CONF"`)},
		{"quoted CONF value concatenation", formB(`CONF="`+cfgP+`"`, `procd_set_param command "$PROG" -config "$CONF"`)},
		{"partial quoted concatenation", formB("CONF="+base+`/"config.yaml"`, `procd_set_param command "$PROG" -config "$CONF"`)},
		{"variable expansion concatenation", formB("CONF=${BASE}/config.yaml", `procd_set_param command "$PROG" -config "$CONF"`)},
		{"command substitution CONF", formB("CONF=$(printf %s "+cfgP+")", `procd_set_param command "$PROG" -config "$CONF"`)},
		{"backtick substitution CONF", formB("CONF=`printf %s "+cfgP+"`", `procd_set_param command "$PROG" -config "$CONF"`)},
		{"non-clean path double slash", formB("CONF="+base+"//config.yaml", `procd_set_param command "$PROG" -config "$CONF"`)},
		{"non-clean path dot segment", formB("CONF="+base+"/./config.yaml", `procd_set_param command "$PROG" -config "$CONF"`)},
		{"relative CONF path", formB("CONF=config.yaml", `procd_set_param command "$PROG" -config "$CONF"`)},
		{"CONF prefix assignment outside assignment", formB("export CONF="+cfgP, `procd_set_param command "$PROG" -config "$CONF"`)},
		{"command substitution in procd command", formB("CONF="+cfgP, `procd_set_param command "$(printf /usr/bin/daepulse)" -config "$CONF"`)},
		{"backtick in procd command", formB("CONF="+cfgP, "procd_set_param command `printf /usr/bin/daepulse` -config \"$CONF\"")},
		{"literal config path in command instead of CONF var", formB("CONF="+cfgP, `procd_set_param command "$PROG" -config "`+cfgP+`"`)},
		{"wrong CONF reference with suffix", formB("CONF="+cfgP, `procd_set_param command "$PROG" -config "$CONF_EXTRA"`)},
		{"extra argument in Form B command", formB("CONF="+cfgP, `procd_set_param command "$PROG" -config "$CONF" -addr 127.0.0.1:8765`)},
		{"multiple command lines", formB("CONF="+cfgP, "procd_set_param command \"$PROG\" -config \"$CONF\"\n\tprocd_set_param command \"$PROG\" -config \"$CONF\"")},
		{"missing -config in Form B", formB("CONF="+cfgP, `procd_set_param command "$PROG"`)},
		{"shell control operator in command", formB("CONF="+cfgP, `procd_set_param command "$PROG" -config "$CONF"; true`)},
	}
	for _, tc := range bad {
		initP := writeTempFile(t, base, "init-bad-"+strings.ReplaceAll(tc.name, " ", "-"), tc.body)
		e := &prodRecoverEnv{initScript: initP, configPath: cfgP, dataDir: "/etc/daepulse"}
		err := e.validateInitCommandForm()
		if err == nil {
			t.Fatalf("%s: expected rejection, got nil", tc.name)
		}
		if !errors.Is(err, ErrInitCommandForm) {
			t.Fatalf("%s: expected ErrInitCommandForm, got %v", tc.name, err)
		}
	}

	// Approved configPath itself must be a clean absolute path.
	initGood := writeTempFile(t, base, "init-good-nonclean", goodFormB)
	if err := (&prodRecoverEnv{initScript: initGood, configPath: base + "/./config.yaml"}).validateInitCommandForm(); !errors.Is(err, ErrInitCommandForm) {
		t.Fatalf("non-clean approved config path must be rejected with ErrInitCommandForm, got %v", err)
	}
}

func strictOverviewSuccessJSON() string {
	return `{"connected":true,"dae_version":"2026.12.05","api":null,"runtime":{"state":"running"},"memory":{"rss_bytes":0},"direct_stats":{"enabled":true,"attached":true,"up_bytes":0,"down_bytes":0,"last_error":null},"groups":[],"outbounds":[],"rankings":{"top_exits":[],"top_domains":[],"top_devices":[]},"known_devices":[],"telemetry_enabled":false}`
}

func strictOverviewDegradedJSON() string {
	return `{"connected":false,"error":"dae unavailable","telemetry_enabled":false,"groups":[],"outbounds":[],"rankings":{"top_exits":[],"top_domains":[],"top_devices":[]}}`
}

func strictComponentJSON(name string) string {
	return `{"name":"` + name + `","installed_version":"0.4.0","installed_version_status":"installed",` +
		`"latest_version":"","latest_version_status":"not_checked","status":"not_checked",` +
		`"checksum_material_available":false,"arch":"arm64","os":"linux",` +
		`"binary":{"path":"/usr/bin/` + name + `","exists":true,"size_bytes":123},` +
		`"backup":{"directory":"/etc/daepulse/backups/` + name + `","prefix":"daepulse-","exists":false,"count":0,"items":[]},` +
		`"disk_free_bytes":null}`
}

func strictUpdatesSuccessJSON() string {
	return `{"latest_version":"","check_status":"not_checked","checksum_material_available":false,` +
		`"rate_limited":false,"cooldown_remaining_seconds":0,` +
		`"daepulse":` + strictComponentJSON("daepulse") + `,"dae":` + strictComponentJSON("dae") + `}`
}

func TestManagedBusinessRoutesStrictSuccessShapes(t *testing.T) {
	overview := []byte(strictOverviewSuccessJSON())
	degraded := []byte(strictOverviewDegradedJSON())
	updates := []byte(strictUpdatesSuccessJSON())
	auth := reply{Code: 401, Body: []byte(`{"detail":"login required"}`)}

	accept := []struct {
		name string
		ov   reply
		up   reply
	}{
		{"real success both", reply{Code: 200, Body: overview}, reply{Code: 200, Body: updates}},
		{"degraded overview real shape", reply{Code: 200, Body: degraded}, reply{Code: 200, Body: updates}},
		{"numeric disk_free_bytes", reply{Code: 200, Body: overview}, reply{Code: 200, Body: []byte(strings.Replace(strictComponentJSON("daepulse"), `"disk_free_bytes":null`, `"disk_free_bytes":4096`, 1))}},
		{"auth 401 both", auth, auth},
		{"overview 200 updates 401", reply{Code: 200, Body: overview}, auth},
	}
	// Ensure the numeric disk_free_bytes fixture also has a valid top-level object.
	accept[2].up = reply{Code: 200, Body: []byte(strings.Replace(strictUpdatesSuccessJSON(), `"disk_free_bytes":null`, `"disk_free_bytes":4096`, 2))}
	for _, tc := range accept {
		env := &prodRecoverEnv{httpProbe: func(path string) reply {
			if path == "/api/overview" {
				return tc.ov
			}
			return tc.up
		}}
		if !managedBusinessRoutesNormal(env) {
			t.Fatalf("%s: expected accepted", tc.name)
		}
	}

	badOverviews := map[string]string{
		"empty object":                    `{}`,
		"error_code null":                 `{"error_code":null}`,
		"error_code null with fields":     strings.TrimSuffix(strictOverviewSuccessJSON(), "}") + `,"error_code":null}`,
		"error_code string with fields":   strings.TrimSuffix(strictOverviewSuccessJSON(), "}") + `,"error_code":"ERR_BARRIER_X"}`,
		"missing groups":                  `{"connected":true,"telemetry_enabled":false,"outbounds":[],"rankings":{"top_exits":[],"top_domains":[],"top_devices":[]},"dae_version":"1","api":null,"runtime":{"state":"running"},"memory":{},"direct_stats":{"enabled":true,"attached":true,"up_bytes":0,"down_bytes":0,"last_error":null},"known_devices":[]}`,
		"null groups":                     strings.Replace(strictOverviewSuccessJSON(), `"groups":[]`, `"groups":null`, 1),
		"wrong connected type":            strings.Replace(strictOverviewSuccessJSON(), `"connected":true`, `"connected":"true"`, 1),
		"wrong telemetry type":            strings.Replace(strictOverviewSuccessJSON(), `"telemetry_enabled":false`, `"telemetry_enabled":"no"`, 1),
		"missing dae_version":             strings.Replace(strictOverviewSuccessJSON(), `"dae_version":"2026.12.05",`, ``, 1),
		"null dae_version":                strings.Replace(strictOverviewSuccessJSON(), `"dae_version":"2026.12.05"`, `"dae_version":null`, 1),
		"missing api key":                 strings.Replace(strictOverviewSuccessJSON(), `"api":null,`, ``, 1),
		"wrong api type":                  strings.Replace(strictOverviewSuccessJSON(), `"api":null`, `"api":42`, 1),
		"runtime wrong type":              strings.Replace(strictOverviewSuccessJSON(), `"runtime":{"state":"running"}`, `"runtime":[]`, 1),
		"runtime missing state":           strings.Replace(strictOverviewSuccessJSON(), `"runtime":{"state":"running"}`, `"runtime":{}`, 1),
		"null memory":                     strings.Replace(strictOverviewSuccessJSON(), `"memory":{"rss_bytes":0}`, `"memory":null`, 1),
		"direct_stats missing":            strings.Replace(strictOverviewSuccessJSON(), `"direct_stats":{"enabled":true,"attached":true,"up_bytes":0,"down_bytes":0,"last_error":null},`, ``, 1),
		"direct_stats wrong bool":         strings.Replace(strictOverviewSuccessJSON(), `"attached":true`, `"attached":1`, 1),
		"direct_stats wrong number":       strings.Replace(strictOverviewSuccessJSON(), `"up_bytes":0`, `"up_bytes":"0"`, 1),
		"direct_stats last_error missing": strings.Replace(strictOverviewSuccessJSON(), `,"last_error":null`, ``, 1),
		"direct_stats last_error type":    strings.Replace(strictOverviewSuccessJSON(), `"last_error":null`, `"last_error":1`, 1),
		"rankings missing top_domains":    strings.Replace(strictOverviewSuccessJSON(), `,"top_domains":[]`, ``, 1),
		"rankings null top_devices":       strings.Replace(strictOverviewSuccessJSON(), `"top_devices":[]`, `"top_devices":null`, 1),
		"known_devices wrong type":        strings.Replace(strictOverviewSuccessJSON(), `"known_devices":[]`, `"known_devices":{}`, 1),
		"connected false missing error":   strings.Replace(strictOverviewDegradedJSON(), `"error":"dae unavailable",`, ``, 1),
		"connected false empty error":     strings.Replace(strictOverviewDegradedJSON(), `"error":"dae unavailable"`, `"error":""`, 1),
		"duplicate key":                   strings.Replace(strictOverviewSuccessJSON(), `"connected":true,`, `"connected":true,"connected":true,`, 1),
		"nested duplicate key":            strings.Replace(strictOverviewSuccessJSON(), `"state":"running"`, `"state":"running","state":"stopped"`, 1),
		"trailing content":                strictOverviewSuccessJSON() + ` {}`,
		"trailing garbage":                strictOverviewSuccessJSON() + `x`,
		"empty body":                      ``,
		"whitespace body":                 "   \n\t",
		"non-object array":                `[]`,
		"non-json":                        `not-json`,
	}
	for name, body := range badOverviews {
		env := &prodRecoverEnv{httpProbe: func(path string) reply {
			if path == "/api/overview" {
				return reply{Code: 200, Body: []byte(body)}
			}
			return reply{Code: 200, Body: updates}
		}}
		if managedBusinessRoutesNormal(env) {
			t.Fatalf("overview %s: expected rejected", name)
		}
		// Invalid overview must also be rejected when updates is 401.
		env = &prodRecoverEnv{httpProbe: func(path string) reply {
			if path == "/api/overview" {
				return reply{Code: 200, Body: []byte(body)}
			}
			return auth
		}}
		if managedBusinessRoutesNormal(env) {
			t.Fatalf("overview %s with auth updates: expected rejected", name)
		}
	}

	comp := strictComponentJSON("daepulse")
	badUpdates := map[string]string{
		"empty object":                `{}`,
		"error_code null":             `{"error_code":null}`,
		"error_code null with fields": strings.TrimSuffix(strictUpdatesSuccessJSON(), "}") + `,"error_code":null}`,
		"missing latest_version":      strings.Replace(strictUpdatesSuccessJSON(), `"latest_version":"",`, ``, 1),
		"wrong check_status type":     strings.Replace(strictUpdatesSuccessJSON(), `"check_status":"not_checked"`, `"check_status":1`, 1),
		"empty check_status":          strings.Replace(strictUpdatesSuccessJSON(), `"check_status":"not_checked"`, `"check_status":""`, 1),
		"wrong checksum bool":         strings.Replace(strictUpdatesSuccessJSON(), `"checksum_material_available":false`, `"checksum_material_available":"false"`, 1),
		"wrong rate_limited type":     strings.Replace(strictUpdatesSuccessJSON(), `"rate_limited":false`, `"rate_limited":0`, 1),
		"negative cooldown":           strings.Replace(strictUpdatesSuccessJSON(), `"cooldown_remaining_seconds":0`, `"cooldown_remaining_seconds":-1`, 1),
		"fractional cooldown":         strings.Replace(strictUpdatesSuccessJSON(), `"cooldown_remaining_seconds":0`, `"cooldown_remaining_seconds":1.5`, 1),
		"wrong checked_at type":       strings.Replace(strictUpdatesSuccessJSON(), `"rate_limited":false,`, `"rate_limited":false,"checked_at":1,`, 1),
		"missing daepulse component":  strings.Replace(strictUpdatesSuccessJSON(), `"daepulse":`+comp+`,`, ``, 1),
		"missing dae component":       strings.Replace(strictUpdatesSuccessJSON(), `,"dae":`+strictComponentJSON("dae"), ``, 1),
		"component missing name":      strings.Replace(strictUpdatesSuccessJSON(), `"name":"dae",`, ``, 1),
		"component wrong arch type":   strings.Replace(strictUpdatesSuccessJSON(), `"arch":"arm64"`, `"arch":64`, 1),
		"component null status":       strings.Replace(strictUpdatesSuccessJSON(), `"status":"not_checked"`, `"status":null`, 1),
		"component wrong checksum":    strings.Replace(strictUpdatesSuccessJSON(), `"checksum_material_available":false,"arch"`, `"checksum_material_available":0,"arch"`, 1),
		"component wrong optional":    strings.Replace(strictUpdatesSuccessJSON(), `"checksum_material_available":false,"arch"`, `"checksum_material_available":false,"target_asset":5,"arch"`, 1),
		"binary missing":              strings.Replace(strictUpdatesSuccessJSON(), `"binary":{"path":"/usr/bin/dae","exists":true,"size_bytes":123},`, ``, 1),
		"binary wrong exists":         strings.Replace(strictUpdatesSuccessJSON(), `"exists":true,"size_bytes":123`, `"exists":"true","size_bytes":123`, 1),
		"binary negative size":        strings.Replace(strictUpdatesSuccessJSON(), `"size_bytes":123`, `"size_bytes":-1`, 1),
		"binary wrong modified_at":    strings.Replace(strictUpdatesSuccessJSON(), `"size_bytes":123`, `"size_bytes":123,"modified_at":5`, 1),
		"backup missing":              strings.Replace(strictUpdatesSuccessJSON(), `"backup":{"directory":"/etc/daepulse/backups/dae","prefix":"daepulse-","exists":false,"count":0,"items":[]},`, ``, 1),
		"backup wrong prefix type":    strings.Replace(strictUpdatesSuccessJSON(), `"prefix":"daepulse-"`, `"prefix":1`, 1),
		"backup wrong count type":     strings.Replace(strictUpdatesSuccessJSON(), `"count":0,"items":[]`, `"count":"0","items":[]`, 1),
		"backup items null":           strings.Replace(strictUpdatesSuccessJSON(), `"count":0,"items":[]`, `"count":0,"items":null`, 1),
		"backup item wrong type":      strings.Replace(strictUpdatesSuccessJSON(), `"count":0,"items":[]`, `"count":1,"items":[{"size_bytes":"x"}]`, 1),
		"backup item missing size":    strings.Replace(strictUpdatesSuccessJSON(), `"count":0,"items":[]`, `"count":1,"items":[{}]`, 1),
		"backup item negative size":   strings.Replace(strictUpdatesSuccessJSON(), `"count":0,"items":[]`, `"count":1,"items":[{"size_bytes":-1}]`, 1),
		"missing disk_free_bytes":     strings.Replace(strictUpdatesSuccessJSON(), `,"disk_free_bytes":null`, ``, 2),
		"wrong disk_free_bytes type":  strings.Replace(strictUpdatesSuccessJSON(), `"disk_free_bytes":null`, `"disk_free_bytes":"0"`, 1),
		"negative disk_free_bytes":    strings.Replace(strictUpdatesSuccessJSON(), `"disk_free_bytes":null`, `"disk_free_bytes":-1`, 1),
		"duplicate top key":           strings.Replace(strictUpdatesSuccessJSON(), `"rate_limited":false,`, `"rate_limited":false,"rate_limited":false,`, 1),
		"nested duplicate key":        strings.Replace(strictUpdatesSuccessJSON(), `"size_bytes":123`, `"size_bytes":123,"size_bytes":123`, 1),
		"trailing content":            strictUpdatesSuccessJSON() + ` {}`,
		"trailing garbage":            strictUpdatesSuccessJSON() + `x`,
		"empty body":                  ``,
		"whitespace body":             " \n",
		"non-json":                    `not-json`,
	}
	for name, body := range badUpdates {
		env := &prodRecoverEnv{httpProbe: func(path string) reply {
			if path == "/api/system/updates" {
				return reply{Code: 200, Body: []byte(body)}
			}
			return reply{Code: 200, Body: overview}
		}}
		if managedBusinessRoutesNormal(env) {
			t.Fatalf("updates %s: expected rejected", name)
		}
		env = &prodRecoverEnv{httpProbe: func(path string) reply {
			if path == "/api/system/updates" {
				return reply{Code: 200, Body: []byte(body)}
			}
			return auth
		}}
		if managedBusinessRoutesNormal(env) {
			t.Fatalf("updates %s with auth overview: expected rejected", name)
		}
	}
}

func TestDecodeStrictJSONRejectsDuplicateAndTrailing(t *testing.T) {
	if _, err := decodeStrictJSON([]byte(`{"a":1,"b":{"c":2,"c":3}}`)); err == nil {
		t.Fatal("nested duplicate key must be rejected")
	}
	if _, err := decodeStrictJSON([]byte(`{"a":1} {"b":2}`)); err == nil {
		t.Fatal("trailing JSON value must be rejected")
	}
	if _, err := decodeStrictJSON([]byte(`{"a":1}   `)); err != nil {
		t.Fatalf("trailing whitespace must be accepted: %v", err)
	}
}
