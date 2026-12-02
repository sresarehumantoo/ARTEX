package db

import (
	"database/sql"
	"regexp"
	"testing"
)

// The built-in "delete-like endpoint path" rule matches the entire tool_input JSON
// string, so the cases are given directly in JSON form, consistent with the subject
// the Interceptor actually receives.
func TestDeleteEndpointPathPattern(t *testing.T) {
	re := regexp.MustCompile(deleteEndpointPathPattern)

	hit := []string{
		`{"command":"curl -s 'http://t.com/api/user/delete?id=1'"}`,    // GET hitting a delete endpoint
		`{"command":"curl -X POST http://t.com/admin/delete -d id=1"}`, // POST hitting a delete endpoint
		`{"command":"curl 'http://t.com/api/deleteAll'"}`,
		`{"command":"curl 'http://t.com/api/delete_user?id=1'"}`,
		`{"command":"curl 'http://t.com/api/delete-user?id=1'"}`,
		`{"url":"http://t.com/api/remove?id=1"}`,
		`{"command":"curl http://t.com/files/unlink/3"}`,
		`{"command":"curl http://t.com/api/del?id=2"}`,
		`{"command":"curl -X POST http://t/v1/erase"}`,
		`{"command":"curl http://t/admin/destroyAll"}`, // v1's path rule forbids a suffix; covered here
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("should have hit but was allowed: %s", s)
		}
	}

	// The verb must be followed by a separator, so read-only paths like /delivery and
	// /details are not falsely intercepted.
	miss := []string{
		`{"command":"curl 'http://t.com/api/delivery?id=1'"}`,
		`{"command":"curl 'http://t.com/order/details'"}`,
		`{"command":"curl 'http://t.com/api/delta/sync'"}`,
		`{"command":"curl 'http://t.com/user/delegate'"}`,
		`{"command":"curl 'http://delete.example.com/'"}`, // the delete verb appears in the domain, not the path
		`{"command":"curl 'http://t.com/remote/status'"}`,
		`{"command":"nmap -p80 10.0.0.1"}`,
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("false interception: %s", s)
		}
	}
}

// GHSA-2crf: the recursive and the force flag are destructive whether they are
// combined (-rf, -fr) or written separately (-r -f, -R -f, -f -r). A recursive
// delete without force is not what this rule targets.
func TestRecursiveForceDeleteSeparateFlags(t *testing.T) {
	re := regexp.MustCompile(recursiveForceDeletePattern)
	hit := []string{
		"rm -rf /",
		"rm -fr /",
		"rm -r -f /",
		"rm -R -f /",
		"rm -f -r /",
		"rm -Rf /",
		"rm -v -r -f /etc",
		"rm -r --force /",
		"rm --recursive --force /",
		`{"command":"rm -r -f /"}`,
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("should have hit but was allowed: %s", s)
		}
	}
	miss := []string{
		"rm -r ./dir",
		"rm -f ./file",
		"rm ./file",
		"rm -r -- -f /", // -f is an operand after --, not a flag
		"ls -la",
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("false interception: %s", s)
		}
	}
}

// The v2 "Destructive system commands" rule takes the same separated flags for
// its rm-against-root form.
func TestDestructiveSystemCommandsSeparateFlags(t *testing.T) {
	re := regexp.MustCompile(destructiveSystemCommandsPattern)
	hit := []string{
		"rm -rf /",
		"rm -r -f /",
		"rm -R -f /",
		"rm -f -r /",
		"rm -rf /tmp/x",
		"mkfs /dev/sda",
		"dd if=/dev/zero of=/dev/sda",
		"shutdown -h now",
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("should have hit but was allowed: %s", s)
		}
	}
	miss := []string{
		"rm -r ./dir",
		"rm -rf ./dir",
		"rm -f -r ./dir",
		"ls -la",
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("false interception: %s", s)
		}
	}
}

// The v4 seed rewrites the rows an install that already ran v1/v2 has, and
// leaves a rule the operator edited alone.
func TestSeedDefaultInterceptRulesV4RewritesOldPattern(t *testing.T) {
	d := openTargetDB(t)
	const v1Name = "[built-in] Recursive force delete rm -rf"
	const v2Name = "[built-in] Destructive system commands"
	t.Cleanup(func() {
		_, _ = d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, recursiveForceDeletePattern, v1Name)
		_, _ = d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, destructiveSystemCommandsPattern, v2Name)
		_, _ = d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v4'`)
		_ = d.seedDefaultInterceptRulesV4()
	})
	pattern := func(name string) string {
		t.Helper()
		var p string
		if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name=$1`, name).Scan(&p); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return p
	}
	for _, tc := range []struct{ name, old, want string }{
		{v1Name, oldRecursiveForceDeletePattern, recursiveForceDeletePattern},
		{v2Name, oldDestructiveSystemCommandsPattern, destructiveSystemCommandsPattern},
	} {
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, tc.old, tc.name); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v4'`); err != nil {
			t.Fatal(err)
		}
		if err := d.seedDefaultInterceptRulesV4(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := pattern(tc.name); got != tc.want {
			t.Errorf("%s: pattern=%q, want the corrected seed", tc.name, got)
		}
	}
	// An operator-edited rule is not overwritten.
	const edited = `(?i)operator-edit`
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, edited, v1Name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v4'`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV4(); err != nil {
		t.Fatal(err)
	}
	if got := pattern(v1Name); got != edited {
		t.Errorf("an operator-edited pattern was rewritten: %q", got)
	}
}

// The v9 seed moves a row carrying any earlier v5 pattern to the current one,
// message included, adds a rule an earlier v5 seed did not have, removes a
// retired rule, and leaves operator-edited rules alone.
func TestSeedDefaultInterceptRulesV9MigratesV5Rows(t *testing.T) {
	d := openTargetDB(t)
	rerun := func() {
		t.Helper()
		if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v9'`); err != nil {
			t.Fatal(err)
		}
		if err := d.seedDefaultInterceptRulesV9(); err != nil {
			t.Fatal(err)
		}
	}
	row := func(name string) (pattern, message string, ok bool) {
		t.Helper()
		err := d.QueryRow(`SELECT pattern, message FROM intercept_rules WHERE name=$1`, name).Scan(&pattern, &message)
		if err == sql.ErrNoRows {
			return "", "", false
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return pattern, message, true
	}
	retire := func(name, pattern string) {
		t.Helper()
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, 70, 'tool_input', 'regex', $2, 'ask', 'old message', false, 60, 'deny')`, name, pattern); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, r := range artifactLoaderRules {
			_, _ = d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, r.name)
			_, _ = d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, 70, 'tool_input', 'regex', $2, 'ask', $3, false, 60, 'deny')`, r.name, r.pattern, r.message)
		}
		for name := range retiredV5Patterns {
			_, _ = d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, name)
		}
	})

	for _, r := range artifactLoaderRules {
		for _, old := range v5Patterns[r.name] {
			if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1, message='old message' WHERE name=$2`, old, r.name); err != nil {
				t.Fatal(err)
			}
			rerun()
			if p, m, _ := row(r.name); p != r.pattern || m != r.message {
				t.Errorf("%s: old pattern %.40q not moved: pattern=%.40q message=%q", r.name, old, p, m)
			}
		}
	}

	missing := artifactLoaderRules[len(artifactLoaderRules)-1]
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, missing.name); err != nil {
		t.Fatal(err)
	}
	for name, olds := range retiredV5Patterns {
		retire(name, olds[0])
	}
	rerun()
	if p, _, ok := row(missing.name); !ok || p != missing.pattern {
		t.Errorf("%s: not added (present=%v)", missing.name, ok)
	}
	for name := range retiredV5Patterns {
		if _, _, ok := row(name); ok {
			t.Errorf("%s: retired seed row not removed", name)
		}
	}

	const edited = `(?i)operator-edit`
	name := artifactLoaderRules[0].name
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, edited, name); err != nil {
		t.Fatal(err)
	}
	for retired := range retiredV5Patterns {
		retire(retired, edited)
	}
	rerun()
	if p, _, _ := row(name); p != edited {
		t.Errorf("an operator-edited pattern was rewritten: %q", p)
	}
	for retired := range retiredV5Patterns {
		if _, _, ok := row(retired); !ok {
			t.Errorf("%s: an operator-edited retired rule was removed", retired)
		}
	}
}
