# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msg if {
	some obj in input
	is_api_server(obj)
	result = invalid_flag(obj.spec.containers[0])
	msg := {
		"alertMessage": result.alert,
		"alertScore": 2,
		"reviewPaths": result.failed_paths,
		"failedPaths": result.failed_paths,
		"fixPaths": result.fix_paths,
		"packagename": "armo_builtins",
		"alertObject": {"k8sApiObjects": [obj]},
	}
}

is_api_server(obj) if {
	obj.apiVersion == "v1"
	obj.kind == "Pod"
	obj.metadata.namespace == "kube-system"
	count(obj.spec.containers) == 1
	count(obj.spec.containers[0].command) > 0
	endswith(obj.spec.containers[0].command[0], "kube-apiserver")
}

# A token that looks like another flag (not a signed numeric value) must not
# be consumed as this flag's value; consuming it would produce a bad remediation.
is_flag_like(token) if startswith(token, "--")
is_flag_like(token) if regex.match(`^-[a-zA-Z]`, token)

# pflag uses the last occurrence of a repeated flag.
last_maxbackup_index(cmd) := max({i |
	some i, arg in cmd
	split(arg, "=")[0] == "--audit-log-maxbackup"
})

# Locate --audit-log-maxbackup in the combined command/args list. pflag accepts
# both "--audit-log-maxbackup=10" and the separate "--audit-log-maxbackup", "10"
# form, so handle both. path_index is the element to rewrite when remediating.
find_maxbackup_flag(cmd) := {
	"path_index": i,
	"raw_value": raw,
	"fix_value": "--audit-log-maxbackup=10",
} if {
	i := last_maxbackup_index(cmd)
	token := cmd[i]
	startswith(token, "--audit-log-maxbackup=")
	raw := trim_prefix(token, "--audit-log-maxbackup=")
}

find_maxbackup_flag(cmd) := {
	"path_index": i + 1,
	"raw_value": cmd[i + 1],
	"fix_value": "10",
} if {
	i := last_maxbackup_index(cmd)
	token := cmd[i]
	token == "--audit-log-maxbackup"
	i + 1 < count(cmd)
	not is_flag_like(cmd[i + 1])
}

find_maxbackup_flag(cmd) := {
	"path_index": i,
	"raw_value": "",
	"fix_value": "--audit-log-maxbackup=10",
} if {
	i := last_maxbackup_index(cmd)
	token := cmd[i]
	token == "--audit-log-maxbackup"
	is_flag_like(cmd[i + 1])
}

find_maxbackup_flag(cmd) := {
	"path_index": i,
	"raw_value": "",
	"fix_value": "--audit-log-maxbackup=10",
} if {
	i := last_maxbackup_index(cmd)
	token := cmd[i]
	token == "--audit-log-maxbackup"
	i + 1 == count(cmd)
}

# pflag parses int flags with strconv.ParseInt(s, 0, 64): base 0, optional sign,
# and optional underscores between digits (including after a base prefix, as Go
# allows). Reject values outside the signed 64-bit range and bound the
# conversion by significant digits (after stripping leading zeros), so
# arbitrarily long zero-padded values stay cheap and remain valid.

audit_log_parse_int(s) := value if {
	count(s) > 0
	value := audit_log_parse_clean_int(s)
	value >= -9223372036854775808
	value <= 9223372036854775807
}

# Decimal (base 10). Strip underscores, then parse; to_number does not accept
# a leading '+', so handle it explicitly. int64 has at most 19 decimal digits.
audit_log_parse_clean_int(s) := audit_log_signed_decimal(s) if {
	regex.match(`^[+-]?(0|[1-9](_?[0-9])*)$`, s)
}

# Hexadecimal.
audit_log_parse_clean_int(s) := audit_log_signed_base_int(s, 2, 16) if {
	regex.match(`^[+-]?0[xX]_?[0-9a-fA-F](_?[0-9a-fA-F])*$`, s)
}

# Binary.
audit_log_parse_clean_int(s) := audit_log_signed_base_int(s, 2, 2) if {
	regex.match(`^[+-]?0[bB]_?[01](_?[01])*$`, s)
}

# Octal with 0o/0O prefix.
audit_log_parse_clean_int(s) := audit_log_signed_base_int(s, 2, 8) if {
	regex.match(`^[+-]?0[oO]_?[0-7](_?[0-7])*$`, s)
}

# Legacy octal with leading 0 (also matches 00, 0_0, etc.; plain "0" is decimal).
audit_log_parse_clean_int(s) := audit_log_signed_base_int(s, 1, 8) if {
	regex.match(`^[+-]?0_?[0-7](_?[0-7])*$`, s)
}

audit_log_signed_decimal(s) := value if {
	sign := audit_log_sign(s)
	raw := substring(s, audit_log_sign_len(s), count(s) - audit_log_sign_len(s))
	digits := replace(raw, "_", "")
	count(digits) <= 19
	n := to_number(digits)
	value := sign * n
}

# Strip leading zeros before applying the significant-digit cap: they do not
# change the value, so a long zero-padded literal must not be rejected. 64
# significant digits cover every valid int64 value in any of these bases.
audit_log_signed_base_int(s, prefix_len, base) := value if {
	sign := audit_log_sign(s)
	raw := substring(s, prefix_len + audit_log_sign_len(s), count(s) - (prefix_len + audit_log_sign_len(s)))
	digits := replace(raw, "_", "")
	significant := trim_left(digits, "0")
	count(significant) <= 64
	value := sign * audit_log_digits_to_int(significant, base)
}
audit_log_sign(s) := -1 if startswith(s, "-")
else := 1

audit_log_sign_len(s) := 1 if startswith(s, "-")
else := 1 if startswith(s, "+")
else := 0

audit_log_digits_to_int(digits, _) := 0 if {
	trimmed := trim_left(digits, "0")
	trimmed == ""
}

audit_log_digits_to_int(digits, base) := sum([
audit_log_digit_weight(chars, base, i) |
	some i in numbers.range(0, count(chars) - 1)
]) if {
	trimmed := trim_left(digits, "0")
	trimmed != ""
	chars := split(trimmed, "")
}

audit_log_digit_weight(chars, base, i) := audit_log_digit_value(chars[i]) * audit_log_int_pow(base, (count(chars) - 1) - i)

audit_log_int_pow(_, 0) := 1
audit_log_int_pow(base, exp) := product([base | some _ in numbers.range(1, exp)]) if exp > 0

audit_log_digit_value(c) := n if {
	n := indexof("0123456789abcdef", lower(c))
	n >= 0
}

# Normalize the value to a string: command/args entries from a manifest can
# be parsed as numbers even though Pod specs declare them as strings.
audit_log_normalize_value(flag) := sprintf("%v", [flag.raw_value])

invalid_flag(container) := result if {
	cmd := get_flags(container)
	flag := find_maxbackup_flag(cmd)
	raw_value := audit_log_normalize_value(flag)
	value := audit_log_parse_int(raw_value)
	value < 10
	path := flag_path(container, flag.path_index)
	result := {
		"alert": sprintf("Audit log max backup is %v, which is too small (should be at least 10)", [value]),
		"failed_paths": [path],
		"fix_paths": [{"path": path, "value": flag.fix_value}],
	}
}

invalid_flag(container) := result if {
	cmd := get_flags(container)
	flag := find_maxbackup_flag(cmd)
	raw_value := audit_log_normalize_value(flag)
	not audit_log_parse_int(raw_value)
	path := flag_path(container, flag.path_index)
	result := {
		"alert": sprintf("Audit log max backup value %q is not a valid integer", [raw_value]),
		"failed_paths": [path],
		"fix_paths": [{"path": path, "value": flag.fix_value}],
	}
}

invalid_flag(container) := result if {
	cmd := get_flags(container)
	not find_maxbackup_flag(cmd)
	result := {
		"alert": "Audit log max backup is not set",
		"failed_paths": [],
		"fix_paths": [{
			"path": append_path(container, 0),
			"value": "--audit-log-maxbackup=10",
		}],
	}
}

# Combine command and args so flags are detected regardless of where the
# distribution places them. kubeadm puts flags in command; RKE2/k3s keep
# command as ["kube-apiserver"] and pass all flags via args.
get_flags(container) := array.concat(container.command, [arg | arg := container.args[_]])

# Map an index into the combined command+args list back to the real path, so
# findings on RKE2/k3s point at args[j] instead of a non-existent command[i].
flag_path(container, i) := sprintf("spec.containers[0].command[%d]", [i]) if {
	i < count(container.command)
} else := sprintf("spec.containers[0].args[%d]", [i - count(container.command)])

# Path at which to add the k-th missing flag. RKE2/k3s carry flags in args,
# kubeadm in command, so the fix must target whichever array the container uses.
append_path(container, k) := sprintf("spec.containers[0].args[%d]", [count([arg | arg := container.args[_]]) + k]) if {
	count([arg | arg := container.args[_]]) > 0
} else := sprintf("spec.containers[0].command[%d]", [count(container.command) + k])
