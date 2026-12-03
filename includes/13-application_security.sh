#!/usr/bin/env bash

# Application Security module for Linux Mint/Ubuntu competition images.
# This file is normally sourced by harden.sh. Strict mode is local when
# executed directly so it cannot leak into the parent script.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  set -euo pipefail
fi

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------
appsec_log() { printf '[%s] %s\n' "$1" "$2"; }
appsec_info() { appsec_log INFO "$1"; }
appsec_pass() { appsec_log PASS "$1"; }
appsec_warn() { appsec_log WARN "$1"; }
appsec_fail() { appsec_log FAIL "$1"; }

appsec_require_root() {
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    appsec_fail "This Application Security action requires root. Run the main script with sudo."
    return 1
  fi
}

# Usage: appsec_yes_no "Question" default(Y|N). Result is stored in REPLY.
appsec_yes_no() {
  local prompt="$1" default="${2:-N}" answer suffix
  [[ "$default" == "Y" ]] && suffix='[Y/n]' || suffix='[y/N]'
  if ! read -r -p "$prompt $suffix " answer; then answer=""; fi
  answer="${answer:-$default}"
  case "$answer" in
    y|Y|yes|YES|Yes) REPLY=Y ;;
    n|N|no|NO|No) REPLY=N ;;
    *) REPLY="$default" ;;
  esac
}

appsec_timestamp() { date '+%Y%m%d_%H%M%S'; }

appsec_backup_file() {
  local path="$1" backup stamp counter=0
  [[ -e "$path" || -L "$path" ]] || return 0
  stamp="$(appsec_timestamp)_$$"
  backup="${path}.appsec-${stamp}.bak"
  while [[ -e "$backup" || -L "$backup" ]]; do
    counter=$((counter + 1))
    backup="${path}.appsec-${stamp}_${counter}.bak"
  done
  cp -a -- "$path" "$backup" || return 1
  printf '%s\n' "$backup"
}

appsec_is_installed_package() {
  local package="$1"
  dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q '^install ok installed$'
}

appsec_human_users() {
  # UID >= 1000, real home directory, and an interactive shell. Root is excluded.
  getent passwd | awk -F: '$3 >= 1000 && $3 < 60000 && $6 ~ /^\// && $7 !~ /(nologin|false)$/ {print $1 ":" $3 ":" $4 ":" $6}'
}

# Merge Firefox-style policy keys under its required "policies" object,
# preserving unrelated Firefox policies. A malformed file is not overwritten.
appsec_write_policy_json() {
  local destination="$1" policy_json="$2" backup
  mkdir -p "$(dirname "$destination")" || return 1
  chown root:root "$(dirname "$destination")" 2>/dev/null || return 1
  chmod 0755 "$(dirname "$destination")" || return 1
  if [[ -e "$destination" ]]; then
    backup="$(appsec_backup_file "$destination")" || return 1
    [[ -n "$backup" ]] && appsec_info "Existing policy backed up to $backup"
  fi
  python3 - "$destination" "$policy_json" <<'PY'
import json, os, sys, tempfile
path, incoming_text = sys.argv[1:]
try:
    incoming = json.loads(incoming_text)
    if not isinstance(incoming, dict) or not isinstance(incoming.get("policies"), dict):
        raise ValueError("incoming policy must contain a policies object")
    existing = {"policies": {}}
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            existing = json.load(f)
        if not isinstance(existing, dict) or not isinstance(existing.get("policies", {}), dict):
            raise ValueError("existing JSON does not contain a valid policies object")
    existing.setdefault("policies", {}).update(incoming["policies"])
    directory = os.path.dirname(path)
    fd, temp_path = tempfile.mkstemp(prefix=".appsec-policy-", dir=directory, text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(existing, f, indent=2, sort_keys=True)
            f.write("\n")
        os.chmod(temp_path, 0o644)
        os.chown(temp_path, 0, 0)
        os.replace(temp_path, path)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
except Exception as exc:
    print(f"Policy JSON error: {exc}", file=sys.stderr)
    sys.exit(1)
PY
}

appsec_verify_policy_json() {
  local path="$1" key="$2" expected="$3"
  python3 - "$path" "$key" "$expected" <<'PY'
import json, sys
path, key, expected = sys.argv[1:]
try:
    with open(path, encoding="utf-8") as f:
        value = json.load(f).get("policies", {}).get(key)
    if isinstance(value, bool):
        actual = "true" if value else "false"
    else:
        actual = str(value)
    if actual != expected:
        raise SystemExit(1)
except Exception:
    raise SystemExit(1)
PY
}


# Chrome/Chromium policies use a root-level JSON object. Firefox policies use
# the separate {"policies": {...}} wrapper handled by appsec_write_policy_json.
# Keep these writers/verifiers separate so a browser's policy format is never
# accidentally reused for the other browser.
appsec_write_chrome_policy_json() {
  local destination="$1" policy_json="$2" backup
  mkdir -p "$(dirname "$destination")" || return 1
  chown root:root "$(dirname "$destination")" 2>/dev/null || return 1
  chmod 0755 "$(dirname "$destination")" || return 1

  if [[ -L "$destination" ]]; then
    appsec_warn "Refusing to replace Chrome policy symlink: $destination"
    return 1
  fi
  if [[ -e "$destination" ]]; then
    backup="$(appsec_backup_file "$destination")" || return 1
    [[ -n "$backup" ]] && appsec_info "Existing Chrome policy backed up to $backup"
  fi

  python3 - "$destination" "$policy_json" <<'PY'
import json, os, sys, tempfile
path, incoming_text = sys.argv[1:]
try:
    incoming = json.loads(incoming_text)
    if not isinstance(incoming, dict):
        raise ValueError('incoming Chrome policy must be a root-level JSON object')

    existing = {}
    if os.path.exists(path):
        with open(path, 'r', encoding='utf-8') as f:
            existing = json.load(f)
        if not isinstance(existing, dict):
            raise ValueError('existing Chrome policy JSON is not an object; refusing to overwrite it')

    # Migrate only the obsolete wrapper emitted by earlier versions of this
    # module. The original file was backed up above. Preserve unrelated root
    # keys and any other content in the nested object.
    legacy = existing.get('policies')
    if isinstance(legacy, dict) and 'DefaultPopupsSetting' in legacy:
        legacy.pop('DefaultPopupsSetting', None)
        if not legacy:
            existing.pop('policies', None)

    existing.update(incoming)
    directory = os.path.dirname(path)
    fd, temp_path = tempfile.mkstemp(prefix='.appsec-chrome-policy-', dir=directory, text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(existing, f, indent=2, sort_keys=True)
            f.write('\n')
        os.chmod(temp_path, 0o644)
        os.chown(temp_path, 0, 0)
        os.replace(temp_path, path)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
except Exception as exc:
    print(f'Chrome policy JSON error: {exc}', file=sys.stderr)
    sys.exit(1)
PY
}

appsec_verify_chrome_policy_json() {
  local path="$1" key="$2" expected="$3"
  python3 - "$path" "$key" "$expected" <<'PY'
import json, sys
path, key, expected = sys.argv[1:]
try:
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError('policy root is not a JSON object')
    value = data.get(key)
    actual = json.dumps(value, separators=(',', ':')) if isinstance(value, (dict, list)) else str(value).lower() if isinstance(value, bool) else str(value)
    if actual != expected:
        raise SystemExit(1)
except Exception:
    raise SystemExit(1)
PY
}

# Read-only inventory of JSON policy files in standard Linux Chrome/Chromium
# managed-policy directories. No existing file is removed, renamed, or edited.
# Returns 1 when conflicting duplicate definitions or malformed files are found.
appsec_audit_chromium_managed_policies() {
  local audit_status=0
  echo
  echo '======================================================================'
  echo 'CHROME / CHROMIUM MANAGED POLICY AUDIT — READ ONLY'
  echo '======================================================================'
  printf '%s\n' '[INFO] Existing managed policy files are inspection-only in this audit.'
  printf '%s\n' '[INFO] No pre-existing policy file will be deleted, renamed, or modified.'
  printf '%s\n' '[INFO] Policy values with secret-like key names are redacted.'
  printf '%s\n' '[INFO] This inventories configured files; chrome://policy is still required to confirm browser-loaded status and precedence.'

  if python3 - "$@" <<'PY'
import glob
import grp
import json
import os
import pwd
import re
import stat
import sys
from collections import defaultdict

roots = sys.argv[1:] or [
    '/etc/opt/chrome/policies/managed',
    '/etc/chromium/policies/managed',
    '/etc/chromium-browser/policies/managed',
]
files = []
for root in roots:
    if os.path.isdir(root):
        files.extend(sorted(glob.glob(os.path.join(root, '*.json'))))
files = sorted(set(files))

secret_key = re.compile(r'(password|passwd|secret|token|credential|private.?key|client.?secret|authorization|cookie)', re.I)
def safe_value(key, value):
    if secret_key.search(str(key)):
        return '<redacted>'
    rendered = json.dumps(value, sort_keys=True, ensure_ascii=False)
    if len(rendered) > 500:
        rendered = rendered[:497] + '...'
    return rendered

def owner_name(uid):
    try: return pwd.getpwuid(uid).pw_name
    except KeyError: return str(uid)
def group_name(gid):
    try: return grp.getgrgid(gid).gr_name
    except KeyError: return str(gid)

print('\n--- Managed-policy directories ---')
for root in roots:
    print(f'  {root}: ' + ('present' if os.path.isdir(root) else 'not present'))
if not files:
    print('\n[INFO] No managed-policy JSON files were found in the standard directories.')
    sys.exit(0)

definitions = defaultdict(list)
parse_errors = []
print(f'\n--- Policy files found: {len(files)} ---')
for path in files:
    print('\n------------------------------------------------------------------')
    print(f'FILE: {path}')
    try:
        if os.path.islink(path):
            print('[!!! SECURITY WARNING !!!] File is a symbolic link; audit will not follow it.')
            parse_errors.append(path)
            continue
        st = os.stat(path, follow_symlinks=False)
        mode = stat.S_IMODE(st.st_mode)
        print(f'Metadata: owner={owner_name(st.st_uid)}:{group_name(st.st_gid)} mode={mode:04o} size={st.st_size} bytes')
        if not stat.S_ISREG(st.st_mode):
            print('[!!! SECURITY WARNING !!!] Not a regular file; skipped.')
            parse_errors.append(path)
            continue
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError('JSON root must be an object')
        print('JSON: valid root-level object')
        if 'policies' in data and isinstance(data['policies'], dict):
            print('[!!! FORMAT WARNING !!!] A nested "policies" object was found. Chrome/Chromium expects policy names at the JSON root.')
            for nested_key, nested_value in data['policies'].items():
                print(f'  LEGACY/NESTED {nested_key} = {safe_value(nested_key, nested_value)}')
        print(f'Policies at JSON root: {len(data)}' if data else 'Policies: (empty)')
        for key, value in data.items():
            if key == 'policies' and isinstance(value, dict):
                continue
            display = safe_value(key, value)
            print(f'  {key} = {display}')
            definitions[key].append((path, json.dumps(value, sort_keys=True, separators=(',', ':')), display))
            if key == 'DefaultPopupsSetting' and value == 1:
                print('  [!!! SECURITY WARNING !!!] DefaultPopupsSetting=1 allows pop-ups by default.')
            elif key == 'DefaultPopupsSetting' and value == 2:
                print('  [INFO] DefaultPopupsSetting=2 blocks pop-ups by default.')
            if key == 'HttpsUpgradesEnabled' and value is False:
                print('  [!!! SECURITY WARNING !!!] HttpsUpgradesEnabled=false disables the browser HTTPS-upgrade feature.')
    except Exception as exc:
        print(f'[!!! SECURITY WARNING !!!] Could not parse policy file: {exc}')
        parse_errors.append(path)

conflicts = []
print('\n======================================================================')
print('DUPLICATE POLICY DEFINITIONS / CONFLICT REVIEW')
print('======================================================================')
for key, entries in sorted(definitions.items()):
    if len(entries) < 2:
        continue
    values = {entry[1] for entry in entries}
    conflicts.append((key, entries, len(values) > 1))
    if len(values) > 1:
        print(f'\n[!!! HIGH-PRIORITY POLICY CONFLICT !!!] {key}')
        print('  Multiple managed files define this key with DIFFERENT values:')
    else:
        print(f'\n[!!! DUPLICATE POLICY DEFINITION !!!] {key}')
        print('  Multiple managed files define this key with the SAME value:')
    for path, canonical, display in entries:
        print(f'    {path} -> {display}')
    if len(values) > 1:
        print('  RESULT: Do not assume the intended value is enforced. Investigate policy precedence and browser-reported status.')
        print('  ACTION: Manually investigate ownership and purpose. This script will not remove or edit any of these files.')

if not conflicts and not parse_errors:
    print('[PASS] No duplicate policy definitions or malformed managed-policy files were detected.')
else:
    if conflicts:
        print(f'\n[!!! SECURITY WARNING !!!] {len(conflicts)} duplicated policy key(s) detected.')
    if parse_errors:
        print(f'[!!! SECURITY WARNING !!!] {len(parse_errors)} policy file(s) could not be safely audited.')
    print('[INFO] Audit is read-only. No existing managed-policy files were changed.')

sys.exit(1 if conflicts or parse_errors else 0)
PY
  then
    audit_status=0
  else
    audit_status=$?
  fi
  if (( audit_status != 0 )); then
    echo
    appsec_warn 'CHROME POLICY AUDIT FOUND CONFLICTS OR FILES REQUIRING REVIEW.'
    appsec_warn 'NO CONFLICTING FILES WERE REMOVED OR MODIFIED. Review the paths and values above manually.'
  else
    appsec_pass 'Chrome/Chromium managed-policy audit found no duplicate definitions or malformed policy files.'
  fi
  return "$audit_status"
}

# A deliberately small INI editor for mimeapps.list. It changes only the four
# browser defaults and leaves unrelated MIME associations intact.
appsec_set_mime_defaults() {
  local file="$1" desktop_id="$2" owner_uid="${3:-0}" owner_gid="${4:-0}" backup
  mkdir -p "$(dirname "$file")" || return 1
  if [[ -e "$file" ]]; then
    backup="$(appsec_backup_file "$file")" || return 1
    [[ -n "$backup" ]] && appsec_info "MIME defaults backed up to $backup"
  fi
  python3 - "$file" "$desktop_id" <<'PY'
import os, sys, tempfile
path, desktop = sys.argv[1:]
keys = ["text/html", "application/xhtml+xml", "x-scheme-handler/http", "x-scheme-handler/https"]
try:
    lines = []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
    out, in_section, found_section, inserted = [], False, False, False
    def put_keys():
        for key in keys:
            out.append(f"{key}={desktop};\n")
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_section and not inserted:
                put_keys(); inserted = True
            in_section = stripped.lower() == "[default applications]"
            if in_section:
                found_section = True
            out.append(line)
            continue
        if in_section and "=" in line and line.split("=", 1)[0].strip() in keys:
            continue
        out.append(line)
    if in_section and not inserted:
        put_keys(); inserted = True
    if not found_section:
        if out and not out[-1].endswith("\n"):
            out[-1] += "\n"
        if out and out[-1].strip():
            out.append("\n")
        out.append("[Default Applications]\n")
        put_keys()
    directory = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".mimeapps-", dir=directory, text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.writelines(out)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
except Exception as exc:
    print(f"Could not update {path}: {exc}", file=sys.stderr)
    sys.exit(1)
PY
  chown "$owner_uid:$owner_gid" "$file" 2>/dev/null || return 1
  chmod 0644 "$file" || return 1
}

appsec_verify_mime_defaults() {
  local file="$1" desktop_id="$2"
  python3 - "$file" "$desktop_id" <<'PY'
import sys
path, desktop = sys.argv[1:]
keys = {"text/html", "application/xhtml+xml", "x-scheme-handler/http", "x-scheme-handler/https"}
try:
    in_default = False
    found = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            value = line.strip()
            if value.startswith("[") and value.endswith("]"):
                in_default = value.lower() == "[default applications]"
                continue
            if in_default and "=" in line:
                key, setting = line.split("=", 1)
                key = key.strip()
                if key in keys:
                    found[key] = setting.strip().split(";", 1)[0]
    if any(found.get(key) != desktop for key in keys):
        raise SystemExit(1)
except Exception:
    raise SystemExit(1)
PY
}

appsec_find_desktop_id() {
  local kind="$1" candidate dir file base
  local -a candidates=()
  case "$kind" in
    firefox) candidates=(firefox.desktop org.mozilla.firefox.desktop firefox-esr.desktop) ;;
    chromium) candidates=(chromium.desktop chromium-browser.desktop org.chromium.Chromium.desktop google-chrome.desktop com.google.Chrome.desktop) ;;
    *) return 1 ;;
  esac
  for candidate in "${candidates[@]}"; do
    for dir in /usr/share/applications /usr/local/share/applications /var/lib/flatpak/exports/share/applications; do
      [[ -f "$dir/$candidate" ]] && { printf '%s\n' "$candidate"; return 0; }
    done
  done
  return 1
}

appsec_apply_browser_default() {
  local kind="$1" desktop_id="$2" user uid gid home
  appsec_info "Setting $desktop_id as the browser default for existing users and future accounts."
  appsec_set_mime_defaults /etc/xdg/mimeapps.list "$desktop_id" 0 0 || return 1
  appsec_set_mime_defaults /etc/skel/.config/mimeapps.list "$desktop_id" 0 0 || return 1
  while IFS=: read -r user uid gid home; do
    [[ -d "$home" ]] || continue
    if [[ ! -d "$home/.config" ]]; then
      install -d -m 0700 -o "$uid" -g "$gid" "$home/.config" || {
        appsec_warn "Could not create $home/.config for $user."
        continue
      }
    fi
    appsec_set_mime_defaults "$home/.config/mimeapps.list" "$desktop_id" "$uid" "$gid" || {
      appsec_warn "Could not set the browser default for $user ($home)."
      continue
    }
    appsec_verify_mime_defaults "$home/.config/mimeapps.list" "$desktop_id" || appsec_warn "Could not verify the browser default for $user."
  done < <(appsec_human_users)
  appsec_verify_mime_defaults /etc/xdg/mimeapps.list "$desktop_id" || return 1
  appsec_verify_mime_defaults /etc/skel/.config/mimeapps.list "$desktop_id" || return 1
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  fi
  appsec_pass "System, new-user skeleton, and accessible existing-user MIME defaults updated."
  appsec_info "Per-user mimeapps.list files can override /etc/xdg/mimeapps.list; the module writes each existing human user's config as well."
}

# ---------------------------------------------------------------------------
# Main submenu
# ---------------------------------------------------------------------------
invoke_application_security_menu () {
  while true; do
    echo
    echo "============================================================"
    echo "APPLICATION SECURITY MENU"
    echo "============================================================"
    echo "  1) Secure Firefox"
    echo "  2) Secure Chrome/Chromium"
    echo "  3) Secure OpenSSH"
    echo "  4) Secure Samba (including share listing)"
    echo "  5) Audit / secure DNS resolvers"
    echo "  6) Secure NGINX / Apache"
    echo "  7) Return to Main Menu"
    local app_choice
    if ! read -r -p $'\nEnter choice: ' app_choice; then return; fi
    case "$app_choice" in
      1) appsec_secure_firefox || appsec_warn "Firefox security workflow reported a problem." ;;
      2) appsec_secure_chromium || appsec_warn "Chromium security workflow reported a problem." ;;
      3) appsec_secure_ssh || appsec_warn "OpenSSH security workflow reported a problem." ;;
      4) appsec_secure_samba || appsec_warn "Samba security workflow reported a problem." ;;
      5) appsec_secure_dns || appsec_warn "DNS audit reported a problem." ;;
      6) appsec_secure_web || appsec_warn "Web-server security workflow reported a problem." ;;
      7) return ;;
      *) echo "Invalid option." ;;
    esac
  done
}

# ---------------------------------------------------------------------------
# A. Firefox
# ---------------------------------------------------------------------------
appsec_secure_firefox () {
  appsec_require_root || return 1
  echo
  echo "============================================================"
  echo "FIREFOX SECURITY"
  echo "============================================================"

  local detected=0 firefox_version="unknown" policy_json policy_path="" arch branch flatpak_seen=0
  local user uid gid home desktop_id
  policy_json='{"policies":{"DisableTelemetry":true,"DisableFirefoxStudies":true,"DisablePocket":true,"EnableTrackingProtection":{"Value":true,"Locked":true},"PopupBlocking":{"Default":false,"Locked":true},"Preferences":{"browser.safebrowsing.malware.enabled":{"Value":true,"Status":"locked"},"browser.safebrowsing.phishing.enabled":{"Value":true,"Status":"locked"}}}}'

  if command -v firefox >/dev/null 2>&1; then
    detected=1
    firefox_version="$(firefox --version 2>/dev/null | head -n1 || true)"
  elif appsec_is_installed_package firefox; then
    detected=1
    firefox_version="$(dpkg-query -W -f='${Version}' firefox 2>/dev/null || echo installed)"
  fi
  if command -v flatpak >/dev/null 2>&1; then
    if flatpak list --system --app --columns=application 2>/dev/null | grep -qx 'org.mozilla.firefox'; then
      detected=1; flatpak_seen=1
      [[ "$firefox_version" == unknown ]] && firefox_version="$(flatpak info org.mozilla.firefox 2>/dev/null | awk -F': ' '/^Version:/ {print $2; exit}')"
    fi
    while IFS=: read -r user uid gid home; do
      [[ -d "$home" ]] || continue
      if runuser -u "$user" -- env HOME="$home" flatpak list --user --app --columns=application 2>/dev/null | grep -qx 'org.mozilla.firefox'; then
        detected=1; flatpak_seen=1
        if [[ "$firefox_version" == unknown ]]; then
          firefox_version="$(runuser -u "$user" -- env HOME="$home" flatpak info --user org.mozilla.firefox 2>/dev/null | awk -F': ' '/^Version:/ {print $2; exit}')"
        fi
      fi
    done < <(appsec_human_users)
  fi

  if (( ! detected )); then
    appsec_warn "Firefox is not detected. No browser was installed or updated; package updates belong to the update modules."
    return 0
  fi
  appsec_info "Detected Firefox version/build: $firefox_version"
  appsec_info "This workflow does not install or update Firefox."

  local policy_written=0
  if command -v flatpak >/dev/null 2>&1; then
    while read -r arch branch; do
      [[ -n "$arch" && -n "$branch" ]] || continue
      policy_path="/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/$arch/$branch/policies/policies.json"
      if appsec_write_policy_json "$policy_path" "$policy_json"; then
        appsec_pass "Installed system-wide Firefox Flatpak policy at $policy_path"
        policy_written=1
      else
        appsec_fail "Could not install the system Firefox Flatpak policy at $policy_path"
      fi
    done < <(flatpak list --system --app --columns=application,arch,branch 2>/dev/null | awk '$1=="org.mozilla.firefox" {print $2, $3}')

    while IFS=: read -r user uid gid home; do
      [[ -d "$home" ]] || continue
      while read -r arch branch; do
        [[ -n "$arch" && -n "$branch" ]] || continue
        policy_path="$home/.local/share/flatpak/extension/org.mozilla.firefox.systemconfig/$arch/$branch/policies/policies.json"
        if appsec_write_policy_json "$policy_path" "$policy_json"; then
          chown -R root:root "$home/.local/share/flatpak/extension/org.mozilla.firefox.systemconfig/$arch/$branch" 2>/dev/null || true
          find "$home/.local/share/flatpak/extension/org.mozilla.firefox.systemconfig/$arch/$branch" -type d -exec chmod 0755 {} + 2>/dev/null || true
          appsec_pass "Installed root-managed Firefox Flatpak policy for user $user."
          policy_written=1
        else
          appsec_fail "Could not install Firefox Flatpak policy for user $user."
        fi
      done < <(runuser -u "$user" -- env HOME="$home" flatpak list --user --app --columns=application,arch,branch 2>/dev/null | awk '$1=="org.mozilla.firefox" {print $2, $3}')
    done < <(appsec_human_users)
  fi

  if appsec_is_installed_package firefox || appsec_is_installed_package firefox-esr || { command -v firefox >/dev/null 2>&1 && [[ "$(readlink -f "$(command -v firefox)" 2>/dev/null)" != *flatpak* ]]; }; then
    policy_path=/etc/firefox/policies/policies.json
    if appsec_write_policy_json "$policy_path" "$policy_json"; then
      appsec_pass "Installed machine-wide Firefox policy at $policy_path"
      policy_written=1
    else
      appsec_fail "Could not install machine-wide Firefox policy."
    fi
  fi

  if (( ! policy_written )); then
    appsec_warn "Firefox was detected but no supported policy target was configured. Check the installed package/Flatpak scope."
  fi

  if [[ -n "$policy_path" && -f "$policy_path" ]] && appsec_verify_policy_json "$policy_path" DisableTelemetry true; then
    appsec_pass "Firefox managed policy JSON parsed and core security policy verified."
  else
    appsec_info "Restart Firefox and inspect about:policies to confirm the application actually loaded the policies."
  fi
  appsec_info "Enforced controls: telemetry/studies/Pocket disabled, tracking protection locked on, popup blocking locked on, and Safe Browsing checks enabled."

  appsec_yes_no "Make Firefox the default browser for this machine and existing users?" N
  if [[ "$REPLY" == Y ]]; then
    desktop_id="$(appsec_find_desktop_id firefox 2>/dev/null || true)"
    if [[ -n "$desktop_id" ]]; then
      appsec_apply_browser_default firefox "$desktop_id" || appsec_fail "Firefox MIME defaults could not be applied."
    else
      appsec_warn "No Firefox desktop entry was found; default-browser selection was skipped."
    fi
  else
    appsec_info "Default browser settings were left unchanged. Firefox security policies were still applied."
  fi
}

# ---------------------------------------------------------------------------
# B. Chromium / Google Chrome
# ---------------------------------------------------------------------------
appsec_secure_chromium () {
  appsec_require_root || return 1
  echo
  echo "============================================================"
  echo "CHROMIUM / CHROME SECURITY"
  echo "============================================================"

  # Chrome/Chromium requires policy keys at the JSON root (unlike Firefox).
  local detected=0 version="unknown" chrome_policy_json="{\"DefaultPopupsSetting\":2}"
  local desktop_id path app arch branch user uid gid home extension_dir target
  if command -v chromium >/dev/null 2>&1; then detected=1; version="$(chromium --version 2>/dev/null | head -n1 || echo installed)"; fi
  if command -v chromium-browser >/dev/null 2>&1; then detected=1; version="$(chromium-browser --version 2>/dev/null | head -n1 || echo installed)"; fi
  if command -v google-chrome >/dev/null 2>&1; then detected=1; version="$(google-chrome --version 2>/dev/null | head -n1 || echo installed)"; fi
  if command -v flatpak >/dev/null 2>&1; then
    if flatpak list --system --app --columns=application 2>/dev/null | grep -qxE 'org\.chromium\.Chromium|com\.google\.Chrome'; then
      detected=1
      [[ "$version" == unknown ]] && version="$(flatpak info org.chromium.Chromium 2>/dev/null | awk -F': ' '/^Version:/ {print $2; exit}')"
    fi
    while IFS=: read -r user uid gid home; do
      [[ -d "$home" ]] || continue
      if runuser -u "$user" -- env HOME="$home" flatpak list --user --app --columns=application 2>/dev/null | grep -qxE 'org\.chromium\.Chromium|com\.google\.Chrome'; then
        detected=1
        if [[ "$version" == unknown ]]; then
          version="$(runuser -u "$user" -- env HOME="$home" flatpak info --user org.chromium.Chromium 2>/dev/null | awk -F': ' '/^Version:/ {print $2; exit}')"
          [[ -n "$version" ]] || version="$(runuser -u "$user" -- env HOME="$home" flatpak info --user com.google.Chrome 2>/dev/null | awk -F': ' '/^Version:/ {print $2; exit}')"
        fi
      fi
    done < <(appsec_human_users)
  fi
  if (( ! detected )); then
    appsec_warn "Chromium/Chrome is not detected. No browser was installed or updated."
    return 0
  fi
  appsec_info "Detected browser build: $version"
  appsec_info "No browser installation or update is performed by this module."

  # All managed JSON policies are audited in detail after the desired policy is written.
  # The audit never modifies or removes pre-existing policy files.

  local wrote=0
  if command -v chromium >/dev/null 2>&1 || command -v chromium-browser >/dev/null 2>&1; then
    for path in /etc/chromium/policies/managed /etc/chromium-browser/policies/managed; do
      if [[ "$path" == /etc/chromium-browser/policies/managed ]] && ! command -v chromium-browser >/dev/null 2>&1; then continue; fi
      if appsec_write_chrome_policy_json "$path/00-noje-application-security.json" "$chrome_policy_json"; then
        appsec_pass "Installed mandatory machine policy: $path/00-noje-application-security.json"
        wrote=1
      else
        appsec_fail "Could not write Chromium managed policy in $path"
      fi
    done
  fi
  if command -v google-chrome >/dev/null 2>&1; then
    path=/etc/opt/chrome/policies/managed/00-noje-application-security.json
    if appsec_write_chrome_policy_json "$path" "$chrome_policy_json"; then
      appsec_pass "Installed mandatory Google Chrome machine policy at $path"
      wrote=1
    else
      appsec_fail "Could not write Google Chrome managed policy."
    fi
  fi

  # Flathub Chromium documents an unmanaged Extension.system-policies extension
  # whose version-1 root links to /etc/chromium-browser. The root contains
  # policies/managed. Never replace an unrelated extension already at that path.
  if command -v flatpak >/dev/null 2>&1; then
    while read -r app arch branch; do
      [[ -n "$app" && -n "$arch" ]] || continue
      if [[ "$app" == org.chromium.Chromium ]]; then
        path=/etc/chromium-browser/policies/managed/00-noje-application-security.json
        appsec_write_chrome_policy_json "$path" "$chrome_policy_json" || { appsec_fail "Could not create Flatpak Chromium policy."; continue; }
        extension_dir="/var/lib/flatpak/extension/org.chromium.Chromium.Extension.system-policies/$arch/1"
        target=/etc/chromium-browser
        mkdir -p "$(dirname "$extension_dir")"
        if [[ -L "$extension_dir" && "$(readlink "$extension_dir")" == "$target" ]]; then
          :
        elif [[ -e "$extension_dir" || -L "$extension_dir" ]]; then
          appsec_warn "Flatpak Chromium policy extension path is already occupied: $extension_dir"
          continue
        else
          ln -s "$target" "$extension_dir" || { appsec_fail "Could not create $extension_dir"; continue; }
        fi
        appsec_pass "Connected Flatpak Chromium's system-policy extension to /etc/chromium-browser."
        wrote=1
      elif [[ "$app" == com.google.Chrome ]]; then
        appsec_warn "Google Chrome Flatpak was detected; this module does not assume it supports Chromium's Flathub extension point."
      fi
    done < <(flatpak list --system --app --columns=application,arch,branch 2>/dev/null | awk '$1=="org.chromium.Chromium" || $1=="com.google.Chrome" {print $1, $2, $3}')

    while IFS=: read -r user uid gid home; do
      [[ -d "$home" ]] || continue
      while read -r app arch branch; do
        [[ -n "$app" && -n "$arch" ]] || continue
        if [[ "$app" == org.chromium.Chromium ]]; then
          path=/etc/chromium-browser/policies/managed/00-noje-application-security.json
          appsec_write_chrome_policy_json "$path" "$chrome_policy_json" || { appsec_fail "Could not create shared Chromium policy for $user."; continue; }
          extension_dir="$home/.local/share/flatpak/extension/org.chromium.Chromium.Extension.system-policies/$arch/1"
          target=/etc/chromium-browser
          mkdir -p "$(dirname "$extension_dir")"
          if [[ -L "$extension_dir" && "$(readlink "$extension_dir")" == "$target" ]]; then
            :
          elif [[ -e "$extension_dir" || -L "$extension_dir" ]]; then
            appsec_warn "System Flatpak extension path is already occupied: $extension_dir"
            continue
          else
            ln -s "$target" "$extension_dir" || { appsec_fail "Could not create the system Flatpak policy extension for user-installed Chromium."; continue; }
          fi
          appsec_pass "Connected Chromium's unmanaged system-policy extension for user-installed app $user. The policy file itself is root-managed under /etc/chromium-browser."
          wrote=1
        fi
      done < <(runuser -u "$user" -- env HOME="$home" flatpak list --user --app --columns=application,arch,branch 2>/dev/null | awk '$1=="org.chromium.Chromium" {print $1, $2, $3}')
    done < <(appsec_human_users)
  fi

  if (( wrote )); then
    if appsec_verify_chrome_policy_json /etc/chromium/policies/managed/00-noje-application-security.json DefaultPopupsSetting 2 2>/dev/null || \
       appsec_verify_chrome_policy_json /etc/chromium-browser/policies/managed/00-noje-application-security.json DefaultPopupsSetting 2 2>/dev/null || \
       appsec_verify_chrome_policy_json /etc/opt/chrome/policies/managed/00-noje-application-security.json DefaultPopupsSetting 2 2>/dev/null; then
      appsec_pass "Chrome/Chromium root-level policy JSON contains DefaultPopupsSetting=2."
    else
      appsec_fail "The written Chrome/Chromium policy could not be verified at the JSON root."
    fi
    # Prominent, detailed, read-only inventory. Existing conflicts are preserved.
    appsec_audit_chromium_managed_policies \
      /etc/opt/chrome/policies/managed \
      /etc/chromium/policies/managed \
      /etc/chromium-browser/policies/managed || true
    appsec_info "In the browser, open chrome://policy, click Reload policies, and review each policy's source, scope, level, and status. File-level verification cannot prove the running browser loaded the policy."
  else
    appsec_warn "No supported Chromium/Chrome machine-policy destination was configured. Review the detected package/Flatpak type."
    appsec_audit_chromium_managed_policies \
      /etc/opt/chrome/policies/managed \
      /etc/chromium/policies/managed \
      /etc/chromium-browser/policies/managed || true
  fi

  appsec_yes_no "Make Chromium/Chrome the default browser for this machine and existing users?" N
  if [[ "$REPLY" == Y ]]; then
    desktop_id="$(appsec_find_desktop_id chromium 2>/dev/null || true)"
    if [[ -n "$desktop_id" ]]; then
      appsec_apply_browser_default chromium "$desktop_id" || appsec_fail "Chromium MIME defaults could not be applied."
    else
      appsec_warn "No Chromium/Chrome desktop entry was found; default-browser selection was skipped."
    fi
  else
    appsec_info "Default browser settings were left unchanged. Chromium/Chrome hardening was still applied."
  fi
}

# ---------------------------------------------------------------------------
# C. OpenSSH - normalize main config and included files, validate before reload
# ---------------------------------------------------------------------------

# Roll back every SSH configuration file changed in the current run. The arrays
# are dynamically scoped locals in appsec_secure_ssh(), so this helper can use
# them without global state leaking into the parent hardening script.
appsec_ssh_rollback_config() {
  local config="$1" dropin="$2" backup_main="$3" backup_drop="$4" service="${5:-}" i
  if [[ "${APPSEC_SSH_CONFIGS_INSTALLED:-0}" == 1 ]]; then
    for ((i=${#APPSEC_SSH_CONFIG_FILES[@]} - 1; i >= 0; i--)); do
      if ! cp -a -- "${APPSEC_SSH_CONFIG_BACKUPS[$i]}" "${APPSEC_SSH_CONFIG_FILES[$i]}"; then
        appsec_fail "Could not restore SSH configuration ${APPSEC_SSH_CONFIG_FILES[$i]} from ${APPSEC_SSH_CONFIG_BACKUPS[$i]}"
      else
        appsec_info "Restored ${APPSEC_SSH_CONFIG_FILES[$i]} from its pre-change backup."
      fi
    done
    APPSEC_SSH_CONFIGS_INSTALLED=0
  elif [[ -n "$backup_main" && -f "$backup_main" ]]; then
    # Compatibility fallback for a failure before the new multi-file transaction.
    cp -a -- "$backup_main" "$config" || appsec_fail "Could not restore SSH main-config backup: $backup_main"
  fi
  if [[ -n "$service" ]] && systemctl is-active --quiet "$service"; then
    systemctl reload "$service" >/dev/null 2>&1 || appsec_warn "Could not reload the restored SSH configuration; inspect sshd before relying on the daemon."
  fi
}

# Build a strong algorithm list from algorithms actually supported by the
# installed OpenSSH client/server build. Unsupported legacy algorithms are
# never added as a fallback.
appsec_ssh_supported_algorithms() {
  local query="$1" candidate available
  shift
  local -a selected=()
  command -v ssh >/dev/null 2>&1 || return 1
  available="$(ssh -Q "$query" 2>/dev/null)" || return 1
  for candidate in "$@"; do
    if grep -Fxq -- "$candidate" <<< "$available"; then
      selected+=("$candidate")
    fi
  done
  ((${#selected[@]} > 0)) || return 1
  local IFS=,
  printf '%s' "${selected[*]}"
}

# Collect and validate an exact list of local account/group names. Wildcards
# and user@host patterns are intentionally not accepted in this guided editor.
appsec_ssh_collect_names() {
  local kind="$1" prompt="$2" input token
  local -a tokens=() accepted=()
  REPLY=""
  read -r -p "$prompt (space-separated; blank cancels): " input || input=""
  [[ -n "$input" ]] || return 0
  read -r -a tokens <<< "$input"
  for token in "${tokens[@]}"; do
    if [[ ! "$token" =~ ^[A-Za-z0-9_.-]+$ ]]; then
      appsec_warn "Invalid $kind name '$token'; no rule was created."
      return 1
    fi
    if [[ "$kind" == user ]]; then
      getent passwd "$token" >/dev/null 2>&1 || {
        appsec_warn "Local/NSS user '$token' was not found; no rule was created."
        return 1
      }
    else
      getent group "$token" >/dev/null 2>&1 || {
        appsec_warn "Local/NSS group '$token' was not found; no rule was created."
        return 1
      }
    fi
    accepted+=("$token")
  done
  local IFS=' '
  REPLY="${accepted[*]}"
}

# Inspect standard per-user authorized_keys locations. Permission fixes are
# offered per path; the audit never changes key contents or creates keys.
appsec_ssh_audit_authorized_keys() {
  local user uid gid home path stat_line owner mode expected_mode
  local found=0 issues=0 fixed=0
  echo
  echo "============================================================"
  echo "SSH AUTHORIZED-KEY PERMISSION AUDIT"
  echo "============================================================"
  while IFS=: read -r user uid gid home; do
    [[ -d "$home" ]] || continue
    if [[ -L "$home/.ssh" ]]; then
      appsec_warn "$user: $home/.ssh is a symbolic link; skipped for manual review."
      issues=$((issues + 1))
      continue
    fi
    if [[ -d "$home/.ssh" ]]; then
      found=1
      stat_line="$(stat -c '%u:%g|%a' -- "$home/.ssh" 2>/dev/null || true)"
      owner="${stat_line%%|*}"
      mode="${stat_line#*|}"
      if [[ "$owner" != "$uid:$gid" || ! "$mode" =~ ^[0-7]+$ ]] || (( 8#$mode & 0077 )); then
        appsec_warn "$user: $home/.ssh should be owned by $uid:$gid and have no group/other permissions (recommended 0700); found ${owner:-unknown} mode ${mode:-unknown}."
        appsec_yes_no "Correct ownership and set $home/.ssh to 0700?" N
        if [[ "$REPLY" == Y ]]; then
          if chown "$uid:$gid" "$home/.ssh" && chmod 0700 "$home/.ssh"; then
            appsec_pass "Corrected $home/.ssh ownership and permissions."
            fixed=$((fixed + 1))
          else
            appsec_fail "Could not correct $home/.ssh."
            issues=$((issues + 1))
          fi
        else
          issues=$((issues + 1))
        fi
      else
        appsec_pass "$home/.ssh ownership and permissions are restricted."
      fi
    fi

    for path in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
      [[ -e "$path" ]] || continue
      found=1
      if [[ -L "$path" || ! -f "$path" ]]; then
        appsec_warn "$user: $path is not a regular non-symlink file; skipped."
        issues=$((issues + 1))
        continue
      fi
      stat_line="$(stat -c '%u:%g|%a' -- "$path" 2>/dev/null || true)"
      owner="${stat_line%%|*}"
      mode="${stat_line#*|}"
      expected_mode=600
      if [[ "$owner" != "$uid:$gid" || ! "$mode" =~ ^[0-7]+$ ]] || (( 8#$mode & 0077 )); then
        appsec_warn "$user: $path should be owned by $uid:$gid and have no group/other permissions (recommended 0600); found ${owner:-unknown} mode ${mode:-unknown}."
        appsec_yes_no "Correct ownership and set $path to 0600?" N
        if [[ "$REPLY" == Y ]]; then
          if chown "$uid:$gid" "$path" && chmod "$expected_mode" "$path"; then
            appsec_pass "Corrected $path ownership and permissions."
            fixed=$((fixed + 1))
          else
            appsec_fail "Could not correct $path."
            issues=$((issues + 1))
          fi
        else
          issues=$((issues + 1))
        fi
      else
        appsec_pass "$path ownership and permissions are restricted."
      fi
      if command -v ssh-keygen >/dev/null 2>&1; then
        local fingerprints
        fingerprints="$(ssh-keygen -lf "$path" 2>/dev/null || true)"
        if [[ -n "$fingerprints" ]]; then
          appsec_info "Public-key fingerprint inventory for $user ($path):"
          sed 's/^/  /' <<< "$fingerprints"
        else
          appsec_warn "$path contains no parseable public keys (or uses a format ssh-keygen could not read)."
          issues=$((issues + 1))
        fi
      fi
    done
  done < <(appsec_human_users)
  if (( found == 0 )); then
    appsec_info "No standard .ssh/authorized_keys locations were found for detected human accounts."
  fi
  if (( fixed > 0 )); then
    appsec_info "Corrected ownership/permissions on $fixed SSH key path(s) after approval."
  fi
  if (( issues == 0 )); then
    appsec_pass "Authorized-key permission audit found no unresolved issues in inspected paths."
  else
    appsec_warn "Authorized-key audit found $issues unresolved item(s) requiring review."
  fi
}

# Summarize SSH authentication logs without dumping usernames/IP addresses to
# the terminal. Supports systemd journal and Debian/Ubuntu auth.log.
appsec_ssh_audit_logs() {
  local service="${1:-ssh}" logs="" source="" window="" failed accepted invalid
  if command -v journalctl >/dev/null 2>&1; then
    logs="$(journalctl -u "$service" --since '24 hours ago' --no-pager 2>/dev/null || true)"
    [[ -n "$logs" ]] && { source="journal ($service)"; window="last 24 hours"; }
  fi
  if [[ -z "$logs" && -r /var/log/auth.log ]]; then
    logs="$(grep -iE 'sshd|ssh\[' /var/log/auth.log 2>/dev/null || true)"
    [[ -n "$logs" ]] && { source="/var/log/auth.log"; window="current auth.log contents (rotation may limit the time span)"; }
  fi
  if [[ -z "$logs" ]]; then
    appsec_warn "No readable SSH authentication log entries were found; verify journald/rsyslog logging."
    return 0
  fi
  failed="$(grep -Eic 'Failed password|authentication failure|Failed publickey' <<< "$logs" || true)"
  accepted="$(grep -Eic 'Accepted (password|publickey|keyboard-interactive)' <<< "$logs" || true)"
  invalid="$(grep -Eic 'Invalid user' <<< "$logs" || true)"
  appsec_info "SSH log summary from $source ($window): accepted=$accepted, failed=$failed, invalid-user=$invalid."
}

# UFW is only changed after an explicit prompt. Other firewall managers are
# reported, not modified by this SSH function.
appsec_ssh_firewall_check() {
  local effective="$1" required="$2" status port allowed default_answer
  local -a ports=()
  if command -v ufw >/dev/null 2>&1; then
    status="$(ufw status 2>/dev/null | head -n1 || true)"
    if [[ "$status" == "Status: active" ]]; then
      mapfile -t ports < <(awk '$1 == "port" && $2 ~ /^[0-9]+$/ {print $2}' <<< "$effective" | sort -nu)
      ((${#ports[@]})) || ports=(22)
      for port in "${ports[@]}"; do
        allowed="$(ufw status 2>/dev/null | awk -v p="${port}/tcp" '($1 == p && $2 == "ALLOW") || ($1 == "OpenSSH" && p == "22/tcp" && $2 == "ALLOW") {ok=1} END {print ok+0}')"
        if [[ "$allowed" == 1 ]]; then
          appsec_pass "UFW has an inbound allow rule matching SSH TCP port $port."
          continue
        fi
        default_answer=N
        (( required )) && default_answer=Y
        appsec_warn "UFW is active but no matching inbound allow rule was detected for SSH TCP port $port."
        appsec_yes_no "Add an inbound UFW allow rule for SSH TCP port $port?" "$default_answer"
        if [[ "$REPLY" == Y ]]; then
          if ufw allow "$port/tcp" comment 'NOJE OpenSSH'; then
            appsec_pass "Added UFW inbound allow rule for SSH TCP port $port."
          else
            appsec_fail "Could not add UFW rule for SSH TCP port $port."
          fi
        else
          appsec_warn "UFW was not changed; verify that competition remote access remains possible."
        fi
      done
    else
      if systemctl is-active --quiet firewalld 2>/dev/null; then
        appsec_warn "UFW is inactive but firewalld is active. This module does not modify firewalld; verify inbound SSH access there."
      else
        appsec_info "UFW is installed but inactive; this function did not enable a firewall."
      fi
    fi
  elif systemctl is-active --quiet firewalld 2>/dev/null; then
    appsec_warn "firewalld is active. This module does not modify it; verify inbound SSH access in that firewall manager."
  else
    appsec_info "No active UFW/firewalld manager was detected; firewall rules were not changed."
  fi
}

appsec_secure_ssh() {
  appsec_require_root || return 1
  echo
  echo "============================================================"
  echo "OPENSSH SECURITY"
  echo "============================================================"

  local package=openssh-server config=/etc/ssh/sshd_config dropdir=/etc/ssh/sshd_config.d
  local service= backup_main="" backup_drop="" tmp="" policy_tmp="" manifest_tmp="" keys_tmp="" effective="" exec_start=""
  local active=0 enable_service=0 scenario_auth=0 forwarding=0 key_only=0
  local allow_users="" allow_groups="" deny_users="" deny_groups="" listen_input="" listen_addresses=""
  local cipher_list="" mac_list="" kex_list="" port_list="" value hostname_for_match=""
  local base_effective="" kbd_directive="KbdInteractiveAuthentication" kbd_effective_key="kbdinteractiveauthentication"
  local -a listen_array=() managed_keys=() candidate_files=() candidate_paths=()
  # Dynamically scoped transaction state consumed by appsec_ssh_rollback_config.
  local -a APPSEC_SSH_CONFIG_FILES=() APPSEC_SSH_CONFIG_BACKUPS=()
  local APPSEC_SSH_CONFIGS_INSTALLED=0

  if command -v sshd >/dev/null 2>&1 || appsec_is_installed_package "$package"; then
    appsec_pass "OpenSSH server is installed."
  else
    appsec_warn "OpenSSH server is not installed."
    appsec_yes_no "Install openssh-server for this round?" N
    if [[ "$REPLY" == Y ]]; then
      if ! DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::='--force-confold' install -y "$package"; then
        appsec_fail "OpenSSH installation failed."
        return 1
      fi
    else
      appsec_info "SSH installation skipped. No SSH configuration was changed."
      return 0
    fi
  fi

  if ! command -v sshd >/dev/null 2>&1; then
    appsec_fail "openssh-server is reported installed, but the sshd executable is unavailable."
    return 1
  fi
  if [[ ! -f "$config" || -L "$config" ]]; then
    appsec_fail "$config is missing or is a symbolic link; refusing to replace it."
    return 1
  fi
  install -d -o root -g root -m 0755 /run/sshd || {
    appsec_fail "Could not create the OpenSSH runtime directory /run/sshd."
    return 1
  }
  base_effective="$(sshd -T -f "$config" 2>/dev/null)" || {
    appsec_fail "The existing sshd_config cannot be parsed. Resolve its current errors before hardening."
    return 1
  }
  # OpenSSH renamed ChallengeResponseAuthentication to KbdInteractiveAuthentication.
  if grep -q '^kbdinteractiveauthentication ' <<< "$base_effective"; then
    kbd_directive="KbdInteractiveAuthentication"
    kbd_effective_key="kbdinteractiveauthentication"
  elif grep -q '^challengeresponseauthentication ' <<< "$base_effective"; then
    kbd_directive="ChallengeResponseAuthentication"
    kbd_effective_key="challengeresponseauthentication"
  else
    kbd_directive="ChallengeResponseAuthentication"
    kbd_effective_key="challengeresponseauthentication"
    appsec_warn "sshd -T did not report the modern keyboard-interactive key; using the legacy ChallengeResponseAuthentication spelling."
  fi

  if systemctl cat ssh.service >/dev/null 2>&1; then
    service=ssh
  elif systemctl cat sshd.service >/dev/null 2>&1; then
    service=sshd
  else
    appsec_warn "No SSH systemd unit was found; configuration can be validated but the daemon cannot be managed."
  fi
  if [[ -n "$service" ]]; then
    systemctl is-active --quiet "$service" && active=1
    exec_start="$(systemctl show "$service" -p ExecStart --value 2>/dev/null || true)"
    if [[ "$exec_start" =~ [[:space:]]-f[[:space:]]+([^[:space:];}]+) ]]; then
      local service_config="${BASH_REMATCH[1]}"
      if [[ "$service_config" != "$config" ]]; then
        appsec_fail "$service uses alternate SSH configuration '$service_config'; this module manages $config and will not modify the wrong instance."
        return 1
      fi
    fi
  fi

  appsec_yes_no "Is SSH required by the current competition round (enable/start it)?" N
  [[ "$REPLY" == Y ]] && enable_service=1
  appsec_yes_no "Apply scenario authentication defaults (PasswordAuthentication yes, PubkeyAuthentication yes, UsePAM yes)?" N
  [[ "$REPLY" == Y ]] && scenario_auth=1
  appsec_yes_no "Enforce public-key-only authentication? This disables password and keyboard-interactive login and may lock out users without working SSH keys." N
  [[ "$REPLY" == Y ]] && key_only=1
  if (( key_only )); then
    appsec_warn "Public-key-only authentication takes precedence over the scenario password-authentication option. Confirm that a valid key is installed for every required SSH user."
  fi
  appsec_yes_no "Disable SSH agent, TCP, and tun/tap tunnel forwarding? This can break required tunnels/port-forwarding." N
  [[ "$REPLY" == Y ]] && forwarding=1

  appsec_yes_no "Restrict SSH access to an explicit AllowUsers list? This can lock out other accounts." N
  if [[ "$REPLY" == Y ]]; then
    if appsec_ssh_collect_names user "Enter allowed SSH usernames"; then allow_users="$REPLY"; fi
  fi
  appsec_yes_no "Restrict SSH access to an explicit AllowGroups list? This combines with other access restrictions." N
  if [[ "$REPLY" == Y ]]; then
    if appsec_ssh_collect_names group "Enter allowed SSH groups"; then allow_groups="$REPLY"; fi
  fi
  appsec_yes_no "Add a DenyUsers list for specific accounts?" N
  if [[ "$REPLY" == Y ]]; then
    if appsec_ssh_collect_names user "Enter denied SSH usernames"; then deny_users="$REPLY"; fi
  fi
  appsec_yes_no "Add a DenyGroups list for specific groups?" N
  if [[ "$REPLY" == Y ]]; then
    if appsec_ssh_collect_names group "Enter denied SSH groups"; then deny_groups="$REPLY"; fi
  fi

  appsec_yes_no "Restrict SSH listening to specific local IP addresses? This can break access if a DHCP address changes." N
  if [[ "$REPLY" == Y ]]; then
    if ! command -v ip >/dev/null 2>&1; then
      appsec_warn "The ip command is unavailable; ListenAddress restriction was skipped."
    else
      appsec_info "Local IP addresses currently assigned to this host:"
      ip -o addr show | awk '{print "  " $2 " " $3 " " $4}'
      read -r -p "Enter one or more exact local IP addresses (space-separated; blank cancels): " listen_input || listen_input=""
      if [[ -n "$listen_input" ]]; then
        local local_ips token valid_list=1
        local_ips="$(ip -o addr show | awk '{print $4}' | cut -d/ -f1 | sort -u)"
        read -r -a listen_array <<< "$listen_input"
        for token in "${listen_array[@]}"; do
          if ! grep -Fxq -- "$token" <<< "$local_ips"; then
            appsec_warn "'$token' is not an exact IP address currently assigned to this host; no ListenAddress restriction was applied."
            valid_list=0
            break
          fi
        done
        if (( valid_list )) && ((${#listen_array[@]})); then
          local non_loopback=0
          for token in "${listen_array[@]}"; do
            if [[ "$token" != 127.* && "$token" != "::1" ]]; then non_loopback=1; fi
          done
          if (( non_loopback == 0 )); then
            appsec_warn "The selected addresses are loopback-only; remote SSH clients will not be able to connect."
            appsec_yes_no "Keep a loopback-only SSH listener anyway?" N
            [[ "$REPLY" == Y ]] && listen_addresses="${listen_array[*]}"
          else
            listen_addresses="${listen_array[*]}"
          fi
        fi
      fi
    fi
  fi

  cipher_list="$(appsec_ssh_supported_algorithms cipher \
    chacha20-poly1305@openssh.com aes256-gcm@openssh.com aes128-gcm@openssh.com \
    aes256-ctr aes192-ctr aes128-ctr 2>/dev/null || true)"
  mac_list="$(appsec_ssh_supported_algorithms mac \
    hmac-sha2-512-etm@openssh.com hmac-sha2-256-etm@openssh.com umac-128-etm@openssh.com 2>/dev/null || true)"
  kex_list="$(appsec_ssh_supported_algorithms kex \
    curve25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp384 ecdh-sha2-nistp256 diffie-hellman-group-exchange-sha256 2>/dev/null || true)"
  [[ -n "$cipher_list" ]] || appsec_warn "Could not determine a supported strong cipher list; Ciphers will remain at the OpenSSH package default."
  [[ -n "$mac_list" ]] || appsec_warn "Could not determine a supported strong MAC list; MACs will remain at the OpenSSH package default."
  [[ -n "$kex_list" ]] || appsec_warn "Could not determine a supported strong key-exchange list; KexAlgorithms will remain at the OpenSSH package default."

  # Build policy values that this run will actively manage.
  managed_keys=(
    PermitRootLogin PermitEmptyPasswords MaxAuthTries LoginGraceTime
    X11Forwarding PermitUserEnvironment ClientAliveInterval ClientAliveCountMax
    HostbasedAuthentication IgnoreRhosts PermitUserRC StrictModes LogLevel
    MaxStartups MaxSessions
  )
  [[ -n "$cipher_list" ]] && managed_keys+=(Ciphers)
  [[ -n "$mac_list" ]] && managed_keys+=(MACs)
  [[ -n "$kex_list" ]] && managed_keys+=(KexAlgorithms)
  if (( key_only || scenario_auth )); then
    managed_keys+=(PasswordAuthentication PubkeyAuthentication UsePAM KbdInteractiveAuthentication ChallengeResponseAuthentication)
  fi
  (( key_only )) && managed_keys+=(AuthenticationMethods)
  if (( forwarding )); then
    managed_keys+=(AllowTcpForwarding AllowAgentForwarding GatewayPorts PermitTunnel)
  fi
  [[ -n "$allow_users" ]] && managed_keys+=(AllowUsers)
  [[ -n "$allow_groups" ]] && managed_keys+=(AllowGroups)
  [[ -n "$deny_users" ]] && managed_keys+=(DenyUsers)
  [[ -n "$deny_groups" ]] && managed_keys+=(DenyGroups)
  [[ -n "$listen_addresses" ]] && managed_keys+=(ListenAddress)

  policy_tmp="$(mktemp /etc/ssh/.sshd-policy.XXXXXX)" || return 1
  keys_tmp="$(mktemp /etc/ssh/.sshd-keys.XXXXXX)" || { rm -f "$policy_tmp"; return 1; }
  manifest_tmp="$(mktemp /etc/ssh/.sshd-manifest.XXXXXX)" || { rm -f "$policy_tmp" "$keys_tmp"; return 1; }
  printf '%s\n' "${managed_keys[@]}" | sort -fu > "$keys_tmp"
  {
    cat <<'SSHBASE'
PermitRootLogin no
PermitEmptyPasswords no
MaxAuthTries 4
LoginGraceTime 60
X11Forwarding no
PermitUserEnvironment no
ClientAliveInterval 300
ClientAliveCountMax 2
HostbasedAuthentication no
IgnoreRhosts yes
PermitUserRC no
StrictModes yes
LogLevel VERBOSE
MaxStartups 10:30:60
MaxSessions 4
SSHBASE
    [[ -n "$cipher_list" ]] && printf 'Ciphers %s\n' "$cipher_list"
    [[ -n "$mac_list" ]] && printf 'MACs %s\n' "$mac_list"
    [[ -n "$kex_list" ]] && printf 'KexAlgorithms %s\n' "$kex_list"
    if (( key_only )); then
      cat <<'SSHKEYONLY'
# Key-only authentication explicitly selected by the operator.
PasswordAuthentication no
PubkeyAuthentication yes
UsePAM yes
AuthenticationMethods publickey
SSHKEYONLY
      printf '%s no\n' "$kbd_directive"
    elif (( scenario_auth )); then
      cat <<'SSHSCENARIO'
# Scenario-compatible authentication explicitly selected by the operator.
PasswordAuthentication yes
PubkeyAuthentication yes
UsePAM yes
SSHSCENARIO
      printf '%s yes\n' "$kbd_directive"
    fi
    if (( forwarding )); then
      cat <<'SSHFWD'
# Forwarding restrictions explicitly selected by the operator.
AllowTcpForwarding no
AllowAgentForwarding no
GatewayPorts no
PermitTunnel no
SSHFWD
    fi
    [[ -n "$allow_users" ]] && printf 'AllowUsers %s\n' "$allow_users"
    [[ -n "$allow_groups" ]] && printf 'AllowGroups %s\n' "$allow_groups"
    [[ -n "$deny_users" ]] && printf 'DenyUsers %s\n' "$deny_users"
    [[ -n "$deny_groups" ]] && printf 'DenyGroups %s\n' "$deny_groups"
    if [[ -n "$listen_addresses" ]]; then
      for token in "${listen_array[@]}"; do printf 'ListenAddress %s\n' "$token"; done
    fi
  } > "$policy_tmp" || { rm -f "$policy_tmp" "$keys_tmp" "$manifest_tmp"; return 1; }
  chmod 0600 "$policy_tmp" "$keys_tmp" "$manifest_tmp"

  # Discover every Include reachable from sshd_config, remove stale active or
  # commented copies of the directives we manage, and prepare same-directory
  # candidate files. No live configuration is changed by this preparation step.
  if ! python3 - "$config" "$policy_tmp" "$keys_tmp" "$manifest_tmp" <<'PY'
import glob
import os
import re
import shlex
import shutil
import stat
import sys
import tempfile

config, policy_path, keys_path, manifest_path = sys.argv[1:]
ssh_root = os.path.realpath('/etc/ssh')
begin = '# BEGIN NOJE MANAGED SSH SECURITY POLICY'
end = '# END NOJE MANAGED SSH SECURITY POLICY'

try:
    with open(keys_path, encoding='utf-8') as f:
        managed = {line.strip().lower() for line in f if line.strip()}
    with open(policy_path, encoding='utf-8') as f:
        policy = f.read().rstrip() + '\n'

    def inside_ssh_tree(path):
        real = os.path.realpath(path)
        try:
            return os.path.commonpath([ssh_root, real]) == ssh_root
        except ValueError:
            return False

    ordered = []
    seen = set()

    def discover(path):
        if not os.path.isabs(path):
            path = os.path.join('/etc/ssh', path)
        matches = sorted(glob.glob(path))
        for match in matches:
            if os.path.islink(match):
                raise RuntimeError(f'Included SSH configuration is a symbolic link; refusing unsafe normalization: {match}')
            if not os.path.isfile(match):
                continue
            if not inside_ssh_tree(match):
                raise RuntimeError(f'Include resolves outside /etc/ssh; refusing to modify an unreviewed path: {match}')
            real = os.path.realpath(match)
            if real in seen:
                continue
            st = os.stat(real, follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode):
                raise RuntimeError(f'Included SSH configuration is not a regular file: {match}')
            seen.add(real)
            ordered.append(real)
            with open(real, encoding='utf-8', errors='replace') as f:
                lines = f.readlines()
            for raw in lines:
                if raw.lstrip().startswith('#'):
                    continue
                try:
                    words = shlex.split(raw, comments=True, posix=True)
                except ValueError as exc:
                    raise RuntimeError(f'Cannot parse Include directive in {real}: {exc}')
                if words and words[0].lower() == 'include':
                    for pattern in words[1:]:
                        if not os.path.isabs(pattern):
                            pattern = os.path.join('/etc/ssh', pattern)
                        discover(pattern)

    discover(config)
    if not ordered or os.path.realpath(config) not in seen:
        raise RuntimeError('The main sshd_config was not included in the normalization set.')

    directive_re = re.compile(r'^\s*(?:#+\s*)?([A-Za-z][A-Za-z0-9]*)\s+')
    prepared = []
    removed_total = 0

    for source in ordered:
        st = os.stat(source, follow_symlinks=False)
        with open(source, encoding='utf-8', errors='replace') as f:
            original = f.readlines()
        is_main = os.path.realpath(source) == os.path.realpath(config)
        legacy_managed = any('Managed by NOJE Application Security' in line for line in original)
        keys_for_file = set(managed)
        if legacy_managed:
            # Previous releases wrote optional controls to this dedicated drop-in.
            # Clean those old NOJE-owned options even if this run leaves the
            # corresponding optional prompt disabled.
            keys_for_file.update({
                'passwordauthentication', 'pubkeyauthentication', 'usepam',
                'kbdinteractiveauthentication', 'challengeresponseauthentication',
                'authenticationmethods', 'allowtcpforwarding', 'allowagentforwarding',
                'gatewayports', 'permittunnel', 'allowusers', 'allowgroups',
                'denyusers', 'denygroups', 'listenaddress', 'ciphers', 'macs',
                'kexalgorithms',
            })

        kept = []
        inside_block = False
        saw_begin = saw_end = False
        removed = 0
        for raw in original:
            value = raw.rstrip('\r\n')
            if is_main and value == begin:
                if inside_block or saw_begin:
                    raise RuntimeError(f'duplicate managed policy start marker in {source}')
                inside_block = True
                saw_begin = True
                continue
            if is_main and value == end:
                if not inside_block:
                    raise RuntimeError(f'managed policy end marker has no start marker in {source}')
                inside_block = False
                saw_end = True
                continue
            if is_main and inside_block:
                continue

            match = directive_re.match(raw)
            if match and match.group(1).lower() in keys_for_file:
                removed += 1
                continue
            kept.append(raw)
        if inside_block:
            raise RuntimeError(f'managed policy block is incomplete in {source}')

        # Removing the only directives from a Match block can leave an empty
        # conditional section. Drop empty Match blocks, but preserve any block
        # that still contains an unrelated active directive such as Banner.
        compacted = []
        index = 0
        while index < len(kept):
            stripped = kept[index].lstrip()
            if not stripped.startswith('#') and re.match(r'(?i)^Match\s+', stripped):
                stop = index + 1
                while stop < len(kept):
                    candidate = kept[stop].lstrip()
                    if not candidate.startswith('#') and re.match(r'(?i)^Match\s+', candidate):
                        break
                    stop += 1
                block_body = kept[index + 1:stop]
                has_active_directive = any(line.strip() and not line.lstrip().startswith('#') for line in block_body)
                if has_active_directive:
                    compacted.extend(kept[index:stop])
                else:
                    removed += 1
                index = stop
                continue
            compacted.append(kept[index])
            index += 1
        kept = compacted

        if is_main:
            content = begin + '\n' + policy + end + '\n\n' + ''.join(kept)
            mode = 0o600
            uid = gid = 0
        else:
            content = ''.join(kept)
            mode = stat.S_IMODE(st.st_mode)
            uid, gid = st.st_uid, st.st_gid

        current = ''.join(original)
        if content == current:
            continue
        directory = os.path.dirname(source)
        fd, candidate = tempfile.mkstemp(prefix='.appsec-sshd-candidate-', dir=directory, text=True)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            os.chown(candidate, uid, gid)
            if not is_main:
                shutil.copystat(source, candidate, follow_symlinks=False)
                os.chown(candidate, uid, gid)
            os.chmod(candidate, mode)
        except Exception:
            try:
                os.unlink(candidate)
            except OSError:
                pass
            raise
        prepared.append((source, candidate))
        removed_total += removed
        print(f'Prepared {source}; removed {removed} stale managed directive/comment line(s).', file=sys.stderr)

    if not any(source == os.path.realpath(config) for source, _ in prepared):
        raise RuntimeError('No main sshd_config candidate was generated.')

    with open(manifest_path, 'wb') as manifest:
        for source, candidate in prepared:
            manifest.write(os.fsencode(source) + b'\0' + os.fsencode(candidate) + b'\0')
        manifest.flush()
        os.fsync(manifest.fileno())
    print(f'Prepared {len(prepared)} SSH configuration file(s); normalized {removed_total} legacy directive/comment line(s).', file=sys.stderr)
except Exception as exc:
    print(f'SSH configuration normalization preparation failed: {exc}', file=sys.stderr)
    try:
        if os.path.exists(manifest_path):
            os.unlink(manifest_path)
    except OSError:
        pass
    raise SystemExit(1)
PY
  then
    rm -f "$policy_tmp" "$keys_tmp" "$manifest_tmp"
    appsec_fail "Could not prepare normalized SSH configuration files; no live SSH configuration was changed."
    return 1
  fi
  rm -f "$policy_tmp"

  while IFS= read -r -d '' value && IFS= read -r -d '' tmp; do
    candidate_files+=("$value")
    candidate_paths+=("$tmp")
  done < "$manifest_tmp"
  rm -f "$manifest_tmp"
  if ((${#candidate_files[@]} == 0)); then
    rm -f "$keys_tmp"
    appsec_fail "No SSH configuration candidates were prepared."
    return 1
  fi

  # Back up every file that will be changed before installing any candidate.
  # appsec_backup_file uses cp -a, preserving contents and filesystem metadata.
  for value in "${candidate_files[@]}"; do
    backup_main="$(appsec_backup_file "$value")" || {
      for tmp in "${candidate_paths[@]}"; do rm -f -- "$tmp"; done
      rm -f "$keys_tmp"
      appsec_fail "Could not back up $value; no SSH configuration was changed."
      return 1
    }
    APPSEC_SSH_CONFIG_FILES+=("$value")
    APPSEC_SSH_CONFIG_BACKUPS+=("$backup_main")
    appsec_info "Pre-change SSH configuration backup: $backup_main"
  done

  # Replace candidates atomically, one file at a time. If any replacement fails,
  # restore the entire pre-change set from the backups made above.
  for ((i=0; i<${#candidate_files[@]}; i++)); do
    APPSEC_SSH_CONFIGS_INSTALLED=1
    if ! mv -f -- "${candidate_paths[$i]}" "${candidate_files[$i]}"; then
      appsec_fail "Could not install normalized SSH configuration ${candidate_files[$i]}; restoring all original files."
      appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
      for tmp in "${candidate_paths[@]}"; do rm -f -- "$tmp"; done
      return 1
    fi
  done

  if [[ "$(stat -c '%U:%G %a' "$config" 2>/dev/null || true)" != "root:root 600" ]]; then
    appsec_fail "The normalized main SSH configuration does not have root:root ownership and mode 0600; rolling back."
    appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
    return 1
  fi

  if ! sshd -t -f "$config"; then
    appsec_fail "sshd rejected the normalized configuration. Restoring every changed SSH config file."
    appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
    return 1
  fi
  effective="$(sshd -T -f "$config" 2>/dev/null)" || {
    appsec_fail "Could not read the effective SSH configuration after normalization. Restoring the original files."
    appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
    return 1
  }

  local -a required_settings=(
    'permitrootlogin no' 'permitemptypasswords no' 'maxauthtries 4'
    'logingracetime 60' 'x11forwarding no' 'permituserenvironment no'
    'clientaliveinterval 300' 'clientalivecountmax 2'
    'hostbasedauthentication no' 'ignorerhosts yes' 'permituserrc no'
    'strictmodes yes' 'loglevel verbose' 'maxstartups 10:30:60' 'maxsessions 4'
  )
  for value in "${required_settings[@]}"; do
    if ! grep -Fxiq -- "$value" <<< "$effective"; then
      appsec_fail "Effective sshd setting did not match after normalization: $value"
      appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
      return 1
    fi
  done
  [[ -z "$cipher_list" ]] || grep -Fxiq -- "ciphers $cipher_list" <<< "$effective" || {
    appsec_fail "Effective Ciphers list does not match the supported strong list."
    appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
    return 1
  }
  [[ -z "$mac_list" ]] || grep -Fxiq -- "macs $mac_list" <<< "$effective" || {
    appsec_fail "Effective MACs list does not match the supported strong list."
    appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
    return 1
  }
  [[ -z "$kex_list" ]] || grep -Fxiq -- "kexalgorithms $kex_list" <<< "$effective" || {
    appsec_fail "Effective KexAlgorithms list does not match the supported strong list."
    appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
    return 1
  }
  if (( forwarding )); then
    for value in 'allowtcpforwarding no' 'allowagentforwarding no' 'gatewayports no' 'permittunnel no'; do
      grep -Fxiq -- "$value" <<< "$effective" || {
        appsec_fail "SSH forwarding restriction was not effective: $value"
        appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
        return 1
      }
    done
  fi
  if (( key_only )); then
    for value in 'passwordauthentication no' 'pubkeyauthentication yes' "${kbd_effective_key} no" 'usepam yes' 'authenticationmethods publickey'; do
      grep -Fxiq -- "$value" <<< "$effective" || {
        appsec_fail "Key-only authentication verification failed: $value"
        appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
        return 1
      }
    done
  elif (( scenario_auth )); then
    for value in 'passwordauthentication yes' 'pubkeyauthentication yes' 'usepam yes' "${kbd_effective_key} yes"; do
      grep -Fxiq -- "$value" <<< "$effective" || {
        appsec_fail "Scenario SSH authentication setting was not effective: $value"
        appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
        return 1
      }
    done
  fi
  [[ -z "$allow_users" ]] || grep -Fxiq -- "allowusers $allow_users" <<< "$effective" || {
    appsec_fail "Effective AllowUsers does not match the requested list."
    appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
    return 1
  }
  [[ -z "$allow_groups" ]] || grep -Fxiq -- "allowgroups $allow_groups" <<< "$effective" || {
    appsec_fail "Effective AllowGroups does not match the requested list."
    appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
    return 1
  }
  [[ -z "$deny_users" ]] || grep -Fxiq -- "denyusers $deny_users" <<< "$effective" || {
    appsec_fail "Effective DenyUsers does not match the requested list."
    appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
    return 1
  }
  [[ -z "$deny_groups" ]] || grep -Fxiq -- "denygroups $deny_groups" <<< "$effective" || {
    appsec_fail "Effective DenyGroups does not match the requested list."
    appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
    return 1
  }

  hostname_for_match="$(hostname -f 2>/dev/null || hostname)"
  local root_effective
  root_effective="$(sshd -T -f "$config" -C "user=root,host=${hostname_for_match},addr=127.0.0.1,laddr=127.0.0.1,lport=22" 2>/dev/null)" || {
    appsec_fail "Could not evaluate SSH Match rules for a root connection. Restoring the original files."
    appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
    return 1
  }
  if ! grep -Fxiq 'permitrootlogin no' <<< "$root_effective"; then
    appsec_fail "Root-specific effective configuration does not deny root login. Restoring the original files."
    appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
    return 1
  fi
  appsec_pass "Root login is disabled in both global and tested root-connection configuration."

  if [[ -n "$listen_addresses" ]]; then
    local actual_listen_addresses expected_listen_addresses
    actual_listen_addresses="$(python3 - "$effective" <<'PY'
import sys
actual = set()
for raw in sys.argv[1].splitlines():
    fields = raw.split()
    if len(fields) < 2 or fields[0].lower() != 'listenaddress':
        continue
    value = fields[1]
    if value.startswith('[') and ']' in value:
        address = value[1:value.rfind(']')]
    else:
        address = value.rsplit(':', 1)[0]
    actual.add(address)
for address in sorted(actual):
    print(address)
PY
)"
    expected_listen_addresses="$(printf '%s\n' "${listen_array[@]}" | sort -u)"
    if ! diff -u <(printf '%s\n' "$expected_listen_addresses") <(printf '%s\n' "$actual_listen_addresses"); then
      appsec_fail "Effective ListenAddress entries do not match the requested local IP allowlist; rolling back."
      appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
      return 1
    fi
    appsec_pass "Effective ListenAddress values match the selected local IP addresses."
  fi

  # Confirm no stale active or commented copies of directives managed by this
  # run remain in any file reachable through sshd_config Include directives.
  if ! python3 - "$config" "$keys_tmp" <<'PY'
import glob, os, re, shlex, sys
config, keys_path = sys.argv[1:]
with open(keys_path, encoding='utf-8') as f:
    keys = {line.strip().lower() for line in f if line.strip()}
seen = set()
pattern = re.compile(r'^\s*(?:#+\s*)?([A-Za-z][A-Za-z0-9]*)\s+')
begin = '# BEGIN NOJE MANAGED SSH SECURITY POLICY'
end = '# END NOJE MANAGED SSH SECURITY POLICY'
main_real = os.path.realpath(config)
def scan(path):
    if not os.path.isabs(path): path = os.path.join('/etc/ssh', path)
    for item in sorted(glob.glob(path)):
        if os.path.islink(item) or not os.path.isfile(item):
            raise SystemExit(2)
        real = os.path.realpath(item)
        if real in seen: continue
        if os.path.commonpath(['/etc/ssh', real]) != '/etc/ssh': raise SystemExit(2)
        seen.add(real)
        inside_managed_block = False
        with open(real, encoding='utf-8', errors='replace') as f:
            for line in f:
                value = line.rstrip('\r\n')
                if real == main_real and value == begin:
                    inside_managed_block = True
                    continue
                if real == main_real and value == end:
                    inside_managed_block = False
                    continue
                if inside_managed_block:
                    continue
                m = pattern.match(line)
                if m and m.group(1).lower() in keys:
                    print(f'{real}: {line.rstrip()}', file=sys.stderr)
                    raise SystemExit(1)
                if line.lstrip().startswith('#'): continue
                try: words = shlex.split(line, comments=True)
                except ValueError: continue
                if words and words[0].lower() == 'include':
                    for nested in words[1:]: scan(nested)
        if inside_managed_block:
            raise SystemExit(2)
scan(config)
PY
  then
    rm -f "$keys_tmp"
    appsec_fail "A stale managed SSH directive remains in an included configuration file; restoring the original files."
    appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
    return 1
  fi
  rm -f "$keys_tmp"

  appsec_pass "SSH configuration normalized: conflicting managed directives removed from the main file and all reachable /etc/ssh includes."
  appsec_pass "SSH syntax and effective policy verified with sshd -t, sshd -T, and a root-specific Match evaluation."

  if (( enable_service )); then
    [[ -n "$service" ]] || {
      appsec_fail "SSH is required, but no ssh.service/sshd.service unit exists."
      appsec_ssh_rollback_config "$config" "$dropin" "" "" ""
      return 1
    }
    systemctl unmask "$service" >/dev/null 2>&1 || true
    if ! systemctl enable "$service"; then
      appsec_fail "Could not enable $service."
      appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
      return 1
    fi
    if ! systemctl is-active --quiet "$service"; then
      if ! systemctl start "$service"; then
        appsec_fail "Could not start $service."
        appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
        return 1
      fi
    elif ! systemctl reload "$service"; then
      appsec_fail "SSH reload failed; restoring the previous configuration."
      appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
      return 1
    fi
    if ! systemctl is-active --quiet "$service" || ! systemctl is-enabled --quiet "$service"; then
      appsec_fail "SSH service did not reach active+enabled state; restoring its previous configuration."
      appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
      return 1
    fi
    appsec_pass "SSH service is active and enabled as requested."
  elif (( active )); then
    if ! systemctl reload "$service"; then
      appsec_fail "SSH config validated but the active service reload failed; restoring the previous configuration."
      appsec_ssh_rollback_config "$config" "$dropin" "" "" "$service"
      return 1
    fi
    appsec_pass "Existing SSH service reloaded; enablement state was not changed."
  else
    appsec_info "SSH service state was left unchanged (not required/selected). Configuration was validated."
  fi

  port_list="$(awk '$1 == "port" {print $2}' <<< "$effective" | sort -nu | paste -sd' ' -)"
  appsec_info "Effective SSH listening port(s): ${port_list:-22 (default)}"
  appsec_info "Effective ListenAddress entries:"
  grep -i '^listenaddress ' <<< "$effective" | sed 's/^/  /' || true
  if command -v ss >/dev/null 2>&1; then
    local socket_report
    socket_report="$(ss -ltnp 2>/dev/null | grep -E 'sshd|:22[[:space:]]|:[0-9]+[[:space:]]' || true)"
    if [[ -n "$socket_report" ]]; then
      appsec_info "Current TCP listening sockets (review sshd lines to confirm actual bind addresses):"
      grep -E 'sshd|:22[[:space:]]' <<< "$socket_report" | sed 's/^/  /' || true
    else
      appsec_warn "No sshd TCP listening socket was identified; verify service status and actual bind addresses."
    fi
  fi
  appsec_ssh_firewall_check "$effective" "$enable_service"

  if (( key_only )); then
    local key_count=0 user uid gid home
    while IFS=: read -r user uid gid home; do
      [[ -f "$home/.ssh/authorized_keys" || -f "$home/.ssh/authorized_keys2" ]] && key_count=$((key_count + 1))
    done < <(appsec_human_users)
    if (( key_count == 0 )); then
      appsec_warn "Key-only authentication is enabled, but no standard authorized_keys file was found for detected human users. Confirm access through an existing valid key before closing this console session."
    else
      appsec_info "Found standard authorized_keys files for $key_count detected account(s); this does not prove clients possess matching private keys."
    fi
  fi
  appsec_ssh_audit_authorized_keys
  appsec_ssh_audit_logs "${service:-ssh}"

  appsec_info "Managed directives are written directly into $config. Conflicting active and commented copies of managed directives are removed from included SSH configuration files."
  appsec_info "Always-applied controls: root/empty-password restrictions, login-attempt and grace-time limits, X11/user-environment restrictions, keepalive settings, host-based authentication restrictions, strict file modes, verbose logging, connection-rate limits, session limits, and supported strong cryptographic algorithm lists."
  appsec_info "Password/public-key/PAM settings were changed only when scenario authentication or key-only mode was selected."
  appsec_info "Allow/Deny user/group lists, ListenAddress restrictions, forwarding restrictions, authorized-key permission fixes, and UFW rules were only applied following their prompts."
}

# ---------------------------------------------------------------------------
# D. Samba: share inventory + configuration hardening
# ---------------------------------------------------------------------------
# Print extended ACL entries when getfacl is available. POSIX ACLs can grant
# access that is not obvious from the three ordinary mode-bit classes.
appsec_samba_print_acl () {
  local path="$1" label="$2" acl named_acl
  command -v getfacl >/dev/null 2>&1 || {
    appsec_info "getfacl is unavailable; extended ACLs were not inspected for $label."
    return 0
  }
  acl="$(getfacl -cp -- "$path" 2>/dev/null || true)"
  [[ -n "$acl" ]] || return 0
  named_acl="$(printf '%s\n' "$acl" | awk '/^(user|group):[^:]+:/ || /^default:/ {print}')"
  if [[ -n "$named_acl" ]]; then
    appsec_warn "$label has named/default ACL entries in addition to its ordinary mode bits:"
    printf '%s\n' "$named_acl" | sed 's/^/    /'
  else
    appsec_info "$label has no named-user, named-group, or default ACL entries."
  fi
}

# Read-only report of smb.conf metadata. The competition-tested baseline is
# exact root:root ownership and mode 0600 (only root may read or write it).
appsec_samba_report_config_permissions () {
  local config="${1:-/etc/samba/smb.conf}" stat_line owner group mode symbolic mode_value
  echo
  echo "--- Samba configuration file permissions ---"
  if [[ ! -e "$config" && ! -L "$config" ]]; then
    appsec_warn "Samba configuration file is missing: $config"
    return 0
  fi
  if [[ -L "$config" ]]; then
    appsec_warn "$config is a symbolic link ($(readlink -- "$config" 2>/dev/null || echo unknown target)); resolve it manually before changing its ownership or permissions."
    return 0
  fi
  stat_line="$(stat -c '%U|%G|%a|%A' -- "$config" 2>/dev/null)" || {
    appsec_warn "Could not inspect ownership/permissions for $config."
    return 0
  }
  IFS='|' read -r owner group mode symbolic <<< "$stat_line"
  printf '  %s | owner: %s:%s | mode: %s (%s)\n' "$config" "$owner" "$group" "$mode" "$symbolic"
  mode_value=$((8#$mode))
  if [[ "$owner" != root || "$group" != root || "$mode_value" -ne 0600 ]]; then
    appsec_warn "smb.conf does not meet the required root:root 0600 baseline."
    if (( mode_value & 0002 )); then
      appsec_warn "CRITICAL: smb.conf is world-writable. Any local user may be able to alter Samba's security configuration."
    elif (( mode_value & 0020 )); then
      appsec_warn "CRITICAL: smb.conf is group-writable. A member of its owning group may be able to alter Samba's security configuration."
    fi
    (( mode_value & 0111 )) && appsec_warn "smb.conf has execute permission bits; a configuration file should not be executable."
    [[ "$owner" == root ]] || appsec_warn "smb.conf is owned by '$owner', not root."
    [[ "$group" == root ]] || appsec_warn "smb.conf belongs to group '$group', not root."
    appsec_warn "Required baseline for this competition profile: root:root 0600 (read/write by root only)."
  else
    appsec_pass "smb.conf matches the required root:root 0600 baseline (read/write by root only)."
  fi
  appsec_samba_print_acl "$config" "smb.conf"
}

# Samba has four independent effective creation-permission controls.
# "create mode" aliases "create mask"; "directory mode" aliases
# "directory mask". testparm normalizes those aliases to canonical names.
appsec_samba_mode_parameters=(
  "create mask"
  "directory mask"
  "force create mode"
  "force directory mode"
)

# Retrieve an effective octal value, including inherited/default values.
# testparm -v is necessary because ordinary -s output omits defaulted options.
appsec_samba_effective_mode () {
  local config="$1" section="$2" parameter="$3" output value
  output="$(testparm -s -v --section-name="$section" --parameter-name="$parameter" "$config" 2>/dev/null)" || return 1
  value="$(printf '%s\n' "$output" | tail -n 1 | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  if [[ "$value" == *=* ]]; then value="${value##*=}"; fi
  value="$(printf '%s' "$value" | tr -d '[:space:]' | tr -d "'\"")"
  [[ "$value" =~ ^[0-7]{1,4}$ ]] || return 1
  printf -v value '%04o' "$((8#$value))"
  printf '%s\n' "$value"
}

appsec_samba_mode_has_world_write () {
  local value="${1//[[:space:]]/}" numeric
  [[ "$value" =~ ^[0-7]{1,4}$ ]] || return 2
  numeric=$((8#$value))
  (( numeric & 0002 ))
}

# Check whether a permission directive is explicitly present in this section
# of the file being edited. This avoids repeatedly asking about every share
# that merely inherits an unsafe global value.
appsec_samba_mode_is_explicit () {
  local config="$1" section="$2" parameter="$3"
  python3 - "$config" "$section" "$parameter" <<'PY'
import re, sys
path, target_section, parameter = sys.argv[1:]
aliases = {
    "create mask": {"create mask", "create mode"},
    "directory mask": {"directory mask", "directory mode"},
    "force create mode": {"force create mode"},
    "force directory mode": {"force directory mode"},
}
accepted = aliases.get(parameter.lower())
if accepted is None:
    raise SystemExit(2)
section = ""
found = False
header = re.compile(r"^\s*\[([^]]+)\]")
try:
    with open(path, encoding="utf-8", errors="replace") as stream:
        for raw in stream:
            match = header.match(raw)
            if match:
                section = match.group(1).strip().lower()
                continue
            stripped = raw.lstrip()
            if section != target_section.lower() or stripped.startswith(("#", ";")) or "=" not in raw:
                continue
            key = raw.split("=", 1)[0].strip().lower()
            if key in accepted:
                found = True
                break
except OSError:
    raise SystemExit(2)
raise SystemExit(0 if found else 1)
PY
}

# Replace aliases/duplicates for one directive in one section, appending the
# canonical value at the section's end. This edits a temporary candidate, not
# the live smb.conf, until all checks have passed.
appsec_samba_set_effective_mode () {
  local config="$1" section="$2" parameter="$3" value="$4"
  python3 - "$config" "$section" "$parameter" "$value" <<'PY'
import os, re, sys, tempfile
path, target_section, parameter, value = sys.argv[1:]
target_section = target_section.lower()
aliases = {
    "create mask": {"create mask", "create mode"},
    "directory mask": {"directory mask", "directory mode"},
    "force create mode": {"force create mode"},
    "force directory mode": {"force directory mode"},
}
accepted = aliases.get(parameter.lower())
if accepted is None:
    raise SystemExit("Unsupported Samba permission parameter")
header = re.compile(r"^\s*\[([^]]+)\]")
try:
    if os.path.islink(path):
        raise OSError("refusing to edit a symbolic-link configuration")
    st = os.stat(path, follow_symlinks=False)
    with open(path, encoding="utf-8", errors="replace") as stream:
        lines = stream.readlines()
except OSError as exc:
    print(f"Could not read candidate smb.conf: {exc}", file=sys.stderr)
    raise SystemExit(1)

out = []
section = ""
section_found = False
body = []

def flush_section(section_name, section_body):
    if section_name != target_section:
        return section_body, False
    filtered = []
    for raw in section_body:
        stripped = raw.lstrip()
        if stripped.startswith(("#", ";")) or "=" not in raw:
            filtered.append(raw)
            continue
        key = raw.split("=", 1)[0].strip().lower()
        if key in accepted:
            continue
        filtered.append(raw)
    if filtered and not filtered[-1].endswith("\n"):
        filtered[-1] += "\n"
    filtered.append(f"    {parameter} = {value}\n")
    return filtered, True

for raw in lines:
    match = header.match(raw)
    if match:
        processed, found = flush_section(section, body)
        out.extend(processed)
        section_found = section_found or found
        out.append(raw)
        section = match.group(1).strip().lower()
        body = []
        continue
    body.append(raw)
processed, found = flush_section(section, body)
out.extend(processed)
section_found = section_found or found

if not section_found:
    if target_section != "global":
        print(f"Section [{target_section}] was not found in candidate smb.conf", file=sys.stderr)
        raise SystemExit(1)
    if out and out[-1].strip():
        out.append("\n")
    out.extend(["[global]\n", f"    {parameter} = {value}\n"])

directory = os.path.dirname(os.path.abspath(path))
fd, temp_path = tempfile.mkstemp(prefix=".smb-mode-", dir=directory, text=True)
try:
    os.fchown(fd, st.st_uid, st.st_gid)
    os.fchmod(fd, st.st_mode & 0o7777)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.writelines(out)
    os.replace(temp_path, path)
except Exception as exc:
    try:
        os.close(fd)
    except OSError:
        pass
    try:
        os.unlink(temp_path)
    except OSError:
        pass
    print(f"Could not update candidate smb.conf: {exc}", file=sys.stderr)
    raise SystemExit(1)
PY
}

appsec_samba_report_creation_modes () {
  local config="${1:-/etc/samba/smb.conf}" test_output section parameter value
  local -a sections=()
  echo
  echo "--- Effective Samba file/directory creation masks and modes ---"
  if ! test_output="$(testparm -s "$config" 2>/dev/null)"; then
    appsec_warn "Could not enumerate Samba sections for creation-permission auditing."
    return 1
  fi
  mapfile -t sections < <(printf '%s\n' "$test_output" | awk '
    /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
      n=$0; gsub(/^[[:space:]]*\[/, "", n); gsub(/\][[:space:]]*$/, "", n); print n
    }
  ')
  appsec_info "The names 'create mode' and 'directory mode' are aliases; testparm reports their canonical mask names."
  for section in "${sections[@]}"; do
    printf '\n  [%s]\n' "$section"
    for parameter in "${appsec_samba_mode_parameters[@]}"; do
      if ! value="$(appsec_samba_effective_mode "$config" "$section" "$parameter")"; then
        appsec_warn "Could not read effective '$parameter' for [$section]."
        continue
      fi
      if appsec_samba_mode_has_world_write "$value"; then
        appsec_warn "WORLD-WRITE BIT SET: $parameter = $value in [$section]."
      else
        appsec_pass "$parameter = $value (no world-write bit)."
      fi
    done
  done
}

# Prompt for any effective mask/force-mode carrying the world-write bit.
# Changes are made to the candidate smb.conf supplied by the caller; the live
# file is replaced only after the existing syntax and policy checks pass.
appsec_samba_prompt_creation_modes () {
  local config="$1" test_output section parameter value global_value requested numeric
  local suggested verify_value changes=0 failures=0
  local -a sections=()
  test_output="$(testparm -s "$config" 2>/dev/null)" || {
    appsec_fail "Could not enumerate Samba sections for creation-mode remediation."
    return 1
  }
  mapfile -t sections < <(printf '%s\n' "$test_output" | awk '
    /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
      n=$0; gsub(/^[[:space:]]*\[/, "", n); gsub(/\][[:space:]]*$/, "", n); print n
    }
  ')
  if (( ${#sections[@]} == 0 )); then
    appsec_info "No Samba sections were found for creation-mode remediation."
    return 0
  fi

  echo
  echo "============================================================"
  echo "SAMBA FILE/DIRECTORY CREATION-PERMISSION AUDIT"
  echo "============================================================"
  appsec_info "Checking effective create mask, directory mask, force create mode, and force directory mode in [global] and every share."
  appsec_info "create mode aliases create mask; directory mode aliases directory mask."

  # Process global first so inherited share settings are evaluated after any
  # accepted global correction.
  for section in "${sections[@]}"; do
    [[ "${section,,}" == global ]] || continue
    for parameter in "${appsec_samba_mode_parameters[@]}"; do
      if ! value="$(appsec_samba_effective_mode "$config" "$section" "$parameter")"; then
        appsec_warn "Could not read effective '$parameter' in [$section]; skipped."
        failures=1
        continue
      fi
      if ! appsec_samba_mode_has_world_write "$value"; then
        continue
      fi
      appsec_warn "[$section] $parameter = $value permits world-write permissions."
      case "$parameter" in
        "create mask") suggested=0664 ;;
        "directory mask") suggested=0775 ;;
        "force create mode"|"force directory mode") suggested=0000 ;;
      esac
      appsec_yes_no "Correct [$section] $parameter now?" N
      [[ "$REPLY" == Y ]] || {
        appsec_warn "[$section] $parameter was left at $value by request."
        continue
      }
      requested=""
      while true; do
        if ! read -r -p "Enter replacement octal value for [$section] $parameter [recommended $suggested; blank cancels]: " requested; then requested=""; fi
        if [[ -z "$requested" ]]; then
          appsec_info "No replacement entered; [$section] $parameter was left unchanged."
          break
        fi
        if [[ ! "$requested" =~ ^[0-7]{3,4}$ ]]; then
          appsec_warn "Enter three or four octal digits (for example 0664 or 0775)."
          continue
        fi
        numeric=$((8#$requested))
        printf -v requested '%04o' "$numeric"
        if (( numeric & 0002 )); then
          appsec_warn "The replacement $requested still includes the world-write bit (0002). Choose a value without that bit."
          continue
        fi
        break
      done
      [[ -n "$requested" ]] || continue
      if ! appsec_samba_set_effective_mode "$config" "$section" "$parameter" "$requested"; then
        appsec_fail "Could not update [$section] $parameter in the candidate configuration."
        failures=1
        continue
      fi
      if ! verify_value="$(appsec_samba_effective_mode "$config" "$section" "$parameter")" || [[ "$verify_value" != "$requested" ]]; then
        appsec_fail "[$section] $parameter verification failed (wanted $requested, got ${verify_value:-unavailable})."
        failures=1
      else
        appsec_pass "[$section] $parameter changed from $value to $verify_value."
        changes=$((changes + 1))
      fi
    done
  done

  # Now check share-specific settings. Inherited global problems are reported
  # once rather than prompting separately for every share that inherits them.
  for section in "${sections[@]}"; do
    [[ "${section,,}" == global ]] && continue
    for parameter in "${appsec_samba_mode_parameters[@]}"; do
      if ! value="$(appsec_samba_effective_mode "$config" "$section" "$parameter")"; then
        appsec_warn "Could not read effective '$parameter' in [$section]; skipped."
        failures=1
        continue
      fi
      if ! appsec_samba_mode_has_world_write "$value"; then
        continue
      fi
      if ! global_value="$(appsec_samba_effective_mode "$config" global "$parameter")"; then
        global_value=""
      fi
      if [[ "$value" == "$global_value" ]] && ! appsec_samba_mode_is_explicit "$config" "$section" "$parameter"; then
        appsec_warn "[$section] inherits world-writable $parameter = $value from [global]; correct the global setting rather than adding a redundant share override."
        continue
      fi

      appsec_warn "[$section] $parameter = $value permits world-write permissions."
      case "$parameter" in
        "create mask") suggested=0664 ;;
        "directory mask") suggested=0775 ;;
        "force create mode"|"force directory mode") suggested=0000 ;;
      esac
      appsec_yes_no "Correct [$section] $parameter now?" N
      [[ "$REPLY" == Y ]] || {
        appsec_warn "[$section] $parameter was left at $value by request."
        continue
      }
      requested=""
      while true; do
        if ! read -r -p "Enter replacement octal value for [$section] $parameter [recommended $suggested; blank cancels]: " requested; then requested=""; fi
        if [[ -z "$requested" ]]; then
          appsec_info "No replacement entered; [$section] $parameter was left unchanged."
          break
        fi
        if [[ ! "$requested" =~ ^[0-7]{3,4}$ ]]; then
          appsec_warn "Enter three or four octal digits (for example 0664 or 0775)."
          continue
        fi
        numeric=$((8#$requested))
        printf -v requested '%04o' "$numeric"
        if (( numeric & 0002 )); then
          appsec_warn "The replacement $requested still includes the world-write bit (0002). Choose a value without that bit."
          continue
        fi
        break
      done
      [[ -n "$requested" ]] || continue
      if ! appsec_samba_set_effective_mode "$config" "$section" "$parameter" "$requested"; then
        appsec_fail "Could not update [$section] $parameter in the candidate configuration."
        failures=1
        continue
      fi
      if ! verify_value="$(appsec_samba_effective_mode "$config" "$section" "$parameter")" || [[ "$verify_value" != "$requested" ]]; then
        appsec_fail "[$section] $parameter verification failed (wanted $requested, got ${verify_value:-unavailable})."
        failures=1
      else
        appsec_pass "[$section] $parameter changed from $value to $verify_value."
        changes=$((changes + 1))
      fi
    done
  done

  if (( changes )); then
    appsec_info "Updated $changes Samba creation-permission setting(s) in the candidate configuration."
  else
    appsec_info "No Samba creation-permission settings were changed."
  fi
  (( failures == 0 ))
}

appsec_samba_list_shares () {
  local config="${1:-/etc/samba/smb.conf}"
  echo
  echo "============================================================"
  echo "SAMBA SHARE INVENTORY / PERMISSION AUDIT"
  echo "============================================================"
  if ! command -v testparm >/dev/null 2>&1 || [[ ! -f "$config" ]]; then
    appsec_warn "Samba/testparm configuration not found."
    return 1
  fi
  appsec_samba_report_config_permissions "$config"
  appsec_samba_report_creation_modes "$config" || appsec_warn "Samba creation-permission audit was incomplete."

  local test_output
  if ! test_output="$(testparm -s "$config" 2>/dev/null)"; then
    appsec_fail "testparm could not parse $config."
    return 1
  fi
  printf '%s\n' "$test_output" | awk '
    /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
      name=$0; gsub(/^[[:space:]]*\[/,"",name); gsub(/\][[:space:]]*$/,"",name)
      if (tolower(name)!="global") print name
    }
  ' | while IFS= read -r share; do
    [[ -n "$share" ]] || continue
    printf '\n[%s]\n' "$share"
    local section_details share_path stat_line owner group mode symbolic mode_value
    section_details="$(testparm -s --section-name="$share" "$config" 2>/dev/null || true)"
    printf '%s\n' "$section_details" | awk -F= '
      /^[[:space:]]*(path|guest ok|public|read only|wide links|follow symlinks|valid users|write list|hosts allow|hosts deny|browseable|available)[[:space:]]*=/ {
        key=$1; val=$2; gsub(/^[[:space:]]+|[[:space:]]+$/, "", key); gsub(/^[[:space:]]+|[[:space:]]+$/, "", val); print "  " key " = " val
      }
    '
    share_path="$(awk -F= 'tolower($1) ~ /^[[:space:]]*path[[:space:]]*$/ {sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); print $2; exit}' <<< "$section_details")"
    if [[ -n "$share_path" && "$share_path" != *%* && -d "$share_path" ]]; then
      if [[ -L "$share_path" ]]; then
        appsec_warn "Share path is a symbolic link: $share_path -> $(readlink -f -- "$share_path" 2>/dev/null || echo unknown target). The hardening prompt will not chmod through symlinks."
      fi
      stat_line="$(stat -Lc '%U|%G|%a|%A' -- "$share_path" 2>/dev/null)" || stat_line=""
      if [[ -n "$stat_line" ]]; then
        IFS='|' read -r owner group mode symbolic <<< "$stat_line"
        printf '  filesystem path: %s | owner: %s:%s | mode: %s (%s)\n' "$share_path" "$owner" "$group" "$mode" "$symbolic"
        mode_value=$((8#$mode))
        if (( mode_value & 0002 )); then
          if (( mode_value & 01000 )); then
            appsec_warn "Share path is world-writable but has the sticky bit set ($mode); this is common for spool directories, but still permits broad directory access."
          else
            appsec_warn "CRITICAL: Share path is world-writable without the sticky bit ($mode): $share_path"
          fi
        elif (( mode_value & 0020 )); then
          appsec_info "Share path is group-writable ($mode); verify that group '$group' matches the intended Samba users."
        else
          appsec_pass "Share root has no group/world write bits."
        fi
        appsec_samba_print_acl "$share_path" "Share [$share] path"
      else
        appsec_warn "Could not inspect filesystem permissions for share path: $share_path"
      fi
    elif [[ -n "$share_path" && "$share_path" != *%* ]]; then
      appsec_warn "Configured share path is not currently present: $share_path"
    elif [[ -n "$share_path" ]]; then
      appsec_info "Share path contains Samba variables and is resolved per connection: $share_path"
    fi
  done
  echo
  if command -v smbclient >/dev/null 2>&1; then
    appsec_info "Runtime share enumeration (anonymous, may be denied by policy):"
    smbclient -L localhost -N 2>&1 | sed -n '1,45p' || true
  fi
}

# In the hardening workflow, ask before changing smb.conf metadata. This
# profile uses the competition-verified root:root 0600 requirement, not 0644.
appsec_samba_harden_config_permissions () {
  local config="${1:-/etc/samba/smb.conf}" stat_line owner group mode symbolic mode_value backup verify_line verify_owner verify_group verify_mode
  APPSEC_SAMBA_CONFIG_0600_APPROVED=0
  [[ -f "$config" ]] || return 1
  if [[ -L "$config" ]]; then
    appsec_warn "Refusing to change permissions through a symbolic-link smb.conf. Resolve the link manually first."
    return 1
  fi
  stat_line="$(stat -c '%U|%G|%a|%A' -- "$config" 2>/dev/null)" || return 1
  IFS='|' read -r owner group mode symbolic <<< "$stat_line"
  mode_value=$((8#$mode))
  if [[ "$owner" == root && "$group" == root ]] && (( mode_value == 0600 )); then
    APPSEC_SAMBA_CONFIG_0600_APPROVED=1
    appsec_pass "smb.conf already matches root:root 0600."
    return 0
  fi

  appsec_warn "smb.conf currently has owner/group/mode $owner:$group $mode ($symbolic); required baseline is root:root 0600."
  appsec_yes_no "Secure smb.conf as root:root 0600 (read/write by root only)?" Y
  if [[ "$REPLY" != Y ]]; then
    appsec_warn "smb.conf metadata was left unchanged by request. The candidate configuration will preserve its current owner/group/mode and will remain outside the 0600 baseline."
    return 0
  fi

  backup="$(appsec_backup_file "$config")" || {
    appsec_fail "Could not back up smb.conf before changing its metadata. No change was made."
    return 1
  }
  if ! chown root:root -- "$config" || ! chmod 0600 -- "$config"; then
    appsec_fail "Could not secure smb.conf metadata; attempting to restore its backup."
    [[ -n "$backup" ]] && cp -a -- "$backup" "$config"
    return 1
  fi

  verify_line="$(stat -c '%U|%G|%a' -- "$config" 2>/dev/null)" || verify_line=""
  IFS='|' read -r verify_owner verify_group verify_mode <<< "$verify_line"
  if [[ "$verify_owner" != root || "$verify_group" != root || "$verify_mode" != 600 ]]; then
    appsec_fail "smb.conf metadata verification failed (found ${verify_owner:-?}:${verify_group:-?} ${verify_mode:-?}; expected root:root 600). Restoring backup."
    [[ -n "$backup" ]] && cp -a -- "$backup" "$config"
    return 1
  fi

  APPSEC_SAMBA_CONFIG_0600_APPROVED=1
  appsec_pass "smb.conf ownership and permissions set and verified as root:root 0600."
  [[ -n "$backup" ]] && appsec_info "Original smb.conf metadata/content backup: $backup"
  return 0
}

# Save the current share-root ACL/ownership/mode before applying a chmod.
# getfacl output is directly usable with `setfacl --restore` when available.
appsec_samba_backup_share_permissions () {
  local path="$1" backup backup_dir=/var/backups/samba-permissions
  install -d -o root -g root -m 0700 "$backup_dir" || return 1
  backup="$(mktemp "$backup_dir/share-root.XXXXXX")" || return 1
  if command -v getfacl >/dev/null 2>&1; then
    if ! getfacl -p -- "$path" > "$backup" 2>/dev/null; then
      rm -f -- "$backup"
      return 1
    fi
  else
    {
      printf '# getfacl was unavailable; this file records the share-root metadata for manual restoration.\n'
      stat -c 'path=%n owner_uid=%u group_gid=%g mode=%a symbolic=%A' -- "$path"
    } > "$backup" || { rm -f -- "$backup"; return 1; }
  fi
  chmod 0600 -- "$backup" || { rm -f -- "$backup"; return 1; }
  printf '%s\n' "$backup"
}

# Ask for an operator-selected octal mode on each clearly world-writable share
# directory. Only the share root is changed; contents are never chmod -R'd.
appsec_samba_prompt_share_permissions () {
  local config=/etc/samba/smb.conf test_output share section_details share_path
  local stat_line owner group mode symbolic mode_value requested metadata_backup failures=0
  test_output="$(testparm -s "$config" 2>/dev/null)" || {
    appsec_warn "Could not enumerate shares for filesystem-permission review."
    return 1
  }
  while IFS= read -r share <&3; do
    [[ -n "$share" ]] || continue
    section_details="$(testparm -s --section-name="$share" "$config" 2>/dev/null || true)"
    share_path="$(awk -F= 'tolower($1) ~ /^[[:space:]]*path[[:space:]]*$/ {sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); print $2; exit}' <<< "$section_details")"
    [[ -n "$share_path" && "$share_path" != *%* ]] || continue
    [[ -d "$share_path" ]] || continue
    if [[ -L "$share_path" ]]; then
      appsec_warn "Skipping [$share]: its share path is a symbolic link ($share_path). Review the target manually."
      continue
    fi
    stat_line="$(stat -c '%U|%G|%a|%A' -- "$share_path" 2>/dev/null)" || continue
    IFS='|' read -r owner group mode symbolic <<< "$stat_line"
    mode_value=$((8#$mode))

    if (( (mode_value & 0002) == 0 )); then
      continue
    fi
    if (( mode_value & 01000 )); then
      appsec_info "[$share] is world-writable but sticky-bit protected ($mode); leaving this common spool-style configuration alone."
      continue
    fi

    appsec_warn "[$share] has unsafe world-writable filesystem permissions: $share_path (owner/group $owner:$group, mode $mode / $symbolic)."
    appsec_yes_no "This share has insecure permissions. Change its directory mode?" N
    [[ "$REPLY" == Y ]] || {
      appsec_info "Filesystem permissions for [$share] were left unchanged."
      continue
    }

    requested=""
    if ! read -r -p "Enter the new octal mode for [$share] (3-4 digits, e.g. 2770; blank skips): " requested; then requested=""; fi
    if [[ -z "$requested" ]]; then
      appsec_info "No new mode entered; [$share] was left unchanged."
      continue
    fi
    if [[ ! "$requested" =~ ^[0-7]{3,4}$ ]]; then
      appsec_warn "Invalid octal mode '$requested'; expected three or four octal digits. [$share] was not changed."
      continue
    fi
    appsec_samba_print_acl "$share_path" "Share [$share] path"
    appsec_yes_no "Apply chmod $requested to $share_path only (not recursively)? Existing ACL masks may be affected." N
    if [[ "$REPLY" != Y ]]; then
      appsec_info "Permission change for [$share] cancelled."
      continue
    fi
    metadata_backup="$(appsec_samba_backup_share_permissions "$share_path")" || {
      appsec_fail "Could not back up [$share] ownership/permissions/ACL; no permission change was made."
      failures=1
      continue
    }
    appsec_info "Share-root permission backup saved to $metadata_backup"
    if command -v getfacl >/dev/null 2>&1; then
      appsec_info "When needed, restore this ACL/ownership snapshot with: setfacl --restore='$metadata_backup'"
    else
      appsec_info "getfacl/setfacl are unavailable; the backup records the original numeric owner/group and mode for manual restoration."
    fi
    if chmod -- "$requested" "$share_path"; then
      stat_line="$(stat -c '%U|%G|%a|%A' -- "$share_path" 2>/dev/null)" || stat_line=""
      if [[ -n "$stat_line" ]]; then
        IFS='|' read -r owner group mode symbolic <<< "$stat_line"
        appsec_pass "[$share] directory mode is now $mode ($symbolic), owner/group remains $owner:$group. Backup: $metadata_backup"
      else
        appsec_warn "chmod completed for [$share], but the new mode could not be read back."
      fi
    else
      appsec_fail "Could not change permissions on [$share] path $share_path."
      failures=1
    fi
  done 3< <(printf '%s\n' "$test_output" | awk '
    /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
      n=$0
      gsub(/^[[:space:]]*\[/, "", n)
      gsub(/\][[:space:]]*$/, "", n)
      if (tolower(n) != "global") print n
    }
  ')
  (( failures == 0 ))
}

appsec_samba_rewrite_config () {
  local source="$1" destination="$2" disable_guest="$3"
  # Buffer each section and append managed settings at its END. This avoids
  # existing duplicate directives later in the section overriding our policy.
  awk -v disable_guest="$disable_guest" '
    function trim(s) {
      sub(/^[[:space:]]+/, "", s)
      sub(/[[:space:]]+$/, "", s)
      return s
    }
    function emit_global() {
      print "   # NOJE Application Security baseline"
      print "   server min protocol = SMB2_10"
      print "   server signing = mandatory"
      print "   ntlm auth = ntlmv2-only"
      print "   lanman auth = no"
      print "   wide links = no"
      print "   allow insecure wide links = no"
      if (disable_guest == 1) {
        print "   map to guest = Never"
        print "   restrict anonymous = 2"
        print "   usershare allow guests = no"
      }
    }
    function emit_share() {
      if (disable_guest == 1) {
        print "   # Guest access disabled by NOJE Application Security"
        print "   guest ok = no"
        print "   public = no"
        print "   wide links = no"
      }
    }
    function emit_body_line(raw, clean, key) {
      if (raw ~ /^[[:space:]]*[#;][[:space:]]*NOJE Application Security baseline[[:space:]]*$/ ||
          raw ~ /^[[:space:]]*[#;][[:space:]]*Guest access disabled by NOJE Application Security[[:space:]]*$/) return
      clean = raw
      sub(/[;#].*$/, "", clean)
      if (clean ~ /^[[:space:]]*[^=]+=/) {
        key = tolower(trim(clean))
        sub(/[[:space:]]*=.*/, "", key)
        if (section_name == "global") {
          if (key == "server min protocol" || key == "server signing" ||
              key == "ntlm auth" || key == "lanman auth" ||
              key == "wide links" || key == "allow insecure wide links") return
          if (disable_guest == 1 &&
              (key == "map to guest" || key == "restrict anonymous" ||
               key == "usershare allow guests")) return
        } else if (section_name != "") {
          if (key == "wide links") return
          if (disable_guest == 1 && (key == "guest ok" || key == "public")) return
        }
      }
      print raw
    }
    function flush_section(i) {
      for (i = 1; i <= body_count; i++) emit_body_line(body[i])
      if (section_name == "global") emit_global()
      else if (section_name != "") emit_share()
      for (i in body) delete body[i]
      body_count = 0
    }
    BEGIN {
      section_name = ""
      body_count = 0
      global_seen = 0
    }
    /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
      flush_section()
      print $0
      name = $0
      sub(/^[[:space:]]*\[/, "", name)
      sub(/\][[:space:]]*$/, "", name)
      section_name = tolower(trim(name))
      if (section_name == "global") global_seen = 1
      next
    }
    { body[++body_count] = $0 }
    END {
      flush_section()
      if (!global_seen) {
        print "[global]"
        emit_global()
      }
    }
  ' "$source" > "$destination"
}

# Return a single effective Samba parameter value for a named section.
# testparm's diagnostics are on stderr; the requested parameter is stdout.
appsec_samba_effective_parameter () {
  local config="$1" section="$2" parameter="$3" output
  output="$(testparm -s --section-name="$section" --parameter-name="$parameter" "$config" 2>/dev/null)" || return 1
  output="$(printf '%s\n' "$output" | tail -n 1 | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  [[ -n "$output" ]] || return 1
  printf '%s\n' "$output"
}

# Samba 4.15's testparm may print documented equivalent spellings instead
# of the exact value written in smb.conf:
#   server min protocol SMB2_10 -> SMB2 (SMB2 defaults to the SMB2_10 dialect)
#   server signing mandatory     -> required (a supported synonym)
# Treat only these two documented aliases as equivalent. Other mismatches
# must still fail verification.
appsec_samba_parameter_matches () {
  local parameter="${1,,}" actual="${2,,}" expected="${3,,}"
  case "$parameter:$actual:$expected" in
    'server min protocol:smb2:smb2_10'|'server signing:required:mandatory')
      return 0
      ;;
  esac
  [[ "$actual" == "$expected" ]]
}

# Validate the generated file before it is installed, then validate it again
# after installation. Values are read from testparm's effective per-section
# output rather than grepping the entire rendered smb.conf.
appsec_samba_verify_config () {
  local config="$1" disable_guest="$2"
  local parameter expected actual share_name effective failures=0 check
  local -a global_checks=(
    'server min protocol|SMB2_10'
    'server signing|mandatory'
    'ntlm auth|ntlmv2-only'
    'lanman auth|no'
    'wide links|no'
    'allow insecure wide links|no'
  )

  for check in "${global_checks[@]}"; do
    parameter="${check%%|*}"
    expected="${check#*|}"
    if ! actual="$(appsec_samba_effective_parameter "$config" global "$parameter")"; then
      appsec_fail "Could not read effective Samba global parameter '$parameter' from '$config'."
      failures=1
      continue
    fi
    if ! appsec_samba_parameter_matches "$parameter" "$actual" "$expected"; then
      appsec_fail "Samba global parameter '$parameter' is '$actual'; expected '$expected'."
      failures=1
    fi
  done

  if (( disable_guest )); then
    local -a guest_global_checks=(
      'map to guest|Never'
      'restrict anonymous|2'
      'usershare allow guests|No'
    )
    for check in "${guest_global_checks[@]}"; do
      parameter="${check%%|*}"
      expected="${check#*|}"
      if ! actual="$(appsec_samba_effective_parameter "$config" global "$parameter")"; then
        appsec_fail "Could not read effective Samba global parameter '$parameter' from '$config'."
        failures=1
        continue
      fi
      if ! appsec_samba_parameter_matches "$parameter" "$actual" "$expected"; then
        appsec_fail "Samba global parameter '$parameter' is '$actual'; expected '$expected'."
        failures=1
      fi
    done

    effective="$(testparm -s "$config" 2>/dev/null)" || {
      appsec_fail "Could not enumerate Samba shares in '$config'."
      return 1
    }
    while IFS= read -r share_name; do
      [[ -n "$share_name" ]] || continue
      for parameter in 'guest ok' 'wide links'; do
        if ! actual="$(appsec_samba_effective_parameter "$config" "$share_name" "$parameter")"; then
          appsec_fail "Could not read effective '$parameter' for Samba share [$share_name]."
          failures=1
          continue
        fi
        if [[ "${actual,,}" != no && "${actual,,}" != false && "${actual,,}" != 0 ]]; then
          appsec_fail "Samba share [$share_name] has '$parameter = $actual'; expected no."
          failures=1
        fi
      done
    done < <(printf '%s\n' "$effective" | awk '
      /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
        n=$0
        gsub(/^[[:space:]]*\[/, "", n)
        gsub(/\][[:space:]]*$/, "", n)
        if (tolower(n) != "global") print n
      }
    ')
  fi

  (( failures == 0 ))
}

appsec_samba_harden () {
  appsec_require_root || return 1
  echo
  echo "============================================================"
  echo "SAMBA SECURITY HARDENING"
  echo "============================================================"
  local share_required=0 required_prompted=0 guest_disable=1 backup tmp service="" active=0
  if ! command -v smbd >/dev/null 2>&1 || [[ ! -f /etc/samba/smb.conf ]] || ! command -v testparm >/dev/null 2>&1; then
    appsec_warn "Samba is not installed/configured."
    appsec_yes_no "Is Samba required by this competition round?" N
    required_prompted=1
    if [[ "$REPLY" != Y ]]; then
      appsec_info "Samba install/configuration skipped because it is not required."
      return 0
    fi
    share_required=1
    appsec_yes_no "Install the Samba server package now?" N
    if [[ "$REPLY" != Y ]]; then
      appsec_warn "Samba is required but was not installed; no configuration was changed."
      return 1
    fi
    if ! DEBIAN_FRONTEND=noninteractive apt-get install -y samba; then
      appsec_fail "Samba installation failed."
      return 1
    fi
    if [[ ! -f /etc/samba/smb.conf ]] || ! command -v testparm >/dev/null 2>&1; then
      appsec_fail "Samba was installed but smb.conf/testparm is still unavailable."
      return 1
    fi
  fi

  appsec_info "Samba package: $(dpkg-query -W -f='${Version}' samba 2>/dev/null || echo installed)"
  appsec_samba_list_shares || true
  appsec_info "Review filesystem ownership/modes for every share path shown above; Samba share rules cannot override unsafe underlying Unix permissions."

  if (( ! required_prompted )); then
    appsec_yes_no "Is Samba required by this competition round?" N
    [[ "$REPLY" == Y ]] && share_required=1
  fi
  appsec_yes_no "Disable guest/public access on every configured share? (Choose No only when the README explicitly requires guest sharing.)" Y
  [[ "$REPLY" == Y ]] && guest_disable=1 || guest_disable=0

  if [[ "$guest_disable" == 0 ]]; then
    appsec_warn "Guest/public share settings will be preserved. The Samba hardening will still enforce SMB2+, signing, and NTLMv2-only authentication."
  fi
  appsec_samba_harden_config_permissions || return 1
  backup="$(appsec_backup_file /etc/samba/smb.conf)" || return 1
  tmp="$(mktemp /etc/samba/.smb.conf.appsec.XXXXXX)" || return 1
  if ! appsec_samba_rewrite_config /etc/samba/smb.conf "$tmp" "$guest_disable"; then
    rm -f "$tmp"
    appsec_fail "Could not create the hardened Samba configuration."
    return 1
  fi
  if ! chown --reference=/etc/samba/smb.conf "$tmp" || ! chmod --reference=/etc/samba/smb.conf "$tmp"; then
    rm -f "$tmp"
    appsec_fail "Could not preserve the approved smb.conf ownership/permissions on the candidate file."
    return 1
  fi
  appsec_samba_prompt_creation_modes "$tmp" || appsec_warn "Samba creation-permission review encountered a problem."
  if ! testparm -s "$tmp" >/dev/null 2>&1; then
    rm -f "$tmp"
    appsec_fail "Samba rejected the candidate configuration; the original file was left unchanged."
    return 1
  fi

  # Verify the candidate before installation. A failed candidate cannot replace
  # the known-good configuration, and its reported values identify the problem.
  if ! appsec_samba_verify_config "$tmp" "$guest_disable"; then
    rm -f "$tmp"
    appsec_fail "Candidate Samba configuration did not satisfy the requested policy; original smb.conf was left untouched."
    return 1
  fi

  # The candidate lives in /etc/samba, so rename is atomic and preserves the
  # ownership/mode explicitly approved (or retained) above.
  if ! mv -f -- "$tmp" /etc/samba/smb.conf; then
    rm -f "$tmp"
    appsec_fail "Could not install the verified Samba configuration; the original file was left untouched."
    return 1
  fi
  appsec_pass "Samba candidate passed syntax and effective-policy checks and was installed. Backup: ${backup:-none}"

  # Recheck the installed file itself: replacing it with a candidate must not
  # accidentally restore a looser mode than the approved competition baseline.
  local installed_meta installed_owner installed_group installed_mode
  installed_meta="$(stat -c '%U|%G|%a' /etc/samba/smb.conf 2>/dev/null)" || installed_meta=""
  IFS='|' read -r installed_owner installed_group installed_mode <<< "$installed_meta"
  if (( APPSEC_SAMBA_CONFIG_0600_APPROVED )); then
    if [[ "$installed_owner" != root || "$installed_group" != root || "$installed_mode" != 600 ]]; then
      appsec_fail "Installed smb.conf metadata is ${installed_owner:-?}:${installed_group:-?} ${installed_mode:-?}; expected root:root 600. Restoring the pre-install backup."
      if [[ -n "$backup" ]]; then
        cp -a -- "$backup" /etc/samba/smb.conf || appsec_fail "Could not restore Samba backup '$backup'."
      fi
      return 1
    fi
    appsec_pass "Installed smb.conf permissions verified: root:root 0600."
  else
    appsec_warn "Installed smb.conf remains ${installed_owner:-?}:${installed_group:-?} ${installed_mode:-?} because the 0600 correction was declined."
  fi

  if ! appsec_samba_verify_config /etc/samba/smb.conf "$guest_disable"; then
    appsec_fail "Installed Samba configuration failed re-verification; restoring the original smb.conf."
    if [[ -n "$backup" ]]; then
      cp -a "$backup" /etc/samba/smb.conf || appsec_fail "Could not restore Samba backup '$backup'."
    else
      appsec_fail "No Samba backup was available for rollback."
    fi
    return 1
  fi
  appsec_pass "Effective Samba global and per-share policies verified."
  appsec_samba_report_creation_modes /etc/samba/smb.conf || appsec_warn "Final Samba creation-permission audit was incomplete."

  if systemctl cat smbd.service >/dev/null 2>&1; then service=smbd
  elif systemctl cat samba.service >/dev/null 2>&1; then service=samba
  else service=""; fi
  if [[ -n "$service" ]] && systemctl is-active --quiet "$service"; then
    active=1
    if command -v smbcontrol >/dev/null 2>&1 && smbcontrol all reload-config >/dev/null 2>&1; then
      appsec_pass "Active Samba service accepted reload-config."
    else
      appsec_fail "Samba runtime reload did not confirm success; restoring the previous smb.conf."
      if [[ -n "$backup" ]]; then cp -a "$backup" /etc/samba/smb.conf || appsec_fail "Could not restore Samba backup '$backup'."; fi
      smbcontrol all reload-config >/dev/null 2>&1 || true
      return 1
    fi
  elif (( share_required )); then
    if [[ -n "$service" ]]; then
      appsec_yes_no "Samba is required but not running. Enable and start $service now?" Y
      if [[ "$REPLY" == Y ]]; then
        if systemctl enable "$service" && systemctl start "$service" && systemctl is-active --quiet "$service"; then
          appsec_pass "Required Samba service is active and enabled."
        else
          appsec_fail "Could not start/enable required Samba service; restoring the previous smb.conf."
          if [[ -n "$backup" ]]; then cp -a "$backup" /etc/samba/smb.conf || appsec_fail "Could not restore Samba backup '$backup'."; fi
          return 1
        fi
      else
        appsec_warn "Samba configuration was hardened but service state was left unchanged."
      fi
    else
      appsec_warn "Samba is required, but no recognized systemd service was found."
    fi
  else
    appsec_info "Samba service is not active and was not started because this round was not marked as requiring it."
  fi

  echo
  echo "============================================================"
  echo "SAMBA SHARE FILESYSTEM-PERMISSION REVIEW"
  echo "============================================================"
  appsec_samba_prompt_share_permissions || appsec_warn "One or more share filesystem-permission checks could not be completed."
  appsec_samba_list_shares || true
  appsec_info "Manual functional check still required: test authentication and read/write behavior from an authorized SMB client for each required share."
}

appsec_samba_change_share_permissions () {
  appsec_require_root || return 1
  local config="${1:-/etc/samba/smb.conf}" test_output share selection index
  local section_details share_path stat_line owner group mode symbolic requested metadata_backup
  local actual_mode requested_value actual_value
  local -a shares=() share_paths=()

  echo
  echo "============================================================"
  echo "MANUAL SAMBA SHARE DIRECTORY PERMISSIONS"
  echo "============================================================"
  if [[ ! -f "$config" ]] || ! command -v testparm >/dev/null 2>&1; then
    appsec_fail "Samba configuration or testparm is unavailable."
    return 1
  fi
  if ! test_output="$(testparm -s "$config" 2>/dev/null)"; then
    appsec_fail "testparm could not parse $config; no permission changes are possible."
    return 1
  fi

  mapfile -t shares < <(printf '%s\n' "$test_output" | awk '
    /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
      n=$0
      gsub(/^[[:space:]]*\[/, "", n)
      gsub(/\][[:space:]]*$/, "", n)
      if (tolower(n) != "global") print n
    }
  ')
  if (( ${#shares[@]} == 0 )); then
    appsec_info "No configured Samba shares were found."
    return 0
  fi

  for share in "${shares[@]}"; do
    section_details="$(testparm -s --section-name="$share" "$config" 2>/dev/null || true)"
    share_path="$(awk -F= 'tolower($1) ~ /^[[:space:]]*path[[:space:]]*$/ {sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); print $2; exit}' <<< "$section_details")"
    share_paths+=("$share_path")
  done

  echo "Select a configured share whose directory permissions you want to change:"
  local i
  for (( i=0; i<${#shares[@]}; i++ )); do
    printf '  %2d) [%s] -> %s\n' "$((i + 1))" "${shares[$i]}" "${share_paths[$i]:-(no static path)}"
  done
  echo "   q) Return without making changes"

  while true; do
    if ! read -r -p $'\nSelect share number: ' selection; then selection=q; fi
    case "${selection,,}" in
      q|quit|back) appsec_info "Manual share-permission editor closed."; return 0 ;;
    esac
    if [[ ! "$selection" =~ ^[0-9]+$ ]]; then
      appsec_warn "Enter a share number from the list, or q to return."
      continue
    fi
    # Force base-10 interpretation so inputs such as 08 are not treated as octal.
    index=$((10#$selection - 1))
    if (( index < 0 || index >= ${#shares[@]} )); then
      appsec_warn "Share number is out of range."
      continue
    fi
    break
  done

  share="${shares[$index]}"
  share_path="${share_paths[$index]}"
  if [[ -z "$share_path" ]]; then
    appsec_warn "Share [$share] has no static filesystem path. Nothing was changed."
    return 0
  fi
  if [[ "$share_path" == *%* ]]; then
    appsec_warn "Share [$share] uses Samba variables in its path ($share_path), so its resolved directory depends on the connection. Nothing was changed."
    return 0
  fi
  if [[ "$share_path" != /* ]]; then
    appsec_warn "Share [$share] does not resolve to an absolute filesystem path ($share_path). Nothing was changed."
    return 0
  fi
  if [[ -L "$share_path" ]]; then
    appsec_warn "Share [$share] points to a symbolic link ($share_path). This tool will not chmod through a symbolic link. Review the target manually."
    return 0
  fi
  if [[ ! -d "$share_path" ]]; then
    appsec_warn "Share [$share] directory does not exist: $share_path. Nothing was changed."
    return 0
  fi

  stat_line="$(stat -c '%U|%G|%a|%A' -- "$share_path" 2>/dev/null)" || {
    appsec_fail "Could not inspect $share_path."
    return 1
  }
  IFS='|' read -r owner group mode symbolic <<< "$stat_line"
  echo
  printf 'Selected share: [%s]\n' "$share"
  printf 'Directory:      %s\n' "$share_path"
  printf 'Owner/group:    %s:%s\n' "$owner" "$group"
  printf 'Current mode:   %s (%s)\n' "$mode" "$symbolic"
  appsec_samba_print_acl "$share_path" "Share [$share] path"

  if ! read -r -p $'Enter the new octal mode (3-4 digits, e.g. 2770; blank cancels): ' requested; then requested=""; fi
  if [[ -z "$requested" ]]; then
    appsec_info "No permission change requested."
    return 0
  fi
  if [[ ! "$requested" =~ ^[0-7]{3,4}$ ]]; then
    appsec_warn "Invalid octal mode '$requested'; enter three or four octal digits. Nothing was changed."
    return 1
  fi

  appsec_info "Only the selected directory itself will be changed. Files and subdirectories inside it will not be chmod'ed. Ownership and group will not be changed."
  appsec_yes_no "Apply chmod $requested to $share_path only? Existing extended ACL masks may be affected." N
  if [[ "$REPLY" != Y ]]; then
    appsec_info "Permission change for [$share] cancelled."
    return 0
  fi

  metadata_backup="$(appsec_samba_backup_share_permissions "$share_path")" || {
    appsec_fail "Could not back up [$share] ownership/permissions/ACL; no permission change was made."
    return 1
  }
  appsec_info "Share-root permission backup saved to $metadata_backup"
  if command -v getfacl >/dev/null 2>&1; then
    appsec_info "To restore the saved ACL, ownership, and mode if needed: setfacl --restore='$metadata_backup'"
  else
    appsec_warn "getfacl is unavailable; the backup contains basic owner/group/mode metadata only."
  fi

  if ! chmod -- "$requested" "$share_path"; then
    appsec_fail "Could not change permissions on [$share] path $share_path."
    return 1
  fi
  stat_line="$(stat -c '%U|%G|%a|%A' -- "$share_path" 2>/dev/null)" || stat_line=""
  if [[ -z "$stat_line" ]]; then
    appsec_warn "chmod completed, but the resulting permissions could not be read back."
    return 1
  fi
  IFS='|' read -r owner group actual_mode symbolic <<< "$stat_line"
  requested_value=$((8#$requested))
  actual_value=$((8#$actual_mode))
  if (( requested_value != actual_value )); then
    appsec_fail "Permission verification mismatch: requested $requested, but stat reports $actual_mode. Inspect ACLs and filesystem behavior."
    return 1
  fi
  appsec_pass "[$share] directory mode changed to $actual_mode ($symbolic); owner/group remains $owner:$group."
  appsec_info "Only $share_path itself was changed; no recursive chmod was performed. Backup: $metadata_backup"
  return 0
}

appsec_secure_samba () {
  appsec_require_root || return 1
  while true; do
    echo
    echo "============================================================"
    echo "SAMBA MENU"
    echo "============================================================"
    echo "  1) List all configured shares and their access settings"
    echo "  2) Audit and harden Samba"
    echo "  3) Change permissions on a share directory"
    echo "  4) Return"
    local choice
    if ! read -r -p $'\nSamba choice: ' choice; then return; fi
    case "$choice" in
      1) appsec_samba_list_shares || appsec_warn "Share inventory could not be completed." ;;
      2) appsec_samba_harden || appsec_warn "Samba hardening encountered a failure." ;;
      3) appsec_samba_change_share_permissions || appsec_warn "Manual Samba share-permission change encountered a problem." ;;
      4) return ;;
      *) echo "Invalid option." ;;
    esac
  done
}

# ---------------------------------------------------------------------------
# E. DNS / resolver inventory and role-aware checks (no blind service shutdown)
# ---------------------------------------------------------------------------
appsec_secure_dns () {
  appsec_require_root || return 1
  echo
  echo "============================================================"
  echo "DNS / RESOLVER SECURITY AUDIT"
  echo "============================================================"
  local service package
  for service in systemd-resolved NetworkManager bind9 named dnsmasq; do
    if systemctl cat "$service.service" >/dev/null 2>&1; then
      if systemctl is-active --quiet "$service.service"; then
        appsec_pass "$service.service is active."
      else
        appsec_info "$service.service is installed/known but inactive."
      fi
    fi
  done
  for package in bind9 dnsmasq systemd-resolved network-manager; do
    appsec_is_installed_package "$package" && appsec_info "Package installed: $package ($(dpkg-query -W -f='${Version}' "$package" 2>/dev/null))"
  done

  echo
  echo "--- /etc/resolv.conf ---"
  ls -l /etc/resolv.conf 2>/dev/null || true
  readlink -f /etc/resolv.conf 2>/dev/null || true
  sed -n '1,80p' /etc/resolv.conf 2>/dev/null || true
  if command -v resolvectl >/dev/null 2>&1; then
    echo
    echo "--- resolvectl status ---"
    resolvectl status 2>/dev/null | sed -n '1,100p' || true
  fi
  if command -v nmcli >/dev/null 2>&1; then
    echo
    echo "--- NetworkManager DNS values ---"
    nmcli -t -f DEVICE,IP4.DNS,IP6.DNS device show 2>/dev/null | sed -n '1,100p' || true
  fi
  echo
  echo "--- DNS listeners (port 53) ---"
  if command -v ss >/dev/null 2>&1; then
    ss -lntup 2>/dev/null | awk 'NR==1 || /:53([[:space:]]|$)/' || true
  else
    appsec_warn "ss is not installed; DNS listener inventory unavailable."
  fi

  if command -v named-checkconf >/dev/null 2>&1; then
    if named-checkconf -z >/dev/null 2>&1; then
      appsec_pass "BIND configuration syntax/zone checks passed (named-checkconf -z)."
    else
      appsec_fail "BIND configuration check failed; inspect named-checkconf output manually."
      named-checkconf -z 2>&1 | sed -n '1,80p' || true
    fi
    echo "--- BIND effective security-related settings ---"
    named-checkconf -p 2>/dev/null | grep -Ei '(^|[[:space:]])(recursion|allow-recursion|allow-query-cache|allow-query|listen-on|listen-on-v6|version|dnssec-validation)[[:space:]]' | sed -n '1,100p' || true
  fi
  if [[ -f /etc/dnsmasq.conf ]]; then
    echo
    echo "--- dnsmasq active non-comment directives ---"
    grep -Ev '^[[:space:]]*([#;]|$)' /etc/dnsmasq.conf | sed -n '1,100p' || true
  fi

  appsec_warn "DNS role must be confirmed before changing recursion, listening interfaces, or resolver service state. This audit deliberately does not disable BIND/dnsmasq/systemd-resolved or overwrite DHCP/NetworkManager resolver settings."
  appsec_info "For a required DNS server, confirm authoritative zones, recursion clients, and intended listen addresses in the challenge README before applying a role-specific BIND/dnsmasq policy."
}

# ---------------------------------------------------------------------------
# F. NGINX / Apache
# ---------------------------------------------------------------------------
appsec_harden_apache () {
  local confdir=/etc/apache2/conf-available conf=/etc/apache2/conf-available/zz-noje-appsec.conf
  local enabled=/etc/apache2/conf-enabled/zz-noje-appsec.conf backup_conf="" backup_enabled="" tmp service=apache2
  [[ -d /etc/apache2 ]] || return 0
  mkdir -p "$confdir" /etc/apache2/conf-enabled || return 1
  backup_conf="$(appsec_backup_file "$conf")" || return 1
  backup_enabled="$(appsec_backup_file "$enabled")" || return 1
  tmp="$(mktemp "$confdir/.appsec.XXXXXX")" || return 1
  cat > "$tmp" <<'APACHECONF'
# Managed by NOJE Application Security.
ServerTokens Prod
ServerSignature Off
TraceEnable Off
<Directory /var/www/>
    Options -Indexes
</Directory>
APACHECONF
  chown root:root "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$conf" || { rm -f "$tmp"; return 1; }
  if ! ln -sfn ../conf-available/zz-noje-appsec.conf "$enabled"; then
    appsec_fail "Could not enable the Apache AppSec include; restoring previous files."
    [[ -n "$backup_conf" ]] && cp -a "$backup_conf" "$conf" || rm -f "$conf"
    [[ -n "$backup_enabled" ]] && cp -a "$backup_enabled" "$enabled" || rm -f "$enabled"
    return 1
  fi
  if ! apache2ctl configtest >/dev/null 2>&1; then
    appsec_fail "Apache candidate failed configtest; rolling back the AppSec config."
    [[ -n "$backup_conf" ]] && cp -a "$backup_conf" "$conf" || rm -f "$conf"
    [[ -n "$backup_enabled" ]] && cp -a "$backup_enabled" "$enabled" || rm -f "$enabled"
    return 1
  fi
  appsec_pass "Apache configuration validated: ServerTokens Prod, ServerSignature Off, TraceEnable Off, and no directory indexes under /var/www."
  if systemctl is-active --quiet apache2.service; then
    if systemctl reload apache2.service; then
      appsec_pass "Apache reloaded without changing its enabled/running state."
    else
      appsec_fail "Apache reload failed; restoring the previous AppSec config."
      [[ -n "$backup_conf" ]] && cp -a "$backup_conf" "$conf" || rm -f "$conf"
      [[ -n "$backup_enabled" ]] && cp -a "$backup_enabled" "$enabled" || rm -f "$enabled"
      apache2ctl configtest >/dev/null 2>&1 && systemctl reload apache2.service >/dev/null 2>&1 || true
      return 1
    fi
  else
    appsec_info "Apache was not active; it was not started."
  fi
  local index_overrides apache_roots
  index_overrides="$(grep -RniE 'Options[[:space:]].*\+Indexes|Options[[:space:]]+Indexes' /etc/apache2/sites-enabled /etc/apache2/conf-enabled 2>/dev/null | grep -v 'zz-noje-appsec.conf' || true)"
  if [[ -n "$index_overrides" ]]; then
    printf '%s\n' "$index_overrides" | sed -n '1,30p'
    appsec_warn "Review the displayed site-specific Options directives; more-specific Apache directory blocks may override the generic -Indexes setting."
  fi
  apache_roots="$(grep -RhiE '^[[:space:]]*DocumentRoot[[:space:]]+' /etc/apache2/sites-enabled 2>/dev/null | awk '{print $2}' | sort -u || true)"
  [[ -n "$apache_roots" ]] && { appsec_info "Configured Apache DocumentRoot values:"; printf '%s\n' "$apache_roots"; }
  find /var/www -maxdepth 3 -type f \( -iname 'index.html' -o -iname 'index.htm' -o -iname 'index.php' \) -print 2>/dev/null | sed -n '1,60p' || true
}

appsec_harden_nginx () {
  local conf=/etc/nginx/conf.d/zz-noje-appsec.conf backup="" tmp
  [[ -d /etc/nginx ]] || return 0
  mkdir -p /etc/nginx/conf.d || return 1
  if ! grep -Eq '^[[:space:]]*include[[:space:]]+(/etc/nginx/)?conf\.d/\*\.conf' /etc/nginx/nginx.conf 2>/dev/null; then
    appsec_warn "Nginx does not visibly include conf.d/*.conf from nginx.conf; leaving config unchanged."
    return 0
  fi
  backup="$(appsec_backup_file "$conf")" || return 1
  tmp="$(mktemp /etc/nginx/conf.d/.appsec.XXXXXX)" || return 1
  cat > "$tmp" <<'NGINXCONF'
# Managed by NOJE Application Security. Included from the http context.
server_tokens off;
autoindex off;
NGINXCONF
  chown root:root "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$conf" || { rm -f "$tmp"; return 1; }
  if ! nginx -t >/dev/null 2>&1; then
    appsec_fail "Nginx candidate failed nginx -t; rolling back the AppSec config."
    [[ -n "$backup" ]] && cp -a "$backup" "$conf" || rm -f "$conf"
    return 1
  fi
  appsec_pass "Nginx configuration validated: server_tokens off and autoindex off at http scope."
  if systemctl is-active --quiet nginx.service; then
    if systemctl reload nginx.service; then
      appsec_pass "Nginx reloaded without changing its enabled/running state."
    else
      appsec_fail "Nginx reload failed; restoring the previous AppSec config."
      [[ -n "$backup" ]] && cp -a "$backup" "$conf" || rm -f "$conf"
      nginx -t >/dev/null 2>&1 && systemctl reload nginx.service >/dev/null 2>&1 || true
      return 1
    fi
  else
    appsec_info "Nginx was not active; it was not started."
  fi
  local autoindex_overrides nginx_roots
  autoindex_overrides="$(nginx -T 2>/dev/null | grep -niE 'autoindex[[:space:]]+on' || true)"
  if [[ -n "$autoindex_overrides" ]]; then
    printf '%s\n' "$autoindex_overrides" | sed -n '1,30p'
    appsec_warn "A more-specific server/location block may override http-level autoindex off; review the lines shown above."
  fi
  nginx_roots="$(nginx -T 2>/dev/null | awk '$1=="root" {print $2}' | sed 's/;$//' | sort -u || true)"
  [[ -n "$nginx_roots" ]] && { appsec_info "Configured Nginx root values:"; printf '%s\n' "$nginx_roots"; }
  find /var/www -maxdepth 3 -type f \( -iname 'index.html' -o -iname 'index.htm' -o -iname 'index.php' \) -print 2>/dev/null | sed -n '1,60p' || true
}

appsec_secure_web () {
  appsec_require_root || return 1
  echo
  echo "============================================================"
  echo "NGINX / APACHE SECURITY"
  echo "============================================================"
  local found=0
  if appsec_is_installed_package apache2 || systemctl cat apache2.service >/dev/null 2>&1; then
    found=1
    appsec_info "Apache detected. Active: $(systemctl is-active apache2.service 2>/dev/null || echo unknown); enabled: $(systemctl is-enabled apache2.service 2>/dev/null || echo unknown)"
    appsec_harden_apache || appsec_fail "Apache hardening encountered a failure."
  fi
  if appsec_is_installed_package nginx || systemctl cat nginx.service >/dev/null 2>&1; then
    found=1
    appsec_info "Nginx detected. Active: $(systemctl is-active nginx.service 2>/dev/null || echo unknown); enabled: $(systemctl is-enabled nginx.service 2>/dev/null || echo unknown)"
    appsec_harden_nginx || appsec_fail "Nginx hardening encountered a failure."
  fi
  if (( ! found )); then
    appsec_info "Neither Apache nor Nginx is installed/registered. No packages were installed."
  fi
  appsec_info "Default pages/content were inventoried under /var/www; review each DocumentRoot and required site manually. No website content was deleted."
}
