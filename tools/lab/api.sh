# shellcheck shell=bash
# The agent API on the lab appliance, as admin, for the lab scripts (source it after lab.env and
# rsh are defined):
#   api_login [install.conf]   logs in; the password is ADMIN_PASSWORD of the install.conf given
#                              (a bundle install), else the lab provisioning's
#                              /etc/gencore/admin.password on the appliance
#   api METHOD PATH [body]     a request; the body is a file
# API_NODE=appliance2 talks to the second appliance of an HA pair (default appliance).
# The API is plain HTTP on 127.0.0.1:8443 as the lab provisioning sets it up, or HTTPS on 443
# with the appliance's own certificate as the installer does. The password goes over stdin,
# never on a command line.
api_base=""
api_token=""

api_login() {
  local pw
  if [ -n "${1:-}" ]; then
    pw=$(sed -n 's/^ADMIN_PASSWORD=//p' "$1" | tail -1); pw=${pw#[\"\']}; pw=${pw%[\"\']}
  else
    pw=$(rsh "${API_NODE:-appliance}" "sudo cat /etc/gencore/admin.password 2>/dev/null")
  fi
  [ -n "$pw" ] || { echo "no admin password (give the install.conf)" >&2; return 1; }
  api_base=http://127.0.0.1:8443
  if ! rsh "${API_NODE:-appliance}" "curl -s -o /dev/null $api_base/api/v1/auth/session"; then api_base=https://127.0.0.1; fi
  api_token=$(python3 -I -c 'import json,sys; print(json.dumps({"username":"admin","password":sys.stdin.read().rstrip("\n")}))' <<<"$pw" |
    rsh "${API_NODE:-appliance}" "curl -sk -H 'Content-Type: application/json' --data-binary @- $api_base/api/v1/auth/login" |
    python3 -I -c 'import json,sys; print(json.load(sys.stdin)["token"])' 2>/dev/null)
  [ -n "$api_token" ] || { echo "login failed" >&2; return 1; }
}

api() {
  local m=$1 p=$2 body=${3:-}
  if [ -n "$body" ]; then
    rsh "${API_NODE:-appliance}" "curl -sk -X $m -H 'Authorization: Bearer $api_token' -H 'Content-Type: application/json' --data-binary @- $api_base$p" <"$body"
  else
    rsh "${API_NODE:-appliance}" "curl -sk -X $m -H 'Authorization: Bearer $api_token' $api_base$p"
  fi
}
