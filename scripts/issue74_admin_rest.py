"""Source payload for the private, one-shot Issue #74 Admin REST helper.

The caller runs this program in the existing digest-pinned RP fixture image on
only the run-private Podman network. Its input is non-secret configuration on
stdin; credentials are read from a Podman secret mount and never emitted.
"""

import re

ADMIN_REST_HELPER = r'''import hashlib, hmac, json, os, sys, time
import urllib.error, urllib.parse, urllib.request

SECRET_PATH = "/run/secrets/issue74-bootstrap-admin"
BASE = "http://keycloak:8080"
RUN = sys.argv[1]

def fail():
  raise SystemExit("admin helper failed")

def req(path, *, method="GET", token=None, body=None, form=None, expected=None):
  headers = {}
  data = None
  if token:
    headers["Authorization"] = "Bearer " + token
  if body is not None:
    data = json.dumps(body, separators=(",", ":")).encode()
    headers["Content-Type"] = "application/json"
  elif form is not None:
    data = urllib.parse.urlencode(form).encode()
    headers["Content-Type"] = "application/x-www-form-urlencoded"
  request = urllib.request.Request(BASE + path, data=data, headers=headers,
                                   method=method)
  try:
    with urllib.request.urlopen(request, timeout=4) as response:
      status = response.status
      raw = response.read(65537)
      location = response.headers.get("Location")
  except urllib.error.HTTPError as error:
    status = error.code
    raw = error.read(65537)
    location = None
  except Exception:
    fail()
  if len(raw) > 65536 or status not in expected:
    fail()
  if status in (200, 201):
    try:
      value = json.loads(raw.decode("utf-8")) if raw else None
    except Exception:
      fail()
  else:
    value = None
  return status, value, location

def token_once(client_id, secret):
  status, value, _ = req("/realms/master/protocol/openid-connect/token",
      method="POST", form={"grant_type":"client_credentials",
      "client_id":client_id,"client_secret":secret}, expected=(200, 400, 401, 404, 503))
  if status == 200 and type(value) is dict and type(value.get("access_token")) is str:
    return value["access_token"]
  return None

def token(client_id, secret):
  for _ in range(60):
    value = token_once(client_id, secret)
    if value is not None:
      return value
    time.sleep(1)
  fail()

def derive_verifier_secret(bootstrap_secret):
  return hmac.new(bootstrap_secret.encode("utf-8"),
      ("issue74-verifier:" + RUN).encode("ascii"), hashlib.sha256).hexdigest()

def exact_get(path, auth, expected_status=200):
  status, value, _ = req(path, token=auth, expected=(200, 404))
  if status != expected_status:
    fail()
  return value

try:
  config = json.loads(sys.stdin.buffer.read(32769).decode("utf-8"))
  if (type(config) is not dict
      or len(RUN) != 32 or any(ch not in "0123456789abcdef" for ch in RUN)):
    fail()
  bootstrap_client = "keycloakctl-bootstrap-admin-" + RUN
  with open(SECRET_PATH, "rb") as source:
    bootstrap_secret = source.read(4097).decode("utf-8")
  if not bootstrap_secret or "\n" in bootstrap_secret or "\r" in bootstrap_secret:
    fail()
  action = config.get("action", "configure")
  verifier_client = "keycloakctl-verifier-" + RUN
  derived_verifier_secret = derive_verifier_secret(bootstrap_secret)
  if action == "configure":
    bootstrap_token = token(bootstrap_client, bootstrap_secret)
    verifier_token = None
  else:
    bootstrap_token = None
    verifier_token = None
    for _ in range(60):
      if bootstrap_token is None:
        bootstrap_token = token_once(bootstrap_client, bootstrap_secret)
      if verifier_token is None:
        verifier_token = token_once(verifier_client, derived_verifier_secret)
      if ((action == "teardown" and
           (verifier_token is not None or bootstrap_token is not None))
          or (action != "teardown" and
              (bootstrap_token is not None or verifier_token is not None))):
        break
      time.sleep(1)
  if action == "readiness-login":
    if set(config) != {"action", "public_origin", "issuer", "client_id"}:
      fail()
    public_origin, issuer, client_id = (config.get("public_origin"),
        config.get("issuer"), config.get("client_id"))
    if any(type(value) is not str or not value for value in
           (public_origin, issuer, client_id)):
      fail()
    # Synthetic credentials exist only in this helper process and the disposable
    # realm. Never print, serialize, or persist them outside the password hash.
    import secrets
    username = "issue74-" + secrets.token_hex(16)
    password = secrets.token_urlsafe(48)
    bootstrap_token = token(bootstrap_client, bootstrap_secret)
    realm_name = "r-" + RUN
    realm = exact_get("/admin/realms/" + urllib.parse.quote(realm_name, safe="/"),
        bootstrap_token)
    if (type(realm) is not dict or realm.get("realm") != realm_name
        or (realm.get("attributes") or {}).get("io.decent.lifecycle.run-id") != RUN):
      fail()
    _status, _value, location = req("/admin/realms/" +
        urllib.parse.quote(realm_name, safe="/") + "/users",
        method="POST", token=bootstrap_token,
        body={"username":username,"enabled":True,"emailVerified":True},
        expected=(201,))
    if type(location) is not str or not location.rsplit("/", 1)[-1]:
      fail()
    user_id = location.rsplit("/", 1)[-1]
    try:
      req("/admin/realms/" + urllib.parse.quote(realm_name, safe="/") +
          "/users/" + urllib.parse.quote(user_id, safe="") + "/reset-password",
          method="PUT", token=bootstrap_token,
          body={"type":"password","value":password,"temporary":False},
          expected=(204,))
      from issue74_readiness import run_login
      if run_login(public_origin, issuer, client_id, username, password) != {"status":"authenticated"}:
        fail()
    except Exception:
      fail()
    print('{"status":"authenticated"}')
    raise SystemExit(0)
  if action == "inspect":
    if set(config) != {"action", "client_id"} or config["client_id"] != bootstrap_client:
      fail()
    auth_token = bootstrap_token or verifier_token
    if auth_token is None:
      fail()
    query = urllib.parse.urlencode({"clientId": bootstrap_client})
    status, matches, _ = req("/admin/realms/master/clients?" + query,
        token=auth_token, expected=(200,))
    if type(matches) is not list or len(matches) > 1:
      fail()
    if not matches:
      print("null")
      raise SystemExit(0)
    client_id = matches[0].get("id")
    if type(client_id) is not str or not client_id:
      fail()
    status, user, _ = req("/admin/realms/master/clients/" + client_id +
        "/service-account-user", token=auth_token, expected=(200,))
    if type(user) is not dict or type(user.get("id")) is not str or not user["id"]:
      fail()
    print(json.dumps({"client_id":bootstrap_client,"client_resource_id":client_id,
        "user_id":user["id"]}, sort_keys=True, separators=(",",":")))
    raise SystemExit(0)
  if action == "teardown":
    if (set(config) != {"action", "client_id", "user_id"}
        or config["client_id"] != bootstrap_client
        or type(config["user_id"]) is not str or not config["user_id"]
        or (bootstrap_token is None and verifier_token is None)):
      fail()
    readback_token = verifier_token or bootstrap_token
    realm_name = "r-" + RUN
    auth_token = bootstrap_token or readback_token
    status, realm, _ = req("/admin/realms/" + urllib.parse.quote(realm_name, safe=""),
        token=auth_token, expected=(200, 404))
    if status == 200:
      if (bootstrap_token is None or type(realm) is not dict
          or realm.get("realm") != realm_name
          or (realm.get("attributes") or {}).get("io.decent.lifecycle.run-id") != RUN):
        fail()
      req("/admin/realms/" + urllib.parse.quote(realm_name, safe=""),
          method="DELETE", token=bootstrap_token, expected=(204,))
    if exact_get("/admin/realms/" + urllib.parse.quote(realm_name, safe=""),
        readback_token, expected_status=404) is not None:
      fail()
    query = urllib.parse.urlencode({"clientId": bootstrap_client})
    status, matches, _ = req("/admin/realms/master/clients?" + query,
        token=readback_token, expected=(200,))
    if type(matches) is not list or len(matches) > 1:
      fail()
    if matches:
      if bootstrap_token is None or type(matches[0].get("id")) is not str:
        fail()
      client_resource_id = matches[0]["id"]
      status, user, _ = req("/admin/realms/master/clients/" + client_resource_id +
          "/service-account-user", token=readback_token, expected=(200,))
      if type(user) is not dict or user.get("id") != config["user_id"]:
        fail()
      req("/admin/realms/master/clients/" + client_resource_id,
          method="DELETE", token=bootstrap_token, expected=(204,))
      if exact_get("/admin/realms/master/clients/" + client_resource_id,
          readback_token, expected_status=404) is not None:
        fail()
    if exact_get("/admin/realms/master/users/" + config["user_id"],
        readback_token, expected_status=404) is not None:
      fail()
    verifier_query = urllib.parse.urlencode({"clientId": verifier_client})
    status, verifier_matches, _ = req("/admin/realms/master/clients?" + verifier_query,
        token=readback_token, expected=(200,))
    if type(verifier_matches) is not list or len(verifier_matches) > 1:
      fail()
    if verifier_matches:
      verifier_id = verifier_matches[0].get("id")
      if (type(verifier_id) is not str or not verifier_id or bootstrap_token is None
          or (verifier_matches[0].get("attributes") or {}).get(
              "io.decent.lifecycle.run-id") != RUN):
        fail()
      status, verifier_user, _ = req("/admin/realms/master/clients/" + verifier_id +
          "/service-account-user", token=readback_token, expected=(200,))
      if type(verifier_user) is not dict or type(verifier_user.get("id")) is not str:
        fail()
      verifier_user_id = verifier_user["id"]
      req("/admin/realms/master/clients/" + verifier_id,
          method="DELETE", token=bootstrap_token, expected=(204,))
      if exact_get("/admin/realms/master/clients/" + verifier_id,
          bootstrap_token, expected_status=404) is not None:
        fail()
      if exact_get("/admin/realms/master/users/" + verifier_user_id,
          bootstrap_token, expected_status=404) is not None:
        fail()
    print(json.dumps({"admin_absent":True,"realm_absent":True,
        "verifier_absent":True}, sort_keys=True, separators=(",",":")))
    raise SystemExit(0)
  if action != "configure" or set(config) != {"realm", "client"}:
    fail()
  realm, client = config["realm"], config["client"]
  if (type((realm.get("attributes") or {}).get("io.decent.lifecycle.run-id")) is not str
      or realm["attributes"]["io.decent.lifecycle.run-id"] != RUN
      or type((client.get("attributes") or {}).get("io.decent.lifecycle.run-id")) is not str
      or client["attributes"]["io.decent.lifecycle.run-id"] != RUN):
    fail()
  realm_name = realm.get("realm")
  target_client_id = client.get("clientId")
  if (type(realm_name) is not str or not realm_name
      or type(target_client_id) is not str or not target_client_id):
    fail()

  # Create a run-scoped read-only verifier for teardown readback.
  query = urllib.parse.urlencode({"clientId": verifier_client})
  status, matches, _ = req("/admin/realms/master/clients?" + query,
      token=bootstrap_token, expected=(200,))
  if type(matches) is not list or matches:
    fail()
  verifier_secret_value = derived_verifier_secret
  verifier_rep = {"clientId": verifier_client, "enabled": True,
      "protocol": "openid-connect", "publicClient": False,
      "standardFlowEnabled": False, "directAccessGrantsEnabled": False,
      "serviceAccountsEnabled": True, "secret": verifier_secret_value,
      "attributes": {"io.decent.lifecycle.run-id": RUN}}
  _status, _value, location = req("/admin/realms/master/clients",
      method="POST", token=bootstrap_token, body=verifier_rep, expected=(201,))
  if type(location) is not str or not location.rsplit("/", 1)[-1]:
    fail()
  verifier_id = location.rsplit("/", 1)[-1]
  status, service_user, _ = req("/admin/realms/master/clients/" + verifier_id +
      "/service-account-user", token=bootstrap_token, expected=(200,))
  if type(service_user) is not dict or type(service_user.get("id")) is not str:
    fail()
  verifier_user_id = service_user["id"]
  status, management, _ = req("/admin/realms/master/clients?"+
      urllib.parse.urlencode({"clientId":"realm-management"}),
      token=bootstrap_token, expected=(200,))
  if type(management) is not list or len(management) != 1:
    fail()
  management_id = management[0].get("id")
  if type(management_id) is not str:
    fail()
  roles = []
  for role_name in ("view-clients", "view-users"):
    role = exact_get("/admin/realms/master/clients/" + management_id +
        "/roles/" + role_name, bootstrap_token)
    if type(role) is not dict or role.get("name") != role_name or type(role.get("id")) is not str:
      fail()
    roles.append(role)
  req("/admin/realms/master/users/" + verifier_user_id + "/role-mappings/clients/"+
      management_id, method="POST", token=bootstrap_token, body=roles,
      expected=(204,))
  status, observed_roles, _ = req("/admin/realms/master/users/" + verifier_user_id +
      "/role-mappings/clients/" + management_id, token=bootstrap_token,
      expected=(200,))
  if type(observed_roles) is not list or len(observed_roles) != len(roles):
    fail()
  observed_bindings = []
  for role in observed_roles:
    if (type(role) is not dict or type(role.get("id")) is not str
        or type(role.get("name")) is not str):
      fail()
    observed_bindings.append((role["id"], role["name"]))
  if sorted(observed_bindings) != sorted((role["id"], role["name"]) for role in roles):
    fail()

  # Fail on an existing realm before creating anything at the owner name.
  status, _value, _ = req("/admin/realms/" + urllib.parse.quote(realm_name, safe=""),
      token=bootstrap_token, expected=(200, 404))
  if status != 404:
    fail()
  status, _value, location = req("/admin/realms", method="POST",
      token=bootstrap_token, body=realm, expected=(201,))
  if type(location) is not str:
    fail()
  realm_id = location.rsplit("/", 1)[-1]
  if realm_id != realm_name:
    fail()
  realm_readback = exact_get("/admin/realms/" + urllib.parse.quote(realm_name, safe=""),
      bootstrap_token)
  if (type(realm_readback) is not dict
      or realm_readback.get("realm") != realm_name
      or realm_readback.get("enabled") is not True
      or (realm_readback.get("attributes") or {}).get("io.decent.lifecycle.run-id") != RUN):
    fail()
  client_query = urllib.parse.urlencode({"clientId": target_client_id})
  status, matches, _ = req("/admin/realms/" + urllib.parse.quote(realm_name, safe="")+
      "/clients?" + client_query, token=bootstrap_token, expected=(200,))
  if type(matches) is not list or matches:
    fail()
  status, _value, location = req("/admin/realms/" + urllib.parse.quote(realm_name, safe="")+
      "/clients", method="POST", token=bootstrap_token, body=client, expected=(201,))
  if type(location) is not str:
    fail()
  app_client_id = location.rsplit("/", 1)[-1]
  app_client = exact_get("/admin/realms/" + urllib.parse.quote(realm_name, safe="")+
      "/clients/" + app_client_id, bootstrap_token)
  if (type(app_client) is not dict or app_client.get("clientId") != target_client_id
      or (app_client.get("attributes") or {}).get("io.decent.lifecycle.run-id") != RUN
      or app_client.get("publicClient") is not True
      or app_client.get("standardFlowEnabled") is not True):
    fail()

  print(json.dumps({"realm_id":realm_id,"client_id":app_client_id,
      "verifier_client_id":verifier_id,"verifier_user_id":verifier_user_id},
      sort_keys=True, separators=(",",":")))
except SystemExit:
  raise
except Exception:
  fail()
'''


def admin_rest_argv(*, network_id: str, image_id: str, secret_name: str,
                    run_id: str) -> list[str]:
  """Construct the one-shot helper invocation without embedding credentials."""
  if (type(network_id) is not str or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", network_id) is None
      or type(image_id) is not str or re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None
      or type(run_id) is not str or re.fullmatch(r"[0-9a-f]{32}", run_id) is None
      or secret_name != "issue74-bootstrap-admin"):
    raise ValueError("invalid helper invocation")
  return ["podman", "run", "--pull=never", "--rm", "--interactive",
      "--network", network_id, "--secret",
      f"{secret_name},target=/run/secrets/{secret_name},type=mount,uid=1000,gid=0,mode=0400",
      "--entrypoint", "python3", image_id, "-c", ADMIN_REST_HELPER, run_id]
