"""Source payload for the private, one-shot Issue #74 Admin REST helper.

The caller runs this program in the existing digest-pinned RP fixture image on
only the run-private Podman network. Its input is non-secret configuration on
stdin; credentials are read from a Podman secret mount and never emitted.
"""

import re

READINESS_LOGIN_STEPS = frozenset({
    "helper-execution", "input-validation", "bootstrap-token",
    "realm-readback", "user-create", "user-create-response",
    "password-reset", "user-readback", "required-actions-readback",
    "required-actions-clear", "issuer-validation", "rp-login-request",
    "rp-login-status-check", "rp-login-body-check", "rp-login-location-count",
    "rp-login-cookie-parse", "rp-login-cookie-policy",
    "authorization-request-validation", "issuer-auth-request",
    "login-form-validation", "credential-submit", "callback-validation",
    "callback-consume", "rp-outcome-validation", "result-validation",
})
READINESS_LOGIN_CATEGORIES = frozenset({
    "credential-unavailable", "http-status", "remote-timeout",
    "transport-failed", "connection-refused", "connection-reset", "tls-failed",
    "request-failed", "response-too-large", "invalid-json", "invalid-response",
    "invalid-input", "unexpected-response", "cookie-policy-mismatch",
    "rp-route-not-found", "issuer-metadata-rejected",
    "rp-flow-failed", "helper-execution-failed",
    "issuer-discovery-fetch-failed", "issuer-discovery-http-status",
    "issuer-discovery-invalid-json", "issuer-metadata-not-object",
    "issuer-identity-mismatch", "issuer-required-field-invalid",
    "issuer-configured-url-invalid", "issuer-endpoint-url-invalid",
    "issuer-endpoint-scheme-rejected", "issuer-endpoint-origin-mismatch",
    "issuer-endpoint-userinfo-rejected", "issuer-endpoint-query-fragment-rejected",
})
READINESS_LOGIN_FACTS = {
    "rp-login-status-check": frozenset({"body_bytes", "set_cookie_count", "location_count"}),
    "rp-login-body-check": frozenset({"body_bytes", "set_cookie_count", "location_count"}),
    "rp-login-location-count": frozenset({"body_bytes", "set_cookie_count", "location_count"}),
    "rp-login-cookie-parse": frozenset({"set_cookie_count"}),
    "rp-login-cookie-policy": frozenset({"rp_cookie_present", "rp_cookie_path_match"}),
    "authorization-request-validation": frozenset({"redirect_origin_match", "redirect_path_match"}),
    "credential-submit": frozenset({"body_bytes", "location_count"}),
    "callback-validation": frozenset({"callback_state_match", "callback_issuer_match"}),
    "rp-outcome-validation": frozenset({"body_bytes", "authenticated_marker_match"}),
}
READINESS_LOGIN_COUNT_FACTS = frozenset({"body_bytes", "set_cookie_count", "location_count"})
READINESS_LOGIN_BOOLEAN_FACTS = frozenset({
    "rp_cookie_present", "rp_cookie_path_match", "redirect_origin_match",
    "redirect_path_match", "callback_state_match", "callback_issuer_match",
    "authenticated_marker_match",
})


def validate_readiness_login_failure(value):
  """Return the exact allowlisted helper failure, or None if malformed."""
  if (type(value) is not dict or value.get("stage") != "readiness-login"
      or value.get("step") not in READINESS_LOGIN_STEPS
      or value.get("category") not in READINESS_LOGIN_CATEGORIES):
    return None
  result = {"stage": "readiness-login", "step": value["step"],
            "category": value["category"]}
  allowed = {"stage", "step", "category"}
  if "status" in value:
    status = value["status"]
    if (value["category"] not in ("http-status", "unexpected-response",
                                   "cookie-policy-mismatch", "credential-unavailable",
                                   "rp-route-not-found", "issuer-metadata-rejected",
                                   "issuer-discovery-fetch-failed", "issuer-discovery-http-status",
                                   "issuer-discovery-invalid-json", "issuer-metadata-not-object",
                                   "issuer-identity-mismatch", "issuer-required-field-invalid",
                                   "issuer-configured-url-invalid", "issuer-endpoint-url-invalid",
                                   "issuer-endpoint-scheme-rejected", "issuer-endpoint-origin-mismatch",
                                   "issuer-endpoint-userinfo-rejected",
                                   "issuer-endpoint-query-fragment-rejected")
        or type(status) is not int or not 100 <= status <= 599):
      return None
    result["status"] = status
    allowed.add("status")
  if value["category"] == "http-status" and "status" not in value:
    return None
  if "facts" in value:
    facts = value["facts"]
    permitted = READINESS_LOGIN_FACTS.get(value["step"])
    if (type(facts) is not dict or not facts or permitted is None
        or not set(facts).issubset(permitted)):
      return None
    for key, fact in facts.items():
      if key in READINESS_LOGIN_COUNT_FACTS:
        if type(fact) is not int or not 0 <= fact <= 1_048_577:
          return None
        if key != "body_bytes" and fact > 64:
          return None
      elif key in READINESS_LOGIN_BOOLEAN_FACTS:
        if type(fact) is not bool:
          return None
      else:
        return None
    result["facts"] = dict(facts)
    allowed.add("facts")
  if set(value) != allowed:
    return None
  return result

ADMIN_REST_HELPER = r'''import hashlib, hmac, json, os, sys, time
import urllib.error, urllib.parse, urllib.request

BASE = "http://keycloak:8080"
RUN = sys.argv[1]
SECRET_PATH = "/run/secrets/decent-keycloak-bootstrap-" + RUN

def fail():
  raise SystemExit("admin helper failed")

def admin_readback_failure(step, category, status=None, statuses=None):
  failure = {"stage":"temporary-admin-account-readback",
             "step":step,"category":category}
  if status is not None:
    failure["status"] = status
  if statuses is not None:
    failure.update(statuses)
  print(json.dumps({"admin_failure":failure},
      sort_keys=True,separators=(",",":")))
  raise SystemExit(0)

def readiness_failure(step, category, status=None, facts=None):
  steps = {"helper-execution", "input-validation", "bootstrap-token",
      "realm-readback", "user-create", "user-create-response", "password-reset",
      "user-readback", "required-actions-readback", "required-actions-clear",
      "issuer-validation", "rp-login-request", "rp-login-status-check",
      "rp-login-body-check", "rp-login-location-count", "rp-login-cookie-parse",
      "rp-login-cookie-policy", "authorization-request-validation",
      "issuer-auth-request", "login-form-validation", "credential-submit",
      "callback-validation", "callback-consume", "rp-outcome-validation",
      "result-validation"}
  categories = {"credential-unavailable", "http-status", "remote-timeout",
      "transport-failed", "connection-refused", "connection-reset", "tls-failed",
      "request-failed", "response-too-large", "invalid-json", "invalid-response",
      "invalid-input", "unexpected-response", "cookie-policy-mismatch",
      "rp-route-not-found", "issuer-metadata-rejected",
      "rp-flow-failed", "helper-execution-failed",
      "issuer-discovery-fetch-failed", "issuer-discovery-http-status",
      "issuer-discovery-invalid-json", "issuer-metadata-not-object",
      "issuer-identity-mismatch", "issuer-required-field-invalid",
      "issuer-configured-url-invalid", "issuer-endpoint-url-invalid",
      "issuer-endpoint-scheme-rejected", "issuer-endpoint-origin-mismatch",
      "issuer-endpoint-userinfo-rejected", "issuer-endpoint-query-fragment-rejected"}
  failure = {"stage":"readiness-login",
      "step":step if step in steps else "helper-execution",
      "category":category if category in categories else "helper-execution-failed"}
  status_categories = {"http-status", "unexpected-response", "cookie-policy-mismatch",
                       "credential-unavailable", "rp-route-not-found",
                       "issuer-metadata-rejected", "issuer-discovery-fetch-failed",
                       "issuer-discovery-http-status", "issuer-discovery-invalid-json",
                       "issuer-metadata-not-object", "issuer-identity-mismatch",
                       "issuer-required-field-invalid", "issuer-configured-url-invalid",
                       "issuer-endpoint-url-invalid", "issuer-endpoint-scheme-rejected",
                       "issuer-endpoint-origin-mismatch", "issuer-endpoint-userinfo-rejected",
                       "issuer-endpoint-query-fragment-rejected"}
  if status is not None:
    if type(status) is int and 100 <= status <= 599 and failure["category"] in status_categories:
      failure["status"] = status
    else:
      failure["step"] = "helper-execution"
      failure["category"] = "invalid-response"
  if failure["category"] == "http-status" and "status" not in failure:
    failure["step"] = "helper-execution"
    failure["category"] = "invalid-response"
  if facts is not None:
    facts_by_step = {
        "rp-login-status-check": {"body_bytes", "set_cookie_count", "location_count"},
        "rp-login-body-check": {"body_bytes", "set_cookie_count", "location_count"},
        "rp-login-location-count": {"body_bytes", "set_cookie_count", "location_count"},
        "rp-login-cookie-parse": {"set_cookie_count"},
        "rp-login-cookie-policy": {"rp_cookie_present", "rp_cookie_path_match"},
        "authorization-request-validation": {"redirect_origin_match", "redirect_path_match"},
        "credential-submit": {"body_bytes", "location_count"},
        "callback-validation": {"callback_state_match", "callback_issuer_match"},
        "rp-outcome-validation": {"body_bytes", "authenticated_marker_match"}}
    count_facts = {"body_bytes", "set_cookie_count", "location_count"}
    boolean_facts = {"rp_cookie_present", "rp_cookie_path_match",
        "redirect_origin_match", "redirect_path_match", "callback_state_match",
        "callback_issuer_match", "authenticated_marker_match"}
    allowed = facts_by_step.get(failure["step"], set())
    valid = type(facts) is dict and bool(facts) and set(facts).issubset(allowed)
    if valid:
      for key, value in facts.items():
        if key in count_facts:
          valid = type(value) is int and 0 <= value <= (1048577 if key == "body_bytes" else 64)
        elif key in boolean_facts:
          valid = type(value) is bool
        else:
          valid = False
        if not valid:
          break
    if valid:
      failure["facts"] = dict(facts)
    else:
      failure = {"stage":"readiness-login", "step":"helper-execution",
                 "category":"invalid-response"}
  print(json.dumps({"readiness_login_failure":failure},
      sort_keys=True,separators=(",",":")))
  raise SystemExit(0)

def req(path, *, method="GET", token=None, body=None, form=None,
        expected=None, failure_step=None, failure_stage=None,
        retry_connection_refused=False):
  def fail_request(category, status=None):
    if failure_stage == "readiness-login":
      readiness_failure(failure_step, category, status)
    if failure_step is not None:
      admin_readback_failure(failure_step, category, status)
    fail()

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
    try:
      raw = error.read(65537)
    finally:
      error.close()
    location = None
  except urllib.error.URLError as error:
    if retry_connection_refused and isinstance(error.reason, ConnectionRefusedError):
      raise ConnectionRefusedError from None
    category = ("remote-timeout" if isinstance(error.reason, TimeoutError)
                else "transport-failed")
    fail_request(category)
  except TimeoutError:
    fail_request("remote-timeout")
  except OSError:
    fail_request("transport-failed")
  except Exception:
    fail_request("request-failed")
  if len(raw) > 65536:
    fail_request("response-too-large")
  if status not in expected:
    if type(status) is int and 100 <= status <= 599:
      fail_request("http-status", status)
    fail_request("request-failed")
  if status in (200, 201):
    try:
      value = json.loads(raw.decode("utf-8")) if raw else None
    except Exception:
      fail_request("invalid-json")
  else:
    value = None
  return status, value, location

def token_once_with_status(client_id, secret, *, retry_connection_refused=False,
                           failure_stage=None, failure_step="token-acquisition"):
  status, value, _ = req("/realms/master/protocol/openid-connect/token",
      method="POST", form={"grant_type":"client_credentials",
      "client_id":client_id,"client_secret":secret},
      expected=(200, 400, 401, 404, 503), failure_step=failure_step,
      failure_stage=failure_stage,
      retry_connection_refused=retry_connection_refused)
  if status == 200 and type(value) is dict and type(value.get("access_token")) is str:
    return value["access_token"], status
  return None, status

def token_once(client_id, secret):
  value, _status = token_once_with_status(client_id, secret)
  return value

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

def exact_get(path, auth, expected_status=200, *, failure_step=None, failure_stage=None):
  status, value, _ = req(path, token=auth, expected=(200, 404),
      failure_step=failure_step, failure_stage=failure_stage)
  if status != expected_status:
    if failure_step is not None and type(status) is int and 100 <= status <= 599:
      if failure_stage == "readiness-login":
        readiness_failure(failure_step, "http-status", status)
      admin_readback_failure(failure_step, "http-status", status)
    fail()
  return value

action = None
try:
  config = json.loads(sys.stdin.buffer.read(32769).decode("utf-8"))
  if (type(config) is not dict
      or len(RUN) != 32 or any(ch not in "0123456789abcdef" for ch in RUN)):
    fail()
  action = config.get("action", "configure")
  bootstrap_client = "keycloakctl-bootstrap-admin-" + RUN
  with open(SECRET_PATH, "rb") as source:
    bootstrap_secret = source.read(4097).decode("utf-8")
  if not bootstrap_secret or "\n" in bootstrap_secret or "\r" in bootstrap_secret:
    fail()
  verifier_client = "keycloakctl-verifier-" + RUN
  derived_verifier_secret = derive_verifier_secret(bootstrap_secret)
  if action == "configure":
    bootstrap_token = token(bootstrap_client, bootstrap_secret)
    verifier_token = None
  else:
    bootstrap_token = None
    verifier_token = None
    bootstrap_status = None
    verifier_status = None
    try:
      for attempt in range(60):
        if bootstrap_token is None:
          try:
            bootstrap_token, bootstrap_status = token_once_with_status(
                bootstrap_client, bootstrap_secret,
                failure_stage="readiness-login" if action == "readiness-login" else None,
                failure_step="bootstrap-token" if action == "readiness-login" else "token-acquisition",
                retry_connection_refused=action in ("inspect", "teardown"))
          except ConnectionRefusedError:
            # Podman running does not mean Keycloak is listening yet.
            if attempt == 59:
              admin_readback_failure("token-acquisition", "transport-failed")
            time.sleep(1)
            continue
        if verifier_token is None:
          verifier_token, verifier_status = token_once_with_status(
              verifier_client, derived_verifier_secret)
        if ((action == "teardown" and
             (verifier_token is not None or bootstrap_token is not None))
            or (action != "teardown" and
                (bootstrap_token is not None or verifier_token is not None))):
          break
        time.sleep(1)
    except SystemExit as error:
      if type(error.code) is int and error.code == 0:
        raise
      if action == "inspect":
        admin_readback_failure("token-acquisition", "request-failed")
      raise
  if action == "readiness-login":
    if set(config) != {"action", "public_origin", "issuer", "client_id"}:
      readiness_failure("input-validation", "invalid-input")
    public_origin, issuer, client_id = (config.get("public_origin"),
        config.get("issuer"), config.get("client_id"))
    if any(type(value) is not str or not value for value in
           (public_origin, issuer, client_id)):
      readiness_failure("input-validation", "invalid-input")
    # Synthetic credentials stay inside this helper and the disposable realm.
    import secrets
    username = "issue74-" + secrets.token_hex(16)
    password = secrets.token_urlsafe(48)
    if bootstrap_token is None:
      readiness_failure("bootstrap-token", "credential-unavailable", bootstrap_status)
    realm_name = "r-" + RUN
    realm = exact_get("/admin/realms/" + urllib.parse.quote(realm_name, safe="/"),
        bootstrap_token, failure_step="realm-readback", failure_stage="readiness-login")
    if (type(realm) is not dict or realm.get("realm") != realm_name
        or (realm.get("attributes") or {}).get("io.decent.lifecycle.run-id") != RUN):
      readiness_failure("realm-readback", "invalid-response")
    _status, _value, location = req("/admin/realms/" +
        urllib.parse.quote(realm_name, safe="/") + "/users",
        method="POST", token=bootstrap_token,
        body={"username":username,"firstName":"Readiness","lastName":"Probe",
              "email":username+"@readiness.invalid","enabled":True,
              "emailVerified":True},
        expected=(201,), failure_step="user-create", failure_stage="readiness-login")
    if type(location) is not str or not location.rsplit("/", 1)[-1]:
      readiness_failure("user-create-response", "invalid-response")
    user_id = location.rsplit("/", 1)[-1]
    user_url = "/admin/realms/" + urllib.parse.quote(realm_name, safe="/") + "/users/" + urllib.parse.quote(user_id, safe="")
    try:
      req(user_url + "/reset-password", method="PUT", token=bootstrap_token,
          body={"type":"password","value":password,"temporary":False},
          expected=(204,), failure_step="password-reset", failure_stage="readiness-login")
      created_user = exact_get(user_url, bootstrap_token,
          failure_step="user-readback", failure_stage="readiness-login")
      if type(created_user) is not dict or created_user.get("id") != user_id:
        readiness_failure("user-readback", "invalid-response")
      required_actions = created_user.get("requiredActions", [])
      if type(required_actions) is not list:
        readiness_failure("required-actions-readback", "invalid-response")
      if required_actions:
        req(user_url, method="PUT", token=bootstrap_token,
            body={"id": user_id, "requiredActions": []}, expected=(204,),
            failure_step="required-actions-clear", failure_stage="readiness-login")
        created_user = exact_get(user_url, bootstrap_token,
            failure_step="required-actions-readback", failure_stage="readiness-login")
        if (type(created_user) is not dict or created_user.get("id") != user_id
            or created_user.get("requiredActions")):
          readiness_failure("required-actions-readback", "invalid-response")
      from issue74_readiness import ReadinessFlowError, run_login
      try:
        result = run_login(public_origin, issuer, client_id, username, password)
      except ReadinessFlowError as error:
        readiness_failure(error.step, error.category, error.status, error.facts)
      except Exception:
        readiness_failure("helper-execution", "helper-execution-failed")
      if result != {"status":"authenticated"}:
        readiness_failure("result-validation", "invalid-response")
    except SystemExit:
      raise
    except Exception:
      readiness_failure("helper-execution", "helper-execution-failed")
    print('{"status":"authenticated"}')
    raise SystemExit(0)
  if action == "inspect":
    if set(config) != {"action", "client_id"} or config["client_id"] != bootstrap_client:
      fail()
    auth_token = bootstrap_token or verifier_token
    if auth_token is None:
      statuses = {key: value for key, value in (
          ("bootstrap_status", bootstrap_status),
          ("verifier_status", verifier_status))
          if type(value) is int and 100 <= value <= 599}
      admin_readback_failure("token-acquisition", "credential-unavailable",
                             statuses=statuses)
    query = urllib.parse.urlencode({"clientId": bootstrap_client})
    status, matches, _ = req("/admin/realms/master/clients?" + query,
        token=auth_token, expected=(200,), failure_step="client-query")
    if type(matches) is not list or len(matches) > 1:
      admin_readback_failure("client-query", "invalid-response")
    if not matches:
      print("null")
      raise SystemExit(0)
    client_id = matches[0].get("id")
    if type(client_id) is not str or not client_id:
      admin_readback_failure("client-query", "invalid-response")
    status, user, _ = req("/admin/realms/master/clients/" + client_id +
        "/service-account-user", token=auth_token, expected=(200,),
        failure_step="service-account-user-query")
    if type(user) is not dict or type(user.get("id")) is not str or not user["id"]:
      admin_readback_failure("service-account-user-query", "invalid-response")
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
  # Keycloak installs master-realm in master; realm-management is for non-master realms.
  management_client = "master-realm"
  status, management, _ = req("/admin/realms/master/clients?"+
      urllib.parse.urlencode({"clientId":management_client}),
      token=bootstrap_token, expected=(200,))
  if (type(management) is not list or len(management) != 1
      or type(management[0]) is not dict or management[0].get("clientId") != management_client):
    fail()
  management_id = management[0].get("id")
  if type(management_id) is not str or not management_id:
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
  if action == "readiness-login":
    readiness_failure("helper-execution", "helper-execution-failed")
  fail()
'''


def admin_rest_argv(*, network_id: str, image_id: str, secret_name: str,
                    run_id: str) -> list[str]:
  """Construct the one-shot helper invocation without embedding credentials."""
  from scripts import keycloakctl_bootstrap_secret
  if (type(network_id) is not str or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", network_id) is None
      or type(image_id) is not str or re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None
      or type(run_id) is not str or re.fullmatch(r"[0-9a-f]{32}", run_id) is None
      or secret_name != keycloakctl_bootstrap_secret.secret_name(run_id)):
    raise ValueError("invalid helper invocation")
  return ["podman", "run", "--pull=never", "--rm", "--interactive",
      "--network", network_id, "--secret",
      f"{secret_name},target=/run/secrets/{secret_name},type=mount,uid=1000,gid=0,mode=0400",
      "--entrypoint", "python3", image_id, "-c", ADMIN_REST_HELPER, run_id]
