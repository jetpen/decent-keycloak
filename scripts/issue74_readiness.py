"""One-shot HTTP user-agent for the disposable readiness OIDC login flow.

This module is an application-path driver, not qualification evidence. Credentials
are accepted only as call arguments and are never included in results or errors.
"""
from __future__ import annotations

from html.parser import HTMLParser
from http.cookies import SimpleCookie
import http.client
import ipaddress
import json
import re
import ssl
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_MAX_BODY = 1_048_576
_TIMEOUT = 8


class ReadinessFlowError(RuntimeError):
  """Fixed, value-free failure for the readiness user-agent."""
  def __init__(self, message, *, step=None, category="rp-flow-failed",
               status=None, facts=None):
    super().__init__(message)
    self.step = step
    self.category = category
    self.status = status
    self.facts = facts


class _FormParser(HTMLParser):
  def __init__(self):
    super().__init__(convert_charrefs=True)
    self.forms = []
    self.form = None
  def handle_starttag(self, tag, attrs):
    values = {}
    for key, value in attrs:
      if key in values:
        raise ReadinessFlowError("malformed login form")
      values[key] = value or ""
    if tag.lower() == "form":
      if self.form is not None:
        raise ReadinessFlowError("malformed login form")
      self.form = {"attrs": values, "fields": []}
      self.forms.append(self.form)
    elif tag.lower() == "input" and self.form is not None:
      self.form["fields"].append(values)
  def handle_endtag(self, tag):
    if tag.lower() == "form":
      if self.form is None:
        raise ReadinessFlowError("malformed login form")
      self.form = None


def _origin(value: str) -> tuple[str, str, int]:
  try:
    parts = urlsplit(value)
    port = parts.port
  except (ValueError, AttributeError):
    raise ReadinessFlowError("invalid configured origin") from None
  if (parts.scheme not in ("https", "http") or not parts.hostname or not parts.netloc
      or parts.username is not None or parts.password is not None or parts.path not in ("", "/")
      or parts.query or parts.fragment):
    raise ReadinessFlowError("invalid configured origin")
  try:
    ip = ipaddress.ip_address(parts.hostname)
  except ValueError:
    ip = None
  if parts.scheme == "http" and not (ip and ip.is_loopback):
    raise ReadinessFlowError("invalid configured origin")
  return parts.scheme, parts.hostname.lower(), port or (443 if parts.scheme == "https" else 80)


def _url(value: str, origin: tuple[str, str, int], paths: set[str], *,
         allow_action_suffix: bool = False) -> tuple[str, str, str, str]:
  try:
    parts = urlsplit(value)
    actual = _origin(urlunsplit((parts.scheme, parts.netloc, "", "", "")))
  except (ValueError, ReadinessFlowError):
    raise ReadinessFlowError("unexpected flow URL") from None
  path_allowed = parts.path in paths
  if allow_action_suffix and len(paths) == 1:
    expected = next(iter(paths))
    prefix = expected + "/"
    suffix = parts.path[len(prefix):] if parts.path.startswith(prefix) else ""
    path_allowed = parts.path == expected or (bool(suffix) and len(suffix) <= 256 and all(
        ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~" for ch in suffix))
  if (actual != origin or not path_allowed or parts.fragment
      or not parts.path.startswith("/")):
    raise ReadinessFlowError("unexpected flow URL")
  return parts.scheme, parts.netloc, parts.path, parts.query


def _request(url, *, method="GET", data=None, headers=None):
  scheme, authority, path, query = url
  target = path + ("?" + query if query else "")
  try:
    parts = urlsplit(f"{scheme}://{authority}")
    connection = (http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection)(
        parts.hostname, parts.port, timeout=_TIMEOUT)
    if headers:
      headers = {**headers, "Host": authority}
    connection.request(method, target, body=data, headers=headers or {})
    response = connection.getresponse()
    if response.getheader("Transfer-Encoding", "").lower() not in ("", "identity"):
      raise ReadinessFlowError("unexpected response encoding")
    length = response.getheader("Content-Length")
    if length is not None and (not length.isdigit() or int(length) > _MAX_BODY):
      raise ReadinessFlowError("response limit exceeded")
    body = response.read(_MAX_BODY + 1)
    if len(body) > _MAX_BODY:
      raise ReadinessFlowError("response limit exceeded")
    result = response.status, response.getheaders(), body
    connection.close()
    return result
  except ReadinessFlowError:
    raise
  except Exception as error:
    if isinstance(error, TimeoutError):
      category = "remote-timeout"
    elif isinstance(error, ssl.SSLError):
      category = "tls-failed"
    elif isinstance(error, ConnectionRefusedError):
      category = "connection-refused"
    elif isinstance(error, ConnectionResetError):
      category = "connection-reset"
    elif isinstance(error, OSError):
      category = "transport-failed"
    else:
      category = "request-failed"
    raise ReadinessFlowError("HTTP flow failed", category=category) from None


def _headers(headers, name):
  return [value for key, value in headers if key.lower() == name.lower()]


def _store_cookies(jar, headers, origin, *, cookie_host=None):
  host = (cookie_host or origin[1]).lower()
  for raw in _headers(headers, "Set-Cookie"):
    parsed = SimpleCookie()
    try:
      parsed.load(raw)
    except Exception:
      raise ReadinessFlowError("invalid browser cookie", category="invalid-response") from None
    if len(parsed) != 1:
      raise ReadinessFlowError("invalid browser cookie", category="invalid-response")
    name, morsel = next(iter(parsed.items()))
    domain = morsel["domain"].lstrip(".").lower()
    if domain and domain != host and not host.endswith("." + domain):
      raise ReadinessFlowError("invalid browser cookie", category="cookie-policy-mismatch")
    path = morsel["path"] or "/"
    if not path.startswith("/") or any(ch in path for ch in ("\\r", "\\n", ";")):
      raise ReadinessFlowError("invalid browser cookie", category="cookie-policy-mismatch")
    jar[(name, path)] = (morsel.value, bool(morsel["secure"]))


def _cookie_header(jar, scheme, path):
  selected = []
  for (name, cookie_path), (value, secure) in jar.items():
    matches = (path == cookie_path or path.startswith(cookie_path.rstrip("/") + "/")
               or cookie_path == "/")
    if matches and (scheme == "https" or not secure):
      selected.append((name, value))
  return "; ".join(f"{name}={value}" for name, value in selected)


def _request_cookie_headers(jar, url):
  scheme, _authority, path, _query = url
  cookie = _cookie_header(jar, scheme, path)
  return {"Cookie": cookie} if cookie else {}


def run_login(public_origin: str, expected_issuer: str, client_id: str,
              username: str, password: str) -> dict[str, str]:
  """Run the real RP login/callback using a Keycloak browser-form equivalent."""
  step = "input-validation"
  try:
    origin = _origin(public_origin)
    step = "issuer-validation"
    issuer = urlsplit(expected_issuer)
    run_issuer_path = re.fullmatch(r"/realms/r-[0-9a-f]{32}", issuer.path)
    login_origin = origin
    if run_issuer_path:
      rp_url = urlsplit("http://rp:8081")
      login_origin = ("http", rp_url.hostname, rp_url.port)
    if not isinstance(client_id, str) or not client_id or not isinstance(username, str) or not username or not isinstance(password, str) or not password:
      raise ReadinessFlowError("invalid flow input")
    issuer_origin = _origin(urlunsplit((issuer.scheme, issuer.netloc, "", "", "")))
    legacy_issuer_path = re.fullmatch(r"/keycloak/realms/[A-Za-z0-9._~-]+", issuer.path)
    run_issuer_path = re.fullmatch(r"/realms/r-[0-9a-f]{32}", issuer.path)
    if (issuer_origin != origin or issuer.query or issuer.fragment
        or not (legacy_issuer_path or run_issuer_path)
        or (run_issuer_path and origin[0] != "https")):
      raise ReadinessFlowError("unexpected issuer")
    rp_base = public_origin.rstrip("/")
    # Split-origin ingress exposes only the RP callback. Obtain the browser
    # transaction on the owned private network; all IdP/callback URLs stay HTTPS.
    login = (("http", "rp:8081", "/rp/login", "") if run_issuer_path else
             _url(rp_base + "/rp/login", origin, {"/rp/login"}))
    cookie_jar = {}
    step = "rp-login-request"
    status, headers, body = _request(login)
    login_host = login[1].split(":", 1)[0].lower()
    if run_issuer_path and login_host == "rp":
      login_host = "rp"
    response_facts = {
        "body_bytes": min(len(body), _MAX_BODY + 1),
        "set_cookie_count": min(len(_headers(headers, "Set-Cookie")), 64),
        "location_count": min(len(_headers(headers, "Location")), 64),
    }
    step = "rp-login-status-check"
    if status != 302:
      rejection_labels = _headers(headers, "X-Issue74-RP-Diagnostic")
      rejection_categories = {"route-not-found": "rp-route-not-found",
                              "issuer-metadata-rejected": "issuer-metadata-rejected"}
      rejection_categories.update({label: label for label in (
          "issuer-discovery-fetch-failed", "issuer-discovery-http-status",
          "issuer-discovery-invalid-json", "issuer-metadata-not-object",
          "issuer-identity-mismatch", "issuer-required-field-invalid",
          "issuer-configured-url-invalid", "issuer-endpoint-url-invalid",
          "issuer-endpoint-scheme-rejected", "issuer-endpoint-origin-mismatch",
          "issuer-endpoint-userinfo-rejected",
          "issuer-endpoint-query-fragment-rejected")})
      category = (rejection_categories[rejection_labels[0]]
          if status == 400 and len(rejection_labels) == 1
          and rejection_labels[0] in rejection_categories else "http-status")
      raise ReadinessFlowError("unexpected RP login response", step=step,
          category=category, status=status, facts=response_facts)
    step = "rp-login-body-check"
    if body:
      raise ReadinessFlowError("unexpected RP login response", step=step,
          category="unexpected-response", status=status, facts=response_facts)
    step = "rp-login-location-count"
    locations = _headers(headers, "Location")
    if len(locations) != 1:
      raise ReadinessFlowError("unexpected RP login response", step=step,
          category="unexpected-response", status=status, facts=response_facts)
    step = "rp-login-cookie-parse"
    try:
      _store_cookies(cookie_jar, headers, login_origin, cookie_host=login_host)
    except ReadinessFlowError as error:
      error.step = step
      error.status = status
      error.facts = {"set_cookie_count": response_facts["set_cookie_count"]}
      raise
    step = "rp-login-cookie-policy"
    rp_cookies = [item for item in cookie_jar if item[0] == "rp_browser"]
    rp_cookie_present = bool(rp_cookies)
    rp_cookie_path_match = rp_cookies == [("rp_browser", "/rp")]
    if not rp_cookie_path_match:
      raise ReadinessFlowError("unexpected RP browser state", step=step,
          category="cookie-policy-mismatch", status=status,
          facts={"rp_cookie_present": rp_cookie_present,
                 "rp_cookie_path_match": rp_cookie_path_match})
    location = locations[0]
    step = "authorization-request-validation"
    expected_auth_path = issuer.path + "/protocol/openid-connect/auth"
    try:
      auth_url = _url(location, origin, {expected_auth_path})
    except ReadinessFlowError:
      try:
        parts = urlsplit(location)
        observed_origin = _origin(urlunsplit((parts.scheme, parts.netloc, "", "", "")))
        origin_match = observed_origin == origin
        path_match = parts.path == expected_auth_path
      except (ValueError, ReadinessFlowError):
        origin_match = False
        path_match = False
      raise ReadinessFlowError("unexpected authorization request", step=step,
          category="unexpected-response", status=status,
          facts={"redirect_origin_match": origin_match,
                 "redirect_path_match": path_match}) from None
    auth_query = parse_qsl(auth_url[3], keep_blank_values=True)
    names = [k for k, _ in auth_query]
    values = dict(auth_query)
    expected_auth_keys = {"response_type", "client_id", "redirect_uri", "scope",
                          "state", "nonce", "code_challenge", "code_challenge_method"}
    issuer_client_data = None
    if run_issuer_path:
      issuer_client_data = {"redirect_uris": [rp_base + "/rp/callback"], "client_id": client_id}
      if values.get("client_data") != json.dumps(issuer_client_data,
          separators=(",", ":"), sort_keys=True):
        raise ReadinessFlowError("unexpected authorization request", step=step,
            category="unexpected-response", facts={
                "redirect_origin_match": True, "redirect_path_match": True})
    if (set(names) != expected_auth_keys | ({"client_data"} if issuer_client_data else set())
        or len(names) != len(expected_auth_keys) + (1 if issuer_client_data else 0)
        or (issuer_client_data is not None and values.get("client_data") != json.dumps(
            issuer_client_data, separators=(",", ":"), sort_keys=True))
        or values.get("response_type") != "code"
        or values.get("client_id") != client_id or values.get("redirect_uri") != rp_base + "/rp/callback"
        or values.get("scope") != "openid" or values.get("code_challenge_method") != "S256"
        or not values.get("state") or not values.get("nonce") or not values.get("code_challenge")):
      raise ReadinessFlowError("unexpected authorization request", step=step,
          category="unexpected-response", facts={
              "redirect_origin_match": True, "redirect_path_match": True})
    step = "issuer-auth-request"
    status, headers, body = _request(auth_url,
        headers=_request_cookie_headers(cookie_jar, auth_url))
    issuer_host = issuer.hostname.lower()
    step = "login-form-validation"
    _store_cookies(cookie_jar, headers, origin, cookie_host=issuer_host)
    if status != 200 or len(_headers(headers, "Location")):
      raise ReadinessFlowError("unexpected login form response")
    parser = _FormParser()
    parser.feed(body.decode("utf-8", "strict"))
    parser.close()
    if parser.form is not None or len(parser.forms) != 1:
      raise ReadinessFlowError("malformed login form")
    form = parser.forms[0]
    attrs = form["attrs"]
    method = attrs.get("method", "get").lower()
    action = attrs.get("action", "")
    if method != "post" or not action:
      raise ReadinessFlowError("malformed login form")
    fields = {}
    for item in form["fields"]:
      name = item.get("name")
      if not name or name in fields:
        raise ReadinessFlowError("malformed login form")
      fields[name] = (item.get("type", "text").lower(), item.get("value", ""))
    usernames = [n for n, (t, _) in fields.items() if n in ("username", "usernameOrEmail") and t != "password"]
    passwords = [n for n, (t, _) in fields.items() if t == "password"]
    if len(usernames) != 1 or len(passwords) != 1:
      raise ReadinessFlowError("malformed login form")
    form_url = _url(action, origin, {issuer.path + "/login-actions/authenticate"}, allow_action_suffix=True)
    form_query = parse_qsl(form_url[3], keep_blank_values=True)
    form_names = [name for name, _ in form_query]
    form_values_by_name = dict(form_query)
    if run_issuer_path:
      required = {"session_code", "execution", "client_id", "tab_id", "client_data"}
      if (set(form_names) != required or len(form_names) != len(required)
          or any(not form_values_by_name.get(name) for name in required)
          or form_values_by_name.get("client_id") != client_id):
        raise ReadinessFlowError("malformed login form")
    form_values = [(n, value) for n, (_t, value) in fields.items() if _t == "hidden"]
    form_values.extend((n, v) for n, v in ((usernames[0], username), (passwords[0], password)))
    post_headers = {"Content-Type": "application/x-www-form-urlencoded",
                    **_request_cookie_headers(cookie_jar, form_url)}
    step = "credential-submit"
    status, response_headers, post_body = _request(form_url, method="POST",
        data=urlencode(form_values).encode("utf-8"), headers=post_headers)
    credential_facts = {"body_bytes": min(len(post_body), _MAX_BODY + 1),
        "location_count": min(len(_headers(response_headers, "Location")), 64)}
    if status not in (302, 303):
      raise ReadinessFlowError("login was not accepted", step=step,
          category="http-status", status=status, facts=credential_facts)
    try:
      _store_cookies(cookie_jar, response_headers, origin)
    except ReadinessFlowError as error:
      error.step = step
      error.status = status
      error.facts = credential_facts
      raise
    if post_body or credential_facts["location_count"] != 1:
      raise ReadinessFlowError("login was not accepted", step=step,
          category="unexpected-response", status=status, facts=credential_facts)
    step = "callback-validation"
    callback = _url(_headers(response_headers, "Location")[0], origin, {"/rp/callback"})
    callback_query = parse_qsl(callback[3], keep_blank_values=True)
    callback_names = [k for k, _ in callback_query]
    callback_values = dict(callback_query)
    required_callback_names = {"code", "state"}
    allowed_callback_names = required_callback_names | {"iss", "session_state"}
    state_match = callback_values.get("state") == values["state"]
    issuer_match = "iss" not in callback_values or callback_values["iss"] == expected_issuer
    if (len(callback_names) != len(set(callback_names))
        or not required_callback_names.issubset(callback_names)
        or not set(callback_names).issubset(allowed_callback_names)
        or not callback_values.get("code") or not state_match
        or not issuer_match
        or ("session_state" in callback_values and
            (not callback_values["session_state"] or len(callback_values["session_state"]) > 4096))):
      raise ReadinessFlowError("unexpected RP callback", step=step,
          category="unexpected-response", facts={
              "callback_state_match": state_match,
              "callback_issuer_match": issuer_match})
    step = "callback-consume"
    status, _callback_headers, outcome = _request(callback,
        headers=_request_cookie_headers(cookie_jar, callback))
    step = "rp-outcome-validation"
    if status != 200 or outcome != b"authenticated":
      raise ReadinessFlowError("RP authentication outcome rejected", step=step,
          category="http-status" if status != 200 else "unexpected-response",
          status=status, facts={"body_bytes": min(len(outcome), _MAX_BODY + 1),
              "authenticated_marker_match": outcome == b"authenticated"})
    return {"status": "authenticated"}
  except ReadinessFlowError as error:
    if error.step is None:
      error.step = step
    raise
  except Exception:
    raise ReadinessFlowError("readiness flow failed", step=step) from None


__all__ = ["ReadinessFlowError", "run_login"]
