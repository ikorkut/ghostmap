"""Tests for ghostmap.extractor (step 1 of D9) with synthetic JavaScript. No real main.js."""

import hashlib

import pytest

from ghostmap.collector import CollectedFile, CollectionResult
from ghostmap.extractor import (
    Piece,
    document_base,
    extract,
    normalize_route,
    normalize_url,
    resolve_relative,
    scan_source,
    to_pieces,
)
from ghostmap.models import Candidate, ExtractionResult

BASE = "http://127.0.0.1:3000/"
ORIGIN = ("http", "127.0.0.1", 3000)


def found(src: str) -> list:
    return scan_source(src, BASE).found


def one(src: str):
    results = [f for f in found(src) if f.category != "noise"]
    assert len(results) == 1, results
    return results[0]


def file(name: str, src: str) -> CollectedFile:
    body = src.encode()
    return CollectedFile(
        url=BASE + name,
        depth=0,
        referrer=BASE,
        discovered_by="script_src",
        status_code=200,
        content_type="text/javascript",
        size=len(body),
        sha256=hashlib.sha256(body).hexdigest(),
        content=body,
    )


def run(*files: CollectedFile) -> ExtractionResult:
    return extract(
        CollectionResult(
            base_url=BASE,
            index_status=200,
            index_size=0,
            index_sha256="0" * 64,
            index_html=b"",
            files=list(files),
            skipped=[],
            requests_used=1 + len(files),
        )
    )


def by_path(result: ExtractionResult, path: str, category: str | None = None) -> Candidate:
    matches = [c for c in result.candidates if c.path == path and (category is None or c.category == category)]
    assert len(matches) == 1, [(c.path, c.category) for c in result.candidates]
    return matches[0]


# --- pieces and normalisation -----------------------------------------------------------------


def test_pieces_kinds() -> None:
    assert to_pieces("L$.hostServer+`/a/`+t+'/b'") == [
        Piece("hostserver", "L$.hostServer"),
        Piece("text", "/a/"),
        Piece("dynamic", "t"),
        Piece("text", "/b"),
    ]
    assert to_pieces("`${this.host}/x`") == [Piece("host", "this.host"), Piece("text", "/x")]


def test_base_only_counts_first() -> None:
    assert to_pieces("`/a`+this.hostServer")[1] == Piece("dynamic", "this.hostServer")


def test_normalize_parameters_and_query() -> None:
    url = normalize_url(to_pieces("`${this.hostServer}/rest/basket/${t}/coupon/${i}`"), ORIGIN)
    assert (url.kind, url.path, url.parametric) == ("path", "/rest/basket/{param1}/coupon/{param2}", True)

    url = normalize_url(to_pieces("this.hostServer+`/rest/user/security-question?email=`+t"), ORIGIN)
    assert url.path == "/rest/user/security-question"
    assert [(q.name, q.kind, q.value) for q in url.query] == [("email", "dynamic", None)]
    assert url.parametric


def test_constant_query_value_kept() -> None:
    url = normalize_url(to_pieces("this.hostServer+`/api/Challenges/?key=nftMintChallenge`"), ORIGIN)
    assert url.path == "/api/Challenges/"
    assert [(q.name, q.kind, q.value) for q in url.query] == [("key", "constant", "nftMintChallenge")]
    assert not url.parametric


def test_secret_query_value_masked() -> None:
    url = normalize_url(to_pieces("`/rest/x?token=abc&jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghij`"), ORIGIN)
    assert [(q.name, q.kind, q.value) for q in url.query] == [("token", "masked", None), ("jwt", "masked", None)]


def test_url_query_value_not_masked() -> None:
    url = normalize_url([Piece("text", "./redirect?to=https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm")], ORIGIN)
    assert url.path == "/redirect"
    assert url.query[0].kind == "constant"


def test_slashes_and_trailing_slash() -> None:
    assert normalize_url(to_pieces("this.hostServer+`//rest//x/`"), ORIGIN).path == "/rest/x/"
    assert normalize_url(to_pieces("this.hostServer"), ORIGIN).path == "/"


@pytest.mark.parametrize(
    ("expression", "kind", "path"),
    [
        ("`https://www.example.com/a?x=`+e", "external", "https://www.example.com/a"),
        ("`//evil.com/x`", "external", "http://evil.com/x"),
        ("`http://127.0.0.1:3000/rest/x`", "path", "/rest/x"),
        ("`http://localhost:3000/rest/x`", "external", "http://localhost:3000/rest/x"),
        ("t+`/x`", "no_constant_prefix", ""),
        ("`relative/x`", "no_constant_prefix", ""),
        ("this.host+`/reviews`", "host_relative", "{unresolved}/reviews"),
        ("`${this.host}`", "host_relative", "{unresolved}"),
    ],
)
def test_normalize_kinds(expression: str, kind: str, path: str) -> None:
    url = normalize_url(to_pieces(expression), ORIGIN)
    assert (url.kind, url.path) == (kind, path)


def test_normalize_route_keeps_angular_names() -> None:
    assert normalize_route(["", "address/edit/:addressId"]) == ("/address/edit/{addressId}", True)
    assert normalize_route(["/coding-challenge", "\x00"]) == ("/coding-challenge/{param1}", True)
    assert normalize_route(["/privacy-security", "privacy-policy"]) == ("/privacy-security/privacy-policy", False)
    assert normalize_route([""]) == ("/", False)


# --- B / C / D: HTTP calls ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("src", "pattern", "method", "path"),
    [
        ("this.http.post(this.hostServer+`/rest/user/login`,e)", "B_hostserver_concat", "POST", "/rest/user/login"),
        ("this.http.get(`${this.hostServer}/rest/tags`).pipe(x)", "C_hostserver_template", "GET", "/rest/tags"),
        ("this.http.post(`${L$.hostServer}/rest/2fa/verify`,{a:1})", "C_hostserver_template", "POST", "/rest/2fa/verify"),
        ("this.http.put(this.hostServer+`/rest/continue-code/apply/`+e,{})", "D_dynamic_suffix", "PUT", "/rest/continue-code/apply/{param1}"),
        ("this.http.delete(`${this.hostServer}/rest/basket/${t}`)", "C_hostserver_template", "DELETE", "/rest/basket/{param1}"),
        ("this.http.patch(this.hostServer+'/api/x',b)", "B_hostserver_concat", "PATCH", "/api/x"),
        ("this.http.get(`/api/Static`)", "C_literal_template", "GET", "/api/Static"),
        ("this.http.get('/api/Static2')", "B_literal_path", "GET", "/api/Static2"),
    ],
)
def test_http_call_patterns(src: str, pattern: str, method: str, path: str) -> None:
    f = one(src)
    assert (f.category, f.pattern, f.http_method, f.path, f.confidence) == ("server_api", pattern, method, path, "high")


@pytest.mark.parametrize(
    "src",
    [
        "this.cookieService.get(`/rest/not-http`)",
        "this.translate.get(`TITLE`)",
        "this.form.get(`name`)",
        "this.httpClient.get(this.hostServer+`/x`)",
    ],
)
def test_non_http_calls_are_not_server_api(src: str) -> None:
    assert not [f for f in found(src) if f.category == "server_api" and f.confidence == "high"]


def test_external_http_call() -> None:
    f = one("this.http.get(`https://www.googleapis.com/oauth2/v1/userinfo?alt=json&access_token=`+e)")
    assert f.category == "external_url"
    assert f.path == "https://www.googleapis.com/oauth2/v1/userinfo"
    assert [(q.name, q.kind) for q in f.query] == [("alt", "constant"), ("access_token", "dynamic")]


# --- route array ---------------------------------------------------------------------------------

ROUTES = (
    "var kN=[{path:`administration`,component:og,canActivate:[ks]},"
    "{path:`address/edit/:addressId`,component:ae},"
    "{path:`privacy-security`,component:dg,children:[{path:`privacy-policy`,component:pp},{path:`passkeys`,component:pk}]},"
    "{path:``,component:home},"
    "{matcher:MN,component:zu},"
    "{path:`**`,component:Xs}];var sb=ul.forRoot(kN,{useHash:!0});"
)


def test_route_array() -> None:
    scan = scan_source(ROUTES, BASE)
    routes = sorted((f.path, f.parametric) for f in scan.found if f.category == "client_route")
    assert routes == [
        ("/", False),
        ("/address/edit/{addressId}", True),
        ("/administration", False),
        ("/privacy-security", False),
        ("/privacy-security/passkeys", False),
        ("/privacy-security/privacy-policy", False),
    ]
    assert all(f.pattern == "R_route_array" and f.confidence == "high" for f in scan.found if f.category == "client_route")
    assert [(f.path, f.noise_rule) for f in scan.found if f.category == "noise"] == [("**", "route_wildcard")]
    assert [pattern for _, pattern in scan.unextractable] == ["R_matcher"]


def test_inline_route_array() -> None:
    scan = scan_source("RouterModule.forChild([{path:`faucet`,component:F}])", BASE)
    assert [(f.path, f.pattern) for f in scan.found] == [("/faucet", "R_route_array")]


def test_route_object_outside_array_medium_confidence() -> None:
    f = one("const r={component:X,path:`lazy-page`};")
    assert (f.path, f.category, f.pattern, f.confidence) == ("/lazy-page", "client_route", "R_route_object", "medium")


def test_path_key_without_route_siblings_is_noise() -> None:
    scan = scan_source("this.opts=Object.assign({path:`/engine.io`,agent:!1,upgrade:!0},t)", BASE)
    assert [(f.path, f.category, f.noise_rule) for f in scan.found] == [("/engine.io", "noise", "library_path_option")]


# --- navigate / routerLink ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("src", "path", "pattern"),
    [
        ("this.router.navigate([`/search`])", "/search", "N_navigate"),
        ("this.router.navigate([`/coding-challenge`,t],{queryParams:{a:1}})", "/coding-challenge/{param1}", "N_navigate"),
        ("this.router.navigateByUrl(`/order-completion/`+id)", "/order-completion/{param1}", "N_navigate"),
        ("ry(`routerLink`,xT(`/address/edit/`,e.id))", "/address/edit/{param1}", "L_router_link"),
        ("[`mat-list-item`,``,`routerLink`,`/score-board`]", "/score-board", "L_router_link"),
    ],
)
def test_client_navigation(src: str, path: str, pattern: str) -> None:
    f = one(src)
    assert (f.category, f.path, f.pattern) == ("client_route", path, pattern)


@pytest.mark.parametrize(
    "src",
    ["this.router.navigateByUrl(t)", "this.router.navigate([`relative`])", "[`mat-icon-button`,``,3,`routerLink`]"],
)
def test_navigation_without_constant_route(src: str) -> None:
    assert not [f for f in found(src) if f.category == "client_route"]


# --- server pages ------------------------------------------------------------------------------------


def test_location_server_page() -> None:
    f = one("goToProfilePage(){window.location.replace(L$.hostServer+`/profile`)}")
    assert (f.category, f.path, f.pattern, f.http_method, f.confidence) == ("server_page", "/profile", "P_location", "GET", "high")


def test_location_external_and_dynamic() -> None:
    assert one("location.href=`https://accounts.google.com/o/oauth2/v2/auth`").category == "external_url"
    assert not found("this.windowRef.location.replace(`${B1}?client_id=${x}`)")


def test_href_server_page_with_constant_query() -> None:
    f = one("[`href`,`./redirect?to=https://github.com/juice-shop/juice-shop`]")
    assert (f.category, f.path, f.pattern) == ("server_page", "/redirect", "H_href")
    assert [(q.name, q.value) for q in f.query] == [("to", "https://github.com/juice-shop/juice-shop")]


def test_relative_href_in_a_compiled_template() -> None:
    f = one("[`id`,`x`,1,`c`],[`href`,`ftp/legal.md`,`aria-label`,`Link to the Terms of Use`]")
    assert (f.category, f.path, f.pattern, f.confidence) == ("server_page", "/ftp/legal.md", "H_href_relative", "medium")


def test_relative_href_resolves_against_the_document_base() -> None:
    src = "[`href`,`ftp/legal.md`]"
    assert [f.path for f in scan_source(src, BASE, "/app/").found] == ["/app/ftp/legal.md"]
    assert scan_source(src, BASE, None).found == []  # base on another origin: not resolved


@pytest.mark.parametrize(
    "src",
    [
        "3,`href`,`matTooltip`]",  # after a marker the strings are names, not values
        "[1,`badge`,3,`href`,`matTooltip`]",
        "[`target`,`_blank`,3,`href`,`matTooltip`]",
        "[1,`a`,`b`,3,`href`,`matTooltip`]",  # even position, but after a marker
        "[`title`,`href`,`docs/a.md`,`x`]",  # href is a value here, not a name
        "f(`href`,`docs/a.md`)",  # not an attribute array
        "[a,`href`,`docs/a.md`]",
    ],
)
def test_relative_href_only_as_a_name_value_pair(src: str) -> None:
    assert found(src) == []


@pytest.mark.parametrize(
    "value",
    ["mailto:a@b.c", "tel:123", "javascript:void(0)", "data:x", "//e.example/x", "../x", "a/../../x", "{{x}}", "a b",
     "#top", "?q=1", "", "docs/{{lang}}.md"],
)  # fmt: skip
def test_relative_href_refuses_what_is_not_a_plain_relative_path(value: str) -> None:
    assert resolve_relative(value, "/") is None
    assert found(f"[`href`,`{value}`]") == [] or found(f"[`href`,`{value}`]")[0].pattern != "H_href_relative"


@pytest.mark.parametrize(
    ("value", "base", "path"),
    [("docs/", "/", "/docs/"), ("a/./b?x=1", "/", "/a/b?x=1"), ("../x", "/app/", "/x"), ("x", "/a/b/", "/a/b/x")],
)
def test_resolve_relative(value: str, base: str, path: str) -> None:
    assert resolve_relative(value, base) == path


@pytest.mark.parametrize(
    ("base_href", "expected"),
    [("/", "/"), ("/app/", "/app/"), ("app/index.html", "/app/"), (None, "/"), ("", "/"),
     ("https://cdn.example/", None), ("http://127.0.0.1:3000/x/", "/x/")],
)  # fmt: skip
def test_document_base(base_href: str | None, expected: str | None) -> None:
    assert document_base("http://127.0.0.1:3000", base_href) == expected


def test_old_hrefs_are_unchanged_by_markers() -> None:
    assert one("[1,`a`,3,`href`,`/#/x`]").path == "/x"


def test_hash_route_href_is_client_route() -> None:
    f = one("[`href`,`/#/wallet-web3`]")
    assert (f.category, f.path) == ("client_route", "/wallet-web3")


def test_uploader_url() -> None:
    f = one("uploader=new Us({url:L$.hostServer+`/file-upload`,authToken:`Bearer x`})")
    assert (f.category, f.path, f.pattern, f.http_method, f.confidence) == ("server_api", "/file-upload", "U_uploader_url", "POST", "medium")


def test_url_option_not_uploader_has_unknown_method() -> None:
    f = one("cfg={a:1,url:this.hostServer+`/rest/config`}")
    assert (f.pattern, f.http_method) == ("U_url_option", None)


def test_url_option_relative_and_ignored_values() -> None:
    assert one("{url:`./redirect?to=https://etherscan.io/address/0x0f`}").pattern == "H_relative_url"
    assert not found("{url:i.imagePath,caption:i.caption}")
    assert not found("{url:``}")


def test_translation_prefix_suffix() -> None:
    f = one("Lu({prefix:`/assets/i18n/`,suffix:`.json`})")
    assert (f.category, f.path, f.parametric, f.pattern) == ("server_page", "/assets/i18n/{param1}.json", True, "I_prefix_suffix")


def test_translation_prefix_without_suffix_is_noise() -> None:
    scan = scan_source("{prefix:`/assets/i18n/`}", BASE)
    assert [(f.path, f.noise_rule) for f in scan.found] == [("/assets/i18n/", "prefix_only")]


# --- noise rules (sweep) -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("src", "rule"),
    [
        ("import{a}from`./chunk-ABC.js`", "module_file"),
        ("x=import(`./lazy.js`)", "module_file"),
        ("load(`/vendor/lib.mjs`)", "module_file"),
        ("t.path=t.path||`/socket.io`", "library_path_option"),
        ("mf(``,len,`/10`)", "ui_fraction"),
        ("mf(``,s,`/2`)", "ui_fraction"),
        ("e.charAt(0)===`/`", "bare_slash"),
        ("e=t.protocol+`//`+t.host", "bare_slash"),
        ("e=`https://`+e", "incomplete_url"),
        ("label=prefix+`/suffix`", "concat_fragment"),
        ("let r=this.host+`/submitKey`", "concat_fragment"),
        ("`/x`+suffix", "concat_fragment"),
    ],
)
def test_noise_rules(src: str, rule: str) -> None:
    scan = scan_source(src, BASE)
    assert [(f.category, f.noise_rule) for f in scan.found] == [("noise", rule)]


@pytest.mark.parametrize(
    ("src", "category"),
    [
        ("adminPath=`/rest/admin/application-version`", "server_api"),
        ("img=`/assets/public/images/logo.png`", "server_page"),
        ("tab=`/accounting`", "unclassified"),
        ("link=`https://owasp.org`", "external_url"),
        ("v=`/api/10`", "server_api"),
    ],
)
def test_sweep_without_context_is_low_confidence(src: str, category: str) -> None:
    f = one(src)
    assert (f.category, f.confidence, f.pattern) == (category, "low", "S_sweep")


def test_sweep_skips_strings_already_used_by_a_pattern() -> None:
    scan = scan_source("this.http.get(this.hostServer+`/rest/products`)", BASE)
    assert [f.pattern for f in scan.found] == ["B_hostserver_concat"]


def test_plain_text_and_regex_literals_are_ignored() -> None:
    assert found("msg=`Hello world`;s.replace(/\\/$/,``);a=b/c") == []


# --- service bases (D13): found wrong in the manual spot check, candidate #12 --------------------------


def service(name: str, body: str, base: str = "this.hostServer+`/api/Products`") -> str:
    """A minified Angular service class, as in pattern A."""
    return f"var {name}=(()=>{{class e{{http=p$1(iD);hostServer=L$.hostServer;host={base};{body}static fac=1}}return e}})();"


def test_service_base_is_server_api_not_noise() -> None:
    result = run(file("a.js", service("A", "find(t){return this.http.get(`${this.hostServer}/rest/products/search?q=${t}`)}")))
    c = by_path(result, "/api/Products")
    assert c.category == "server_api"
    assert c.service_base
    assert not c.unresolved
    assert c.extraction_confidence == "medium"
    assert c.http_methods == []
    assert c.probe_block_reasons == ["service_base_not_called"]
    assert not [n for n in result.candidates if n.category == "noise"]


def test_service_base_called_directly_merges_with_the_call() -> None:
    result = run(file("a.js", service("A", "get(){return this.http.get(this.host)}")))
    c = by_path(result, "/api/Products")
    assert (c.service_base, c.http_methods, c.probe_eligible) == (True, ["GET"], True)
    assert {s.pattern for s in c.sources} == {"A_service_base", "A_class_host"}


def test_service_base_written_as_template() -> None:
    result = run(file("a.js", service("A", "", base="`${L$.hostServer}/rest/passkey`")))
    assert by_path(result, "/rest/passkey").service_base


def test_service_base_outside_a_class_is_kept_as_unresolved() -> None:
    c = by_path(run(file("a.js", "host=this.hostServer+`/api/Products`;")), "/api/Products")
    assert (c.category, c.service_base, c.unresolved, c.extraction_confidence) == ("server_api", True, True, "low")
    assert c.unresolved_reasons == ["class_not_found"]
    assert not c.probe_eligible


def test_host_server_alone_is_not_a_service_base() -> None:
    result = run(file("a.js", service("A", "get(){return this.http.get(this.host+`/rest/x`)}", base="this.hostServer")))
    assert [c.path for c in result.candidates if c.category == "server_api"] == ["/rest/x"]


# --- pattern A: this.host per class (D3) ----------------------------------------------------------------


def test_this_host_uses_the_base_of_its_own_class() -> None:
    src = service("A", "del(t){return this.http.delete(`${this.host}/${t}`)}") + service(
        "B", "all(){return this.http.get(this.host+`/`)}", base="this.hostServer+`/api/Cards`"
    )
    result = run(file("a.js", src))
    deleted = by_path(result, "/api/Products/{param1}")
    assert (deleted.http_methods, deleted.extraction_confidence, deleted.probe_eligible) == (["DELETE"], "medium", False)
    listed = by_path(result, "/api/Cards/")
    assert (listed.http_methods, listed.extraction_confidence, listed.probe_eligible) == (["GET"], "medium", True)
    assert not [c for c in result.candidates if c.unresolved]


def test_this_host_before_the_assignment_is_resolved() -> None:
    src = "class e{get(){return this.http.get(this.host+`/x`)}host=this.hostServer+`/api/Late`}"
    assert by_path(run(file("a.js", src)), "/api/Late/x").http_methods == ["GET"]


def test_base_assigned_in_the_constructor() -> None:
    src = "class e{constructor(){this.host=L$.hostServer+`/api/C`}get(){return this.http.get(this.host+`/x`)}}"
    assert by_path(run(file("a.js", src)), "/api/C/x").extraction_confidence == "medium"


def test_inner_class_does_not_borrow_the_outer_base() -> None:
    src = "class e{host=this.hostServer+`/api/Outer`;make(){return class f{get(){return this.http.get(this.host+`/x`)}}}}"
    assert by_path(run(file("a.js", src)), "{unresolved}/x").unresolved_reasons == ["base_not_in_class"]


CALL = "get(){return this.http.get(this.host+`/x`)}"


@pytest.mark.parametrize(
    ("src", "reason"),
    [
        (CALL, "class_not_found"),
        ("class e extends b{" + CALL + "}", "base_not_in_class"),
        ("class e{go(){let host=this.hostServer+`/api/L`}" + CALL + "}", "base_not_in_class"),
        ("class e{host=config.url;" + CALL + "}", "base_not_readable"),
        ("class e{host=this.hostServer+`/api/A`;set(){this.host=this.hostServer+`/api/B`}" + CALL + "}", "several_bases_in_class"),
        ("class e{host=this.hostServer+`/api/A`;set(u){this.host=u}" + CALL + "}", "base_not_readable"),
        ("class e{host=this.hostServer+`/api/A`;" + CALL, "class_not_found"),  # class body never closes
    ],
)
def test_this_host_stays_unresolved(src: str, reason: str) -> None:
    c = by_path(run(file("a.js", src)), "{unresolved}/x")
    assert (c.unresolved, c.unresolved_reasons, c.extraction_confidence, c.probe_eligible) == (True, [reason], "low", False)


def test_bases_stay_visible_when_the_class_is_ambiguous() -> None:
    src = "class e{host=this.hostServer+`/api/A`;set(){this.host=this.hostServer+`/api/B`}" + CALL + "}"
    result = run(file("a.js", src))
    for path in ("/api/A", "/api/B"):
        c = by_path(result, path)
        assert (c.category, c.unresolved_reasons, c.probe_eligible) == ("server_api", ["several_bases_in_class"], False)


# --- pattern A: local variables (D3) ------------------------------------------------------------------


def test_local_variable_is_resolved_in_the_same_method() -> None:
    body = "submitKey(t){let r=this.host+`/submitKey`,n={privateKey:t};return this.http.post(r,n)}"
    result = run(file("a.js", service("A", body)))
    c = by_path(result, "/api/Products/submitKey")
    assert (c.http_methods, c.extraction_confidence, c.unresolved) == (["POST"], "medium", False)
    assert [s.pattern for s in c.sources] == ["A_local_variable"]
    assert not [n for n in result.candidates if n.category == "noise"]


def test_local_variable_as_second_declarator_with_suffix() -> None:
    body = "get(t){const n=1,r=this.host+`/a`;return this.http.get(r+`/b`)}"
    assert by_path(run(file("a.js", service("A", body))), "/api/Products/a/b").probe_eligible


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("get(t){return this.http.get(t)}", "variable_not_found"),
        ("a(){let r=this.host+`/a`}get(r){return this.http.get(r)}", "variable_not_found"),
        ("get(){if(x){let r=this.host+`/a`}return this.http.get(r)}", "variable_not_found"),
        ("get(){let r=this.host+`/a`;r=other;return this.http.get(r)}", "variable_ambiguous"),
        ("get(){let r=this.host+`/a`;return z.map(r=>{this.http.get(r)})}", "variable_ambiguous"),
        ("get(){let r=build();return this.http.get(r)}", "variable_not_constant"),
    ],
)
def test_local_variable_stays_unresolved(body: str, reason: str) -> None:
    c = by_path(run(file("a.js", service("A", body))), "{unresolved}")
    assert (c.unresolved_reasons, c.extraction_confidence, c.probe_eligible) == ([reason], "low", False)


# --- runtime params (D15) -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ("get(`/rest/x`,{params:e})", True),
        ("get(`/rest/x`,{responseType:`text`,params:{challenge:e}})", True),
        ("get(`/rest/x`,{params})", True),
        ("get(`/rest/x`,{'params':e})", True),
        ("get(`/rest/x`)", False),
        ("get(`/rest/x`,{responseType:`text`})", False),
        ("get(`/rest/x`,{context:{params:e}})", False),
        ("get(`/rest/x`,{headers:`params:`})", False),
        ("post(`/rest/x`,{params:e})", False),  # second argument of POST is the body
    ],
)
def test_runtime_params_are_recorded(call: str, expected: bool) -> None:
    c = by_path(run(file("a.js", f"this.http.{call}.pipe(x)")), "/rest/x")
    assert c.has_runtime_params is expected
    assert c.sources[0].has_runtime_params is expected


def test_runtime_params_note_is_serialised_without_invented_values() -> None:
    result = run(file("a.js", "this.http.get(`/rest/x`,{params:{challenge:e}})"))
    c = by_path(result, "/rest/x")
    assert c.request_target == "/rest/x"
    assert c.probe_eligible
    assert c.model_dump()["probe_notes"] == ["probe differs from the code's request: runtime params omitted"]


def test_no_note_when_the_code_also_calls_without_params() -> None:
    c = by_path(run(file("a.js", "this.http.get(`/rest/x`,{params:e});this.http.get(`/rest/x`)")), "/rest/x")
    assert c.has_runtime_params
    assert c.probe_notes == []


def test_no_note_when_nothing_is_probed() -> None:
    c = by_path(run(file("a.js", "this.http.get(`/rest/reset`,{params:e})")), "/rest/reset")
    assert (c.has_runtime_params, c.probe_eligible, c.probe_notes) == (True, False, [])


# --- fetch calls (D18) ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("call", "methods"),
    [
        ("fetch(`/rest/x`)", ["GET"]),
        ("window.fetch('/rest/x')", ["GET"]),
        ("fetch(`/rest/x`,{headers:h})", ["GET"]),
        ("fetch(`/rest/x`,{method:`post`,body:b})", ["POST"]),
        ("fetch(`/rest/x`,{'method':'DELETE'})", ["DELETE"]),
        ("fetch(`/rest/x`,{method:m})", []),  # known only at runtime
        ("fetch(`/rest/x`,options)", []),
        ("fetch(`/rest/x`,{...options})", []),
    ],
)
def test_fetch_method(call: str, methods: list[str]) -> None:
    c = by_path(run(file("a.js", f"async()=>{{await {call}}}")), "/rest/x")
    assert (c.category, c.http_methods, c.extraction_confidence) == ("server_api", methods, "high")
    assert [s.pattern for s in c.sources] == ["F_fetch"]


def test_fetch_with_dynamic_part_and_external_address() -> None:
    result = run(file("a.js", "fetch(`/rest/x/${id}`);fetch(`https://example.com/list.json`)"))
    assert by_path(result, "/rest/x/{param1}").probe_block_reasons == ["parametric"]
    assert by_path(result, "https://example.com/list.json").category == "external_url"


@pytest.mark.parametrize("src", ["this.fetch(`/rest/x`)", "class e{fetch(e,t){return 1}}", "prefetch(`/rest/x`)"])
def test_other_functions_called_fetch_are_not_fetch_calls(src: str) -> None:
    assert not [f for f in found(src) if f.pattern == "F_fetch" or f.unresolved_reason]


def test_one_call_without_params_removes_the_note() -> None:
    with_params = file("a.js", "this.http.get(`/rest/x`,{params:e})")
    without = file("b.js", "fetch(`/rest/x`)")
    assert by_path(run(with_params), "/rest/x").probe_notes != []
    assert by_path(run(with_params, without), "/rest/x").probe_notes == []


def test_post_without_params_does_not_remove_the_note() -> None:
    src = "this.http.get(`/rest/x`,{params:e});fetch(`/rest/x`,{method:`POST`})"
    assert by_path(run(file("a.js", src)), "/rest/x").probe_notes != []


# --- strings without context (D18) --------------------------------------------------------------------------


def test_string_without_context_is_unclassified_and_never_probed() -> None:
    c = by_path(run(file("a.js", "x=`/WO!_$dX$`;")), "/WO!_$dX$")
    assert (c.category, c.extraction_confidence) == ("unclassified", "low")
    assert c.probe_block_reasons == ["category_not_probeable"]


@pytest.mark.parametrize("names", [("a.js", "b.js"), ("b.js", "a.js")])
def test_string_equal_to_a_known_route_is_one_more_source(names: tuple[str, str]) -> None:
    sources = {"a.js": "this.router.navigate([`/search`])", "b.js": "tab=`/search`;"}
    result = run(*[file(name, sources[name]) for name in names])
    c = by_path(result, "/search")
    assert (c.category, c.extraction_confidence) == ("client_route", "high")
    assert {s.pattern for s in c.sources} == {"N_navigate", "S_sweep"}


@pytest.mark.parametrize("word", ["path", "url", "prefix", "matcher"])
def test_error_text_is_not_an_object_key(word: str) -> None:
    src = f"if(!u)throw new RangeError(`Invalid {word}: `+s);if(a==`/`)r.push(u[0]==`*`?``:u[0]);b=`)`;"
    result = run(file("a.js", src))
    assert [c.category for c in result.candidates if c.category != "noise"] == []
    assert result.unextractable == []
    assert (result.stats.expressions_read, result.stats.expressions_unreadable) == (0, 0)


def test_object_key_after_whitespace_is_still_found() -> None:
    assert by_path(run(file("a.js", "x={\n  path: `lazy`, component: c}")), "/lazy").category == "client_route"


# --- whole extraction: merge, sources, redirect rule, stats ---------------------------------------------------------


def test_merge_keeps_all_sources_and_methods() -> None:
    result = run(
        file("a.js", "this.http.get(this.hostServer+`/rest/deluxe-membership`)"),
        file("b.js", "\n\nthis.http.post(this.hostServer+`/rest/deluxe-membership`,{})"),
    )
    c = by_path(result, "/rest/deluxe-membership")
    assert c.http_methods == ["GET", "POST"]
    assert [(s.file_url, s.line, s.http_method) for s in c.sources] == [
        (BASE + "a.js", 1, "GET"),
        (BASE + "b.js", 3, "POST"),
    ]
    assert c.probe_eligible  # GET is one of the methods (D5)


def test_merge_takes_highest_confidence() -> None:
    result = run(file("a.js", "x=`/rest/tags`;this.http.get(`${this.hostServer}/rest/tags`)"))
    assert by_path(result, "/rest/tags").extraction_confidence == "high"


def test_same_path_different_category_stays_separate() -> None:
    result = run(file("a.js", "location.replace(L$.hostServer+`/profile`);this.router.navigate([`/profile`])"))
    assert by_path(result, "/profile", "server_page")
    assert by_path(result, "/profile", "client_route")


def test_every_redirect_variant_from_the_code_is_eligible() -> None:
    """D11, changed (B): each constant `to` value of the code; GhostMap invents none."""
    result = run(
        file(
            "a.js",
            "[`href`,`./redirect?to=https://github.com/juice-shop/juice-shop`],"
            "[`href`,`./redirect?to=https://owasp.org`],{url:`./redirect?to=https://example.org/x`}",
        )
    )
    redirects = [c for c in result.candidates if c.path == "/redirect"]
    assert sorted(c.request_target for c in redirects if c.probe_eligible) == [
        "/redirect?to=https://example.org/x", "/redirect?to=https://github.com/juice-shop/juice-shop",
        "/redirect?to=https://owasp.org",
    ]  # fmt: skip
    assert not any("redirect_variant_inventory_only" in c.probe_block_reasons for c in redirects)


def test_a_redirect_value_from_runtime_stays_blocked() -> None:
    result = run(file("a.js", "{url:`./redirect?to=${this.target}`}"))
    redirects = [c for c in result.candidates if c.path == "/redirect"]
    assert redirects and not any(c.probe_eligible for c in redirects)


def test_unextractable_matcher_record() -> None:
    result = run(file("a.js", ROUTES))
    assert [(u.pattern, u.note) for u in result.unextractable] == [("R_matcher", "detected but path not extractable")]


def test_snippet_is_short_and_masked() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijk"
    src = "a" * 300 + f"t=`{jwt}`;mail=`admin@juice-sh.op`;this.http.get(this.hostServer+`/rest/x`)" + "b" * 300
    snippet = by_path(run(file("a.js", src)), "/rest/x").sources[0].snippet
    assert len(snippet) <= 200
    assert jwt not in snippet
    assert "admin@juice-sh.op" not in snippet


def test_stats_count_unreadable_expressions() -> None:
    result = run(file("a.js", "this.http.get(this.hostServer+`/ok`);this.http.get(`unterminated"))
    assert result.stats.files_scanned == 1
    assert result.stats.expressions_read >= 2
    assert result.stats.expressions_unreadable == 1


def test_result_serialisation_has_no_file_content() -> None:
    # Only short snippets around findings are kept; code far away from any finding is never serialised.
    src = "this.http.get(this.hostServer+`/rest/x`);" + " " * 500 + "var CONTENT_FAR_AWAY=1;"
    as_json = run(file("a.js", src)).model_dump_json()
    assert "/rest/x" in as_json
    assert "CONTENT_FAR_AWAY" not in as_json


# --- parent folders (D30)


def _extraction(*sources: str):
    from ghostmap.collector import CollectedFile, CollectionResult

    files = [
        CollectedFile(
            url=f"{BASE}f{n}.js", depth=0, referrer=BASE, discovered_by="script_src", status_code=200,
            content_type="text/javascript", size=1, sha256=str(n), content=src.encode(),
        )  # fmt: skip
        for n, src in enumerate(sources)
    ]
    collection = CollectionResult(
        base_url=BASE, index_status=200, index_size=0, index_sha256="i", index_html=b"", files=files, skipped=[],
        requests_used=1,
    )  # fmt: skip
    return extract(collection)


def _derived(extraction, approved=lambda target: True) -> dict:
    from ghostmap.extractor import with_parent_folders

    return {
        c.path: c for c in with_parent_folders(extraction, approved).candidates
        if any(s.pattern == "D_parent_folder" for s in c.sources)
    }  # fmt: skip


def test_the_parent_folder_of_an_approved_file() -> None:
    derived = _derived(_extraction("[`href`,`ftp/legal.md`]"), lambda target: target == "/ftp/legal.md")
    folder = derived["/ftp/"]
    assert (folder.category, folder.extraction_confidence, folder.parametric, folder.probe_eligible) == (
        "server_page", "low", False, True
    )  # fmt: skip
    assert folder.sources[0].file_url.endswith("f0.js") and folder.sources[0].offset > 0


def test_no_folder_from_a_file_that_is_not_approved() -> None:
    extraction = _extraction("[`href`,`ftp/legal.md`]", "[`href`,`assets/images/a.png`]")
    assert set(_derived(extraction, lambda target: target == "/ftp/legal.md")) == {"/ftp/"}
    assert _derived(extraction, lambda target: False) == {}


@pytest.mark.parametrize(
    "src",
    [
        "[`href`,`legal.md`]",  # a file in the root: its folder is "/"
        "[`href`,`ftp/readme`]",  # no extension: not a file
        "[`href`,`ftp/.hidden`]",  # only a dot name
        "this.http.get(`/rest/x/${id}.json`)",  # parametric
        "this.http.get(`/rest/data.json?a=1`)",  # with a query
        "location.href=`https://other.example/a/b.md`",  # external
        "RouterModule.forChild([{path:`docs/a.md`,component:A}])",  # client route
    ],
)
def test_no_parent_folder(src: str) -> None:
    assert _derived(_extraction(src)) == {}


def test_one_level_only_and_not_twice() -> None:
    extraction = _extraction("[`href`,`a/b/c.md`]", "[`href`,`a/b/d.md`]")
    assert set(_derived(extraction)) == {"/a/b/"}  # never /a/
    assert len(_derived(extraction)["/a/b/"].sources) == 1


def test_a_known_folder_is_not_added_again() -> None:
    extraction = _extraction("[`href`,`ftp/legal.md`]", "[`href`,`/ftp/`]")
    assert _derived(extraction) == {}
