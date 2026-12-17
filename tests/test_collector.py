"""Tests for ghostmap.collector with synthetic HTML and JavaScript. No real main.js, no network.

respx runs with its default settings: a request without a mocked route raises an error,
so "never requested" is checked both by route call counts and by that default.
"""

import hashlib
import json

import httpx
import pytest
import respx

from ghostmap.collector import (
    CollectedFile,
    CollectionResult,
    CollectorError,
    CollectorLimits,
    collect,
    find_base_href,
    find_index_sources,
    find_js_imports,
)
from ghostmap.http import GhostMapClient
from ghostmap.scope import OutOfScopeError, RateLimiter, RequestBudget, ScopeGuard

BASE = "http://127.0.0.1:3000/"
JS = "application/javascript; charset=UTF-8"


def html(*tags: str) -> str:
    return "<!doctype html><html><head>" + "".join(tags) + "</head><body></body></html>"


def mock_index(body: str, status: int = 200) -> respx.Route:
    return respx.get(BASE).mock(return_value=httpx.Response(status, headers={"Content-Type": "text/html"}, text=body))


def mock_js(path: str, body: str = "", content_type: str = JS, status: int = 200) -> respx.Route:
    return respx.get(BASE + path).mock(
        return_value=httpx.Response(status, headers={"Content-Type": content_type}, text=body)
    )


def make_client(budget: int = 150) -> GhostMapClient:
    guard = ScopeGuard(budget=RequestBudget(limit=budget), rate_limiter=RateLimiter(delay=0))
    return GhostMapClient(guard=guard)


def run(limits: CollectorLimits | None = None, budget: int = 150) -> CollectionResult:
    with make_client(budget) as client:
        return collect(client, BASE, limits)


def urls(result: CollectionResult) -> list[str]:
    return [file.url for file in result.files]


def skipped(result: CollectionResult, reason: str) -> list[str]:
    return [s.resolved_url or s.reference for s in result.skipped if s.reason == reason]


# --- find_base_href ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("page", "expected"),
    [('<head><base href="/"></head>', "/"), ('<base href="/app/"><base href="/other/">', "/app/"),
     ('<base target="_blank">', None), ("<p>no base</p>", None),
     ('<base href="https://cdn.example/">', "https://cdn.example/")],
)  # fmt: skip
def test_base_href_is_the_first_one_as_written(page: str, expected: str | None) -> None:
    assert find_base_href(page) == expected


# --- find_index_sources ------------------------------------------------------------------


def test_index_sources_in_document_order() -> None:
    page = html(
        '<link rel="modulepreload" href="chunk-a.js">',
        '<link rel="stylesheet" href="styles.css">',
        '<script src="polyfills.js" type="module"></script>',
        "<script>console.log('inline')</script>",
        '<script type="module"></script>',
        '<script src="main.js" defer></script>',
    )
    assert find_index_sources(page) == [
        ("chunk-a.js", "modulepreload"),
        ("polyfills.js", "script_src"),
        ("main.js", "script_src"),
    ]


def test_modulepreload_in_rel_list() -> None:
    assert find_index_sources('<link rel="MODULEPRELOAD prefetch" href="x.js">') == [("x.js", "modulepreload")]


# --- find_js_imports ---------------------------------------------------------------------------


def test_import_forms_and_quote_styles() -> None:
    source = (
        'import{a as b}from"./one.js";'
        "import './two.js';"
        "export*from`./three.mjs`;"
        'export { x } from "./four.js";'
        "const m=()=>import(`./five.js`);"
        "import( './six.js' );"
    )
    assert find_js_imports(source) == [
        ("./one.js", "static_import", True),
        ("./two.js", "static_import", True),
        ("./three.mjs", "static_import", True),
        ("./four.js", "static_import", True),
        ("./five.js", "dynamic_import", True),
        ("./six.js", "dynamic_import", True),
    ]


def test_non_literal_dynamic_imports() -> None:
    source = "import(`./lang-${code}.js`);import(name);import(base+'.js')"
    assert find_js_imports(source) == [
        ("./lang-${code}.js", "dynamic_import", False),
        ("name", "dynamic_import", False),
        ("base+'.js'", "dynamic_import", False),
    ]


def test_matches_across_string_literals_are_ignored() -> None:
    # Minified code: a string ending in "from" followed by concatenation looks like an import.
    source = "msg=`copied from`,a,`x`;t=`imported from`+t.name+`!`;Array.from(list)"
    assert find_js_imports(source) == []


# --- positive: collection ----------------------------------------------------------------------


@respx.mock
def test_collects_script_src_and_modulepreload_at_depth_zero() -> None:
    mock_index(html('<link rel="modulepreload" href="chunk-a.js">', '<script src="main.js"></script>'))
    mock_js("chunk-a.js", "var a=1;")
    mock_js("main.js", 'import"./chunk-a.js";')

    result = run()

    assert urls(result) == [BASE + "chunk-a.js", BASE + "main.js"]
    assert {f.discovered_by for f in result.files} == {"modulepreload", "script_src"}
    assert all(f.depth == 0 and f.referrer == BASE for f in result.files)
    assert result.requests_used == 3  # index + 2 files; chunk-a.js is not fetched twice


@respx.mock
def test_file_metadata() -> None:
    body = "console.log(1);"
    mock_index(html('<script src="main.js"></script>'))
    mock_js("main.js", body, content_type="text/javascript")

    file = run().files[0]

    assert file.status_code == 200
    assert file.content_type == "text/javascript"
    assert file.size == len(body)
    assert file.sha256 == hashlib.sha256(body.encode()).hexdigest()
    assert file.content == body.encode()


@respx.mock
def test_relative_absolute_and_query_sources() -> None:
    mock_index(
        html(
            '<script src="/js/a.js"></script>',
            '<script src="http://127.0.0.1:3000/b.js"></script>',
            '<script src="c.js?v=3#frag"></script>',
        )
    )
    mock_js("js/a.js")
    mock_js("b.js")
    respx.get(BASE + "c.js?v=3").mock(return_value=httpx.Response(200, headers={"Content-Type": JS}))

    assert urls(run()) == [BASE + "js/a.js", BASE + "b.js", BASE + "c.js?v=3"]


@respx.mock
def test_mjs_is_accepted() -> None:
    mock_index(html('<script type="module" src="app.mjs"></script>'))
    mock_js("app.mjs", "export const x=1;")
    assert urls(run()) == [BASE + "app.mjs"]


@respx.mock
def test_imports_resolve_against_importing_file() -> None:
    mock_index(html('<script src="js/main.js"></script>'))
    mock_js("js/main.js", 'import"./chunk.js";import"../root.js";')
    mock_js("js/chunk.js")
    mock_js("root.js")
    assert urls(run()) == [BASE + "js/main.js", BASE + "js/chunk.js", BASE + "root.js"]


# --- import chain and depth limit ---------------------------------------------------------------


@respx.mock
def test_import_chain_respects_depth_limit() -> None:
    mock_index(html('<script src="main.js"></script>'))
    mock_js("main.js", 'import"./a.js";')
    mock_js("a.js", "import(`./b.js`);")
    mock_js("b.js", 'export*from"./c.js";')
    c_route = mock_js("c.js")

    result = run()

    assert [(f.url, f.depth, f.discovered_by) for f in result.files] == [
        (BASE + "main.js", 0, "script_src"),
        (BASE + "a.js", 1, "static_import"),
        (BASE + "b.js", 2, "dynamic_import"),
    ]
    assert result.files[2].referrer == BASE + "a.js"
    assert skipped(result, "depth_limit") == [BASE + "c.js"]
    assert c_route.call_count == 0


@respx.mock
def test_custom_depth_zero_fetches_no_imports() -> None:
    mock_index(html('<script src="main.js"></script>'))
    mock_js("main.js", 'import"./a.js";')
    result = run(CollectorLimits(max_depth=0))
    assert urls(result) == [BASE + "main.js"]
    assert skipped(result, "depth_limit") == [BASE + "a.js"]


# --- file limit ------------------------------------------------------------------------------------


@respx.mock
def test_file_limit_with_default_limits() -> None:
    chunks = [f"chunk-{n:02d}.js" for n in range(30)]
    mock_index(html('<script src="main.js"></script>'))
    mock_js("main.js", "".join(f'import"./{name}";' for name in chunks))
    routes = [mock_js(name) for name in chunks]

    result = run()

    assert result.requests_used == 25  # index + main.js + 23 chunks
    assert len(result.files) == 24
    assert sum(route.call_count for route in routes) == 23
    assert skipped(result, "file_limit") == [BASE + name for name in chunks[23:]]


@respx.mock
def test_breadth_first_keeps_shallow_files_when_limit_hit() -> None:
    mock_index(html('<script src="a.js"></script>', '<script src="b.js"></script>'))
    mock_js("a.js", 'import"./deep.js";')
    mock_js("b.js")
    deep = mock_js("deep.js")

    result = run(CollectorLimits(max_requests=3))

    assert urls(result) == [BASE + "a.js", BASE + "b.js"]
    assert skipped(result, "file_limit") == [BASE + "deep.js"]
    assert deep.call_count == 0


# --- cross origin and other references that are never fetched ----------------------------------------------------


@respx.mock
@pytest.mark.parametrize(
    "src",
    [
        "http://cdn.example.com/x.js",
        "https://127.0.0.1:3000/x.js",
        "http://127.0.0.1:3001/x.js",
        "http://localhost:3000/x.js",
        "//evil.com/x.js",
    ],
)
def test_cross_origin_script_is_never_requested(src: str) -> None:
    mock_index(html(f'<script src="{src}"></script>'))
    result = run()
    assert result.files == []
    assert [s.reason for s in result.skipped] == ["cross_origin"]
    assert result.requests_used == 1  # unmocked requests would raise, so none was sent


@respx.mock
def test_cross_origin_import_is_never_requested() -> None:
    mock_index(html('<script src="main.js"></script>'))
    mock_js("main.js", 'import"https://cdn.example.com/lib.js";import(`http://localhost:3000/x.js`);')
    result = run()
    assert skipped(result, "cross_origin") == ["https://cdn.example.com/lib.js", "http://localhost:3000/x.js"]


@respx.mock
def test_non_js_bare_and_non_literal_references() -> None:
    mock_index(html('<script src="main.js"></script>', '<script src="data.json"></script>'))
    mock_js("main.js", 'import"./style.css";import"lodash";import(`./i18n/${lang}.js`);')

    result = run()

    assert urls(result) == [BASE + "main.js"]
    assert skipped(result, "not_js") == [BASE + "data.json", BASE + "style.css"]
    assert skipped(result, "bare_specifier") == ["lodash"]
    assert skipped(result, "non_literal_import") == ["./i18n/${lang}.js"]


# --- cycles and duplicates ------------------------------------------------------------------------------


@respx.mock
def test_cyclic_and_self_imports_terminate() -> None:
    mock_index(html('<script src="a.js"></script>'))
    a = mock_js("a.js", 'import"./b.js";import"./a.js";')
    b = mock_js("b.js", 'import"./a.js";import"./b.js";')

    result = run()

    assert urls(result) == [BASE + "a.js", BASE + "b.js"]
    assert a.call_count == 1
    assert b.call_count == 1
    assert result.skipped == []


@respx.mock
def test_shared_chunk_is_fetched_once() -> None:
    mock_index(html('<script src="a.js"></script>', '<script src="b.js"></script>'))
    mock_js("a.js", 'import"./shared.js";')
    mock_js("b.js", 'import"./shared.js#x";')
    shared = mock_js("shared.js")

    result = run()

    assert shared.call_count == 1
    assert urls(result).count(BASE + "shared.js") == 1


# --- soft-404 and bad responses ---------------------------------------------------------------------------


@respx.mock
def test_missing_chunk_served_as_html_is_not_collected() -> None:
    # A single-page app answers a missing file with index.html and status 200.
    page = html('<script src="main.js"></script>')
    mock_index(page)
    mock_js("main.js", 'import"./missing.js";')
    mock_js("missing.js", page, content_type="text/html; charset=UTF-8")

    result = run()

    assert urls(result) == [BASE + "main.js"]
    assert skipped(result, "unexpected_content_type") == [BASE + "missing.js"]
    assert "text/html" in result.skipped[0].detail


@respx.mock
@pytest.mark.parametrize(
    "content_type",
    [
        "application/javascript",
        "text/javascript",
        "application/x-javascript",
        "text/ecmascript",
        "application/ecmascript",
        "Text/JavaScript; charset=utf-8",
        "application/x-javascript; charset=UTF-8",
        "text/ecmascript;charset=utf-8",
    ],
)
def test_javascript_content_types_accepted(content_type: str) -> None:
    mock_index(html('<script src="main.js"></script>'))
    mock_js("main.js", content_type=content_type)
    assert len(run().files) == 1


@respx.mock
@pytest.mark.parametrize(
    "content_type", ["", "text/plain", "text/html", "application/json", "application/octet-stream", "text/jscript"]
)
def test_other_content_types_rejected(content_type: str) -> None:
    mock_index(html('<script src="main.js"></script>'))
    mock_js("main.js", content_type=content_type)
    result = run()
    assert result.files == []
    assert [s.reason for s in result.skipped] == ["unexpected_content_type"]


@respx.mock
def test_error_status_and_redirect_are_skipped() -> None:
    mock_index(html('<script src="gone.js"></script>', '<script src="moved.js"></script>'))
    mock_js("gone.js", status=404)
    respx.get(BASE + "moved.js").mock(return_value=httpx.Response(302, headers={"Location": "/new.js"}))
    new = mock_js("new.js")

    result = run()

    assert result.files == []
    assert skipped(result, "unexpected_status") == [BASE + "gone.js"]
    assert skipped(result, "redirect") == [BASE + "moved.js"]
    assert new.call_count == 0  # the redirect is not followed


@respx.mock
def test_failed_request_is_recorded_and_collection_continues() -> None:
    mock_index(html('<script src="slow.js"></script>', '<script src="main.js"></script>'))
    respx.get(BASE + "slow.js").mock(side_effect=httpx.ReadTimeout("timed out"))
    mock_js("main.js")

    result = run()

    assert urls(result) == [BASE + "main.js"]
    assert skipped(result, "request_failed") == [BASE + "slow.js"]
    assert result.requests_used == 3  # the failed request still counts


# --- global budget --------------------------------------------------------------------------------------


@respx.mock
def test_global_budget_is_the_final_limit() -> None:
    mock_index(html('<script src="a.js"></script>', '<script src="b.js"></script>', '<script src="c.js"></script>'))
    mock_js("a.js")
    b = mock_js("b.js")
    mock_js("c.js")

    result = run(budget=2)

    assert urls(result) == [BASE + "a.js"]
    assert skipped(result, "budget_exhausted") == [BASE + "b.js", BASE + "c.js"]
    assert b.call_count == 0
    assert result.requests_used == 2


# --- index page errors -------------------------------------------------------------------------------------


@respx.mock
def test_index_error_status_raises() -> None:
    mock_index("not found", status=404)
    with pytest.raises(CollectorError, match="404"):
        run()


@respx.mock
def test_index_request_failure_raises() -> None:
    respx.get(BASE).mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(CollectorError):
        run()


def test_out_of_scope_base_url_raises_without_request() -> None:
    with make_client() as client, pytest.raises(CollectorError) as caught:
        collect(client, "http://example.com/")
    assert isinstance(caught.value.__cause__, OutOfScopeError)
    assert client.guard.budget.used == 0


@pytest.mark.parametrize("limits", [{"max_requests": 0}, {"max_depth": -1}])
def test_invalid_limits(limits: dict) -> None:
    with pytest.raises(ValueError):
        CollectorLimits(**limits)


def test_default_limits() -> None:
    assert CollectorLimits() == CollectorLimits(max_requests=25, max_depth=2)


# --- serialisation: content never persisted ---------------------------------------------------------------


@respx.mock
def test_content_is_excluded_from_serialisation() -> None:
    secret_looking = "var token='abc';"
    mock_index(html('<script src="main.js"></script>'))
    mock_js("main.js", secret_looking)

    result = run()
    dumped = result.model_dump()
    as_json = result.model_dump_json()

    assert "content" not in dumped["files"][0]
    assert "index_html" not in dumped
    assert set(dumped["files"][0]) >= {"sha256", "size", "url"}
    assert "token" not in as_json
    assert "<script" not in as_json
    assert json.loads(as_json)["files"][0]["size"] == len(secret_looking)
    # Still available in memory for the extractor.
    assert result.files[0].content == secret_looking.encode()


def test_content_not_in_repr() -> None:
    file = CollectedFile(
        url=BASE + "x.js",
        depth=0,
        referrer=BASE,
        discovered_by="script_src",
        status_code=200,
        content_type=JS,
        size=6,
        sha256="0" * 64,
        content=b"SECRET",
    )
    assert "SECRET" not in repr(file)


@respx.mock
def test_index_content_type_is_recorded() -> None:
    mock_index(html())
    assert run().index_content_type == "text/html"


@respx.mock
def test_index_headers_are_recorded_masked() -> None:
    respx.get(BASE + "/").respond(
        200, headers={"Content-Type": "text/html", "X-Test": "visible", "Set-Cookie": "sid=cookiemarker; Secure"}, html="x"
    )
    headers = {name.lower(): value for name, value in run().index_headers}
    assert headers["x-test"] == "visible"
    assert headers["set-cookie"] == "sid=<redacted>; Secure"


@respx.mock
def test_the_base_href_of_the_index_is_recorded() -> None:
    mock_index(html('<base href="/app/">', '<script src="main.js"></script>'))
    mock_js("main.js", "x")
    result = run()
    assert result.base_href == "/app/" and result.model_dump()["base_href"] == "/app/"
    mock_index(html('<script src="main.js"></script>'))
    assert run().base_href is None


def test_extract_uses_the_recorded_base_href() -> None:
    from ghostmap.collector import CollectedFile
    from ghostmap.extractor import extract

    js = CollectedFile(
        url=BASE + "main.js", depth=0, referrer=BASE, discovered_by="script_src", status_code=200,
        content_type="text/javascript", size=1, sha256="x", content=b"[`href`,`ftp/legal.md`]",
    )  # fmt: skip
    def paths(base_href: str | None) -> list[str]:
        collection = CollectionResult(
            base_url=BASE, index_status=200, index_size=0, index_sha256="i", index_html=b"", files=[js], skipped=[],
            requests_used=1, base_href=base_href,
        )  # fmt: skip
        return [c.path for c in extract(collection).candidates]

    assert paths(None) == ["/ftp/legal.md"] and paths("/app/") == ["/app/ftp/legal.md"]
    assert paths("https://cdn.example/") == []
