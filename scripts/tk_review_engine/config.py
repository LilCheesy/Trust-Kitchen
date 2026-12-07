"""Default code standard settings and the merge with a repo's own standard.json.

WHAT:       Every threshold, label set, pattern list and per-rule switch the engine uses, in one dictionary. A repo
            overrides any key in `.trust-kitchen/standard.json` (deep merge: nested dicts merge, lists replace).
WHY:        Code standard spec: "every rule on / off and every threshold lives in standard.json" — rules stay fixed
            code, the policy stays data a person can read and change in review.
RUNS WHEN:  The CLI loads it once per run; tests build their own.
AFFECTS:    Nothing on disk.
CAUTION:    Values marked ASSUMED are proposals, not measured; they wait for the history backtest (spec AC-19)
            before anyone calls them right. standard.json is a restricted path: changing it needs the owner.
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
            2026-12-07 · LilCheesy · code standard phase 4 · edit: S11–S22 API lists (full dotted names, used by
            rules_sec2.py through imports.qualname); crypto_secret_pattern is separate from secret_name_pattern
            because the latter also matches "tenant", which is not a secret for hashing / random (spec STD-002 G1)
"""
from __future__ import annotations

import copy
import hashlib
import json
from typing import Any, Dict

DEFAULT_CONFIG: Dict[str, Any] = {
    "labels": {
        "what": ["WHAT", "LÀM GÌ"], "why": ["WHY", "VÌ SAO"], "runs": ["RUNS WHEN", "CHẠY KHI NÀO"],
        "affects": ["AFFECTS", "ẢNH HƯỞNG TỚI"], "params": ["PARAMS", "THAM SỐ"], "returns": ["RETURNS", "TRẢ VỀ"],
        "raises": ["RAISES", "LỖI"], "caution": ["CAUTION", "CHÚ Ý"], "changed": ["CHANGED", "SỬA"],
        "security": ["SECURITY", "BẢO MẬT"], "test": ["TEST"], "figure": ["FIGURE", "HÌNH"],
    },
    "what_max_lines": 3,            # ASSUMED: a block's WHAT longer than 3 lines is an essay, not a summary
    "why_min_words": 5,             # ASSUMED: shorter than 5 words is a label, not a reason
    "small_nested_lines": 5,        # spec EC-07
    "changed_date_tolerance_days": 1,  # spec EC-09: time zones and rebases
    # overrides of a documented base method (2026-12-01: + the TaintRule hooks, documented once in rules_taint.TaintRule;
    # 2026-12-07: + the phase 4 hooks check / match / sink_args / plain / on_taint, documented once in rules_sec2)
    "inherit_doc_methods": ["applies", "detect", "detect_change", "source", "seeds", "sanitizers", "sinks",
                            "certainty_of", "report", "check", "match", "sink_args", "plain", "on_taint"],
    "author_alias": {},             # git author → name written in CHANGED; key may be "sha256:<16 hex>" of the name
    "private_test_paths": [],       # tests kept off the public repo: TEST pointers there cannot be verified in CI
    "allowed_numbers": [0, 1, -1, 100],  # spec C2
    "max_function_lines": 60,       # ASSUMED, spec C7 (owner to confirm)
    "max_complexity": 10,           # ASSUMED, spec C7 (owner to confirm)
    "long_reason_words": ["complex", "long", "phức tạp", "dài"],
    "entropy_min_length": 20,       # spec C9
    "entropy_bits": 4.0,            # spec C9: bits per character above which a literal looks like a key
    "secret_name_pattern": r"(?i)(secret|token|passw|api_?key|credential|private_?key|authorization|tenant)",
    "affects_calls": ["write", "write_text", "write_bytes", "writelines", "execute", "executemany", "commit",
                      "urlopen", "send", "sendall", "unlink", "rmdir", "mkdir", "makedirs", "rename", "rmtree",
                      "dump", "copyfile", "copytree", "system", "Popen", "check_call", "check_output"],
    "affects_roots": {"subprocess": ["run", "call"], "requests": ["post", "put", "patch", "delete"],
                      "httpx": ["post", "put", "patch", "delete"], "shutil": ["move", "copy", "copy2"]},
    "network_calls": {"urlopen": [], "requests": ["get", "post", "put", "patch", "delete", "head", "request"],
                      "httpx": ["get", "post", "put", "patch", "delete", "head", "request"]},
    "commit_subject_max": 72,       # spec M1
    "generic_subjects": ["update", "update code", "fix", "fixes", "fix bug", "wip", "misc", "changes", "minor",
                         "tmp", "temp", "test", "sửa", "cập nhật"],
    "commit_why_pattern": r"(?im)(\bSPEC-[A-Z0-9-]+|^\s*(why|lý do)\s*:)",
    "tool_trace_patterns": [r"(?i)\bgenerated (with|by)\b", r"(?im)^co-authored-by:.*noreply@"],
    "allowed_authors": [],          # spec M4; empty = not checked
    "pr_sections": {"what": ["what", "làm gì", "summary"], "why": ["why", "vì sao", "lý do"],
                    "test": ["how tested", "test", "kiểm"], "risk": ["risk", "rủi ro"],
                    "rollback": ["rollback", "quay lại", "revert"]},
    "restricted_paths": [],         # spec P10: globs; touching them needs the owner's review
    "exclude": ["vendor/*", "*/vendor/*", "node_modules/*", "*.min.js"],  # spec EC-01
    "non_waivable": ["C9", "M3", "S5"],
    "weights": {"S": 3, "D": 3, "T": 3, "R": 2, "O": 2, "P": 2, "C": 1, "N": 1, "F": 1, "M": 1, "DOC": 1,
                "W": 1},            # ASSUMED, spec A5
    "suspect_factor": 0.5,          # ASSUMED, spec A5
    "warn_threshold": 5,            # ASSUMED, spec A5 T_warn
    "rules": {},                    # per rule: {"enabled": false} or {"severity": "WARN"}
    # 2026-12-01 · phase 1 rules (S1, D1, D3, D4, N3, T2) — repo-specific lists live in standard.json
    "auth_calls": ["require_permission", "require_role", "require_scope", "require_user", "check_permission",
                   "authorize", "build_ctx", "get_current_user", "verify_token"],  # S1: calls that check permission
    "route_methods": ["get", "post", "put", "patch", "delete", "api_route", "route"],  # S1: route decorators
    "public_routes": [],            # S1: path globs that are public on purpose (health, login)
    "s1_sinks": ["execute", "executemany", "executescript", "commit", "add", "add_all", "delete", "merge", "insert",
                 "update", "bulk_save_objects", "write", "write_text"],  # S1: calls that write data
    "schema_sources": {},           # D1/D3: {"sqlite": [globs], "postgres": [globs], "orm": [globs]}
    "seed_sources": {},             # D4: {"sqlite": [globs], "postgres": [globs]}
    "tenant_column": "tenant_id",   # D3
    "forbidden_paths": ["*.pyc", "*.pyo", "__pycache__/*", "*/__pycache__/*", "node_modules/*", "*/node_modules/*",
                        ".pytest_cache/*", "*/.pytest_cache/*", ".DS_Store", "*/.DS_Store"],  # N3
    "max_file_bytes": 1048576,      # N3: 1 MiB (spec "> 1 MB")
    # 2026-12-01 · phase 2 taint rules (S3, S5P, S6, S7, S8)
    "sql_exec_calls": ["execute", "executemany", "executescript", "exec_driver_sql", "text", "raw"],  # S3 sinks
    "path_sinks": ["open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmtree", "remove",
                   "FileResponse", "send_file", "copyfile"],  # S5P sinks
    "path_sanitizers": ["secure_filename", "safe_join", "basename", "safe_path"],  # S5P: results are clean
    "secret_var_pattern": r"(?i)(secret|token|passw|api_?key|private_?key|authorization|credential)",  # S6 sources
    "secret_var_exclude": r"(?i)(_id|_version|_count|_type|_ttl|_len|_name|_url|_at|_path|_file|_expires?)$",
    "secret_sanitizers": ["mask", "redact", "mask_secret", "hash", "sha256", "hexdigest", "len"],  # S6
    "html_escape_funcs": ["escapeHtml", "escape", "DOMPurify.sanitize", "sanitize"],  # S7
    "taint_pass_calls": ["str", "repr", "format", "dumps", "strip", "lower", "upper", "encode", "decode", "join",
                         "replace", "split", "get"],  # S6: calls whose result still carries the secret
    # 2026-12-01 · phase 3a (S2, S10, D2, D6, D7, R4, R2)
    "fail_closed_flag_pattern": r"(?i)^(ALLOW|DISABLE|SKIP)_\w+$",  # S10
    "migration_note_pattern": r"(?i)\b(migration|migrate|di trú|di chuyển dữ liệu)\b",  # D2: PR note for dropped columns
    "resource_openers": ["open", "connect", "socket", "urlopen", "create_connection"],  # R4
    "money_name_pattern": r"(?i)(usd|vnd|eur|cost|price|fee|money|invoice|amount)",  # R2
    # 2026-12-01 · phase 3b (N1, N4, T1, T4, O2, O3, F1, F3, F4) — each rule names its public standard
    "naming_ignore": ["setUp", "tearDown", "setUpClass", "tearDownClass", "setUpModule", "tearDownModule",
                      "asyncSetUp", "asyncTearDown", "setUpTestData", "maxDiff", "longMessage", "visit_*"],  # N1:
    # pep8-naming default ignore-names, + ast.NodeVisitor's visit_<NodeName> methods
    "bom_suffixes": [".py", ".sh", ".js", ".mjs", ".ts"],  # N4: code files that must not start with a BOM
    "test_sleep_max_s": 1,          # T4: spec "sleep cố định > 1 s"
    "test_mock_markers": ["monkeypatch", "mock", "responses", "respx", "httpretty", "vcr", "freeze_time",
                          "time_machine"],  # T4: a test file using one of these is treated as mocked
    "clock_calls": ["datetime.now", "datetime.utcnow", "date.today", "time.time"],  # T4
    "license_allowlist": ["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "PSF-2.0", "Python-2.0",
                          "MPL-2.0", "Unlicense", "0BSD", "Zlib", "CC0-1.0"],  # O2: SPDX ids; owner can change
    "known_licenses": {},           # O2: {package: SPDX expression}; unknown = SUSPECT, a person checks
    "lock_files": {"npm": ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"],
                   "python": ["poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock"]},  # O2
    "env_doc_globs": ["README*", "**/README*", ".env.example", "**/.env.example", ".env.sample", "**/.env.sample"],
    "env_ignore": ["PATH", "HOME", "USER", "CI", "PYTHONPATH", "TZ", "LANG", "GITHUB_*", "RUNNER_*"],  # O3
    "frontend_suffixes": [".html", ".htm", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte"],  # F
    # 2026-12-03 · phase 3c (M5–M9, P2–P4, P8, P9, action guard)
    "commit_areas": {},             # M5: {area: [globs]}; empty = top-level folder is the area
    "commit_areas_ignore": ["tests", "test", "docs"],  # M5: tests and docs travel with any change
    "m5_max_areas": 3,              # ASSUMED, spec M5 "≥ 3 vùng"
    "m6_min_format_files": 3,       # ASSUMED: "hàng loạt" = at least 3 reformatted files
    "commit_language": None,        # M7: "en" / "vi"; None = not checked
    "m7_min_words": 2,              # M7: one-word subjects are not judged
    "protected_branches": ["main", "master", "develop"],  # M8, action guard
    "branch_pattern": None,         # M9: regex, e.g. "^[a-z]+-[a-z0-9-]+$"; None = not checked
    "pr_media_pattern": r"(?i)(!\[[^\]]*\]\(|\.(png|jpe?g|gif|webp|mp4|webm|mov)|user-attachments)",  # P2
    "pr_max_lines": 600,            # P3: spec "mặc định 600 dòng đổi"
    "pr_large_reason_pattern": r"(?i)(why large|vì sao lớn|large because|lý do lớn|cannot be split|không chia được)",
    "pr_old_data_pattern": r"(?i)(existing rows|old data|dữ liệu cũ|backfill|no existing rows)",  # P4
    "pr_required_sections": {"security": ["security", "bảo mật"],
                             "personal data": ["personal data", "dữ liệu cá nhân", "pii"]},  # P8
    "done_claim_pattern": r"(?i)(done|xong|✅|completed|hoàn thành)",  # P9
    "evidence_level_pattern": r"(?i)(level|mức)\s*[0-5]",  # P9: the owner's evidence scale 0–5
    "frontend_exclude": ["docs/*", "*/docs/*"],  # F rules: reports / docs pages are not shipped UI
    "approval_words": ["push"],     # action guard: the owner's word that allows a push
    # 2026-12-07 · phase 4 (S11–S22, spec STD-002 G1) — API lists are full dotted names (imports.qualname)
    "unsafe_deserializers": ["pickle.load", "pickle.loads", "pickle.Unpickler", "_pickle.load", "_pickle.loads",
                             "cPickle.load", "cPickle.loads", "dill.load", "dill.loads", "shelve.open",
                             "jsonpickle.decode", "marshal.load", "marshal.loads", "pandas.read_pickle",
                             "torch.load", "yaml.load", "yaml.unsafe_load", "yaml.load_all",
                             "yaml.unsafe_load_all"],  # S11
    "yaml_safe_loaders": ["SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"],  # S11: Loader= that is safe
    "tls_client_roots": ["requests", "httpx", "urllib3", "aiohttp"],  # S13: verify=<var> is judged only here
    "weak_hashes": ["hashlib.md5", "hashlib.sha1", "Crypto.Hash.MD5.new", "Crypto.Hash.MD4.new", "Crypto.Hash.SHA.new",
                    "Crypto.Hash.SHA1.new", "Cryptodome.Hash.MD5.new", "Cryptodome.Hash.SHA1.new"],  # S14
    "weak_hash_names": ["md4", "md5", "sha1", "md5-sha1"],  # S14: hashlib.new('<name>')
    "weak_ciphers": ["cryptography.hazmat.primitives.ciphers.modes.ECB",
                     "cryptography.hazmat.primitives.ciphers.algorithms.ARC4",
                     "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES",
                     "cryptography.hazmat.primitives.ciphers.algorithms.Blowfish",
                     "cryptography.hazmat.primitives.ciphers.algorithms.IDEA",
                     "Crypto.Cipher.DES.new", "Crypto.Cipher.DES3.new", "Crypto.Cipher.ARC4.new",
                     "Crypto.Cipher.Blowfish.new", "Cryptodome.Cipher.DES.new", "Cryptodome.Cipher.DES3.new",
                     "Cryptodome.Cipher.ARC4.new", "Cryptodome.Cipher.Blowfish.new"],  # S14
    # S14 / S15: names that hold a secret. Not `_key$` (cache_key), not bare `token` plurals (NLP tokens), `otp`
    # only as a word part (footprint). ASSUMED until the backtest (spec STD-002 EC-06).
    "crypto_secret_pattern": r"(?i)(passw|secret|(^|_)salt($|_)|nonce|(^|_)h?t?otp($|_)|token(?!s$|iz|is)|api_?key"
                             r"|private_?key|signing_?key|hmac_?key|enc(ryption)?_?key|aes_?key|session_?key|^key$"
                             r"|signature|reset_?code|verif(y|ication)_?code|pin_?code)",
    "crypto_secret_exclude": r"(?i)(_ids?|_type|_name|_url|_count|_len|_ttl|_at|_expires?|_field|_header|_param)$",
    "random_value_calls": ["random", "randint", "randrange", "choice", "choices", "getrandbits", "randbytes",
                           "uniform", "sample"],  # S15: random.<name> that produces a value
    "url_sanitizers": [],           # S16: calls whose result is an allowed URL (repo-specific)
    "redirect_calls": ["RedirectResponse", "redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect"],  # S17
    "redirect_sanitizers": ["url_for", "reverse"],  # S17: results are internal URLs
    "xml_unsafe_parsers": ["xml.etree.ElementTree.parse", "xml.etree.ElementTree.fromstring",
                           "xml.etree.ElementTree.XML", "xml.etree.ElementTree.iterparse",
                           "xml.etree.ElementTree.XMLParser", "xml.etree.cElementTree.parse",
                           "xml.etree.cElementTree.fromstring", "xml.etree.cElementTree.XML",
                           "xml.dom.minidom.parse", "xml.dom.minidom.parseString", "xml.dom.pulldom.parse",
                           "xml.dom.pulldom.parseString", "xml.sax.parse", "xml.sax.parseString",
                           "xml.sax.make_parser", "lxml.etree.parse", "lxml.etree.fromstring", "lxml.etree.XML",
                           "lxml.etree.XMLParser"],  # S18
    "jwt_decode_calls": ["jwt.decode", "jose.jwt.decode"],  # S19
    "template_envs": ["jinja2.Environment", "jinja2.environment.Environment"],  # S20
    "markup_calls": ["markupsafe.Markup", "jinja2.Markup", "flask.Markup", "django.utils.safestring.mark_safe"],
}


def merged(base: Dict[str, Any], over: Dict[str, Any]) -> Dict[str, Any]:
    """WHAT:       deep merge: dicts merge key by key, every other value (lists too) replaces.
    WHY:          a repo overrides one threshold without copying the whole default.
    RUNS WHEN:    load_config(), tests.
    PARAMS:       base: defaults (not changed); over: the repo's settings.
    RETURNS:      a new merged dict.
    TEST:         tests/test_code_standard.py::test_severity_override_and_disable
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = merged(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def load_config(text: str) -> Dict[str, Any]:
    """WHAT:       parses a standard.json text and merges it over the defaults.
    WHY:          one entry point so the CLI and tests read config the same way.
    RUNS WHEN:    CLI start.
    PARAMS:       text: JSON text ("" = defaults only).
    RETURNS:      the merged config.
    RAISES:       ValueError when the JSON is invalid or not an object (the CLI reports it as ENGINE_ERROR).
    TEST:         tests/test_code_standard.py::test_cli_exit_codes_and_measure_mode
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    data = json.loads(text) if text.strip() else {}
    if not isinstance(data, dict):
        raise ValueError("standard.json must be a JSON object")
    return merged(DEFAULT_CONFIG, data)


def name_hash(name: str) -> str:
    """WHAT:       "sha256:" + first 16 hex chars of sha256(lowercase name).
    WHY:          a public repo can map an author to a public handle without writing the author's name.
    RUNS WHEN:    rules_doc.DocChanged, rules_text.M4.
    PARAMS:       name: a git author name.
    RETURNS:      the hash key as written in config.
    TEST:         tests/test_code_standard.py::test_author_alias_by_hash
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    return "sha256:" + hashlib.sha256(name.strip().lower().encode("utf-8")).hexdigest()[:16]  # same width as repo hygiene list


def alias_of(name: str, config: Dict[str, Any]) -> str:
    """WHAT:       the name a person writes in CHANGED for this git author (alias by name or by hash, else the name).
    WHY:          spec field 9 — "person = commit author", checked by machine.
    RUNS WHEN:    rules_doc.DocChanged, rules_text.M4.
    PARAMS:       name: git author name; config: merged config.
    RETURNS:      the expected name.
    TEST:         tests/test_code_standard.py::test_author_alias_by_hash
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    table = config.get("author_alias") or {}
    return table.get(name) or table.get(name_hash(name)) or name
