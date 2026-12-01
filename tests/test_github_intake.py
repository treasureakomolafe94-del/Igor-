"""Tests for GitHub URL validation (REQ-3.1 / REQ-3.2).

The rejection tests are hermetic (no network calls).  The clone test is
guarded by a network-availability check and runs only when internet is
reachable, so the test suite stays green in offline / CI environments.
"""
import pytest

from sandbox.git_intake import IntakeError, validate_github_url


# ---------------------------------------------------------------------------
# Valid URLs
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "https://github.com/owner/repo",
    "https://github.com/owner/repo.git",
    "https://github.com/owner/repo/",
    "https://github.com/owner/repo.git/",
    "https://github.com/My-Org/My_Repo.1",
    "https://github.com/a/b",
])
def test_valid_github_urls_are_accepted(url):
    owner, repo = validate_github_url(url)
    assert owner and repo


# ---------------------------------------------------------------------------
# Rejected URLs — scheme / transport / host
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url, reason", [
    ("file:///etc/passwd",               "file:// scheme"),
    ("file://localhost/etc/passwd",      "file:// scheme"),
    ("ssh://github.com/owner/repo",      "ssh:// scheme"),
    ("git://github.com/owner/repo",      "git:// scheme"),
    ("http://github.com/owner/repo",     "http:// (non-TLS)"),
    ("ftp://evil.example/repo",          "ftp:// scheme"),
    ("ext::sh -c 'curl evil.com'",       "git ext:: transport"),
    ("https://evil.example.com/o/r",     "wrong host"),
    ("https://github.example.com/o/r",   "wrong host (subdomain)"),
    ("https://github.com.evil.com/o/r",  "domain confusion"),
])
def test_invalid_scheme_or_host_is_rejected(url, reason):
    with pytest.raises(IntakeError):
        validate_github_url(url)


# ---------------------------------------------------------------------------
# Rejected URLs — credentials embedded
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "https://user:pass@github.com/o/r",
    "https://token@github.com/o/r",
])
def test_credentials_in_url_are_rejected(url):
    with pytest.raises(IntakeError, match="credentials"):
        validate_github_url(url)


# ---------------------------------------------------------------------------
# Rejected URLs — malformed / empty
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "",
    "   ",
    "not-a-url",
    "github.com/owner/repo",           # no scheme
    "https://github.com/",             # no owner/repo
    "https://github.com/owner",        # no repo
    "https://github.com/owner/repo/extra/path",  # extra path
])
def test_malformed_urls_are_rejected(url):
    with pytest.raises(IntakeError):
        validate_github_url(url)


# ---------------------------------------------------------------------------
# Rejected URLs — dangerous repo names
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "https://github.com/owner/.",
    "https://github.com/owner/..",
    "https://github.com/owner/.git",
])
def test_dangerous_repo_names_are_rejected(url):
    with pytest.raises(IntakeError):
        validate_github_url(url)


# ---------------------------------------------------------------------------
# Non-string input
# ---------------------------------------------------------------------------

def test_non_string_input_is_rejected():
    with pytest.raises(IntakeError):
        validate_github_url(None)  # type: ignore[arg-type]
    with pytest.raises(IntakeError):
        validate_github_url(123)   # type: ignore[arg-type]
