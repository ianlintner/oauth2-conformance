import OAuth2Formal.Redirect

set_option autoImplicit false

-- Anti-vacuity mutation gate: deliberately buggy redirect matchers, each
-- proved constructively to violate the invariant it is supposed to respect.
-- If any mutant below failed to violate its invariant, `run.sh` would fail
-- (the proof would not typecheck), which is exactly the point: the invariant
-- families in `OAuth2Formal.RedirectProofs` are not vacuous.

namespace OAuth2Formal.RedirectMutants

-- ---------------------------------------------------------------------------
-- Mutant A: treats IPv4 and IPv6 loopback literals as interchangeable.
-- ---------------------------------------------------------------------------

/-- A buggy matcher that ignores the loopback host family. -/
def crossFamilyLoopbackMatcher (reg pres : Uri) : Bool :=
  if isAllowedRedirectUri reg && isAllowedRedirectUri pres then
    if isLoopbackLiteral reg && isLoopbackLiteral pres then
      reg.path == pres.path && reg.query == pres.query
    else
      reg == pres
  else
    false

theorem mutant_cross_family_violates :
    ∃ reg pres : Uri,
      crossFamilyLoopbackMatcher reg pres = true ∧ reg.host ≠ pres.host := by
  refine ⟨⟨Scheme.http, Host.ipv4Loopback, some 8080, "/cb", none, none,
            "http://127.0.0.1:8080/cb"⟩,
          ⟨Scheme.http, Host.ipv6Loopback, some 9090, "/cb", none, none,
            "http://[::1]:9090/cb"⟩, ?_, ?_⟩
  · simp [crossFamilyLoopbackMatcher, isAllowedRedirectUri, isLoopbackLiteral]
  · simp

-- ---------------------------------------------------------------------------
-- Mutant B: permits plain-HTTP redirects to arbitrary domains.
-- ---------------------------------------------------------------------------

/-- A buggy matcher that admits any `http` URI. -/
def plainHttpMatcher (reg pres : Uri) : Bool :=
  match pres.scheme with
  | Scheme.http => true
  | Scheme.https => decide (reg = pres)
  | Scheme.privateUse _ => decide (reg = pres)

theorem mutant_plain_http_violates :
    ∃ reg pres : Uri,
      plainHttpMatcher reg pres = true ∧ pres.scheme = Scheme.http ∧
      isLoopbackLiteral pres = false := by
  refine ⟨⟨Scheme.http, Host.domain "example.com", some 80, "/cb", none, none,
            "http://example.com/cb"⟩,
          ⟨Scheme.http, Host.domain "example.com", some 80, "/cb", none, none,
            "http://example.com/cb"⟩, ?_, rfl, ?_⟩
  · simp [plainHttpMatcher]
  · simp [isLoopbackLiteral]

-- ---------------------------------------------------------------------------
-- Mutant C: ignores the port for `https` (and `localhost`) URIs.
-- ---------------------------------------------------------------------------

/-- A buggy matcher that wildcards the port for non-loopback URIs. -/
def wildcardHttpsMatcher (reg pres : Uri) : Bool :=
  if reg.scheme = Scheme.https ∨ reg.host = Host.localhost then
    decide (reg.scheme = pres.scheme ∧ reg.host = pres.host ∧
            reg.path = pres.path ∧ reg.query = pres.query ∧
            reg.fragment = pres.fragment ∧ reg.raw = pres.raw)
  else
    decide (reg = pres)

theorem mutant_wildcard_https_violates :
    ∃ reg pres : Uri,
      wildcardHttpsMatcher reg pres = true ∧ ¬ (isLoopbackLiteral reg = true) ∧
      reg ≠ pres := by
  refine ⟨⟨Scheme.https, Host.domain "example.com", some 443, "/cb", none, none,
            "same"⟩,
          ⟨Scheme.https, Host.domain "example.com", some 8443, "/cb", none, none,
            "same"⟩, ?_, ?_, ?_⟩
  · simp [wildcardHttpsMatcher]
  · simp [isLoopbackLiteral]
  · intro h
    have hp : (some 443 : Option Nat) = (some 8443 : Option Nat) := congrArg Uri.port h
    simp at hp

end OAuth2Formal.RedirectMutants
