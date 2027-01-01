import OAuth2Formal.Redirect

set_option autoImplicit false

-- Machine-checked proofs of the redirect-URI invariant family from
-- `invariants/core.yaml` (RFC 8252 section 7 and RFC 9700 section 2.6).
-- Built only on fully discharged proofs: no admitted goals, no
-- unverified axioms, no nonstandard tactics.
--
-- Proof strategy: every theorem is discharged by exhaustive case splitting on
-- the structured model (scheme / host / fragment of both URIs) followed by
-- `simp_all` over the definitions and the decidable-equality `==` lemmas.

namespace OAuth2Formal.RedirectProofs

/-! ## Basic facts about the structured model -/

/-- An admissible redirect URI carries no fragment. -/
theorem admissible_no_fragment (u : Uri)
    (ad : isAllowedRedirectUri u = true) : u.fragment = none := by
  cases u with
  | mk scheme host port path query fragment raw =>
    cases fragment with
    | none => simp
    | some _ => simp [isAllowedRedirectUri] at ad

/-- An admissible `http` URI must be an RFC 8252 loopback literal. -/
theorem admissible_http_is_loopback (u : Uri)
    (ad : isAllowedRedirectUri u = true) (hs : u.scheme = Scheme.http) :
    isLoopbackLiteral u = true := by
  cases u with
  | mk scheme host port path query fragment raw =>
    cases fragment with
    | none =>
      cases scheme with
      | http =>
        cases host with
        | ipv4Loopback => simp [isLoopbackLiteral]
        | ipv6Loopback => simp [isLoopbackLiteral]
        | localhost => simp [isAllowedRedirectUri, isLoopbackLiteral] at ad
        | domain n => simp [isAllowedRedirectUri, isLoopbackLiteral] at ad
      | https => simp at hs
      | privateUse n => simp at hs
    | some _ => simp [isAllowedRedirectUri] at ad

/-- A loopback literal's scheme is `.http`. -/
theorem loopback_scheme_http (u : Uri)
    (fl : isLoopbackLiteral u = true) : u.scheme = Scheme.http := by
  cases u with
  | mk scheme host port path query fragment raw =>
    cases scheme with
    | http => simp
    | https => simp [isLoopbackLiteral] at fl
    | privateUse n => simp [isLoopbackLiteral] at fl

/-! ## INV-LOOPBACK-PORT-WILDCARD -/

/-- RFC 8252 section 7.3: a registered loopback literal redirect URI matches
requests carrying any port, while path and query stay exact. -/
theorem inv_loopback_port_wildcard (reg : Uri) (fl : isLoopbackLiteral reg = true)
    (hadm : isAllowedRedirectUri reg = true)
    (newPort : Option Nat) (newRaw : String) :
    redirectMatches reg { reg with port := newPort, raw := newRaw } = true := by
  cases reg with
  | mk scheme host port path query fragment raw =>
    cases fragment with
    | none =>
      cases scheme with
      | http =>
        cases host with
        | ipv4Loopback => simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral]
        | ipv6Loopback => simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral]
        | localhost => simp [isLoopbackLiteral] at fl
        | domain n => simp [isLoopbackLiteral] at fl
      | https => simp [isLoopbackLiteral] at fl
      | privateUse n => simp [isLoopbackLiteral] at fl
    | some _ => simp [isAllowedRedirectUri] at hadm

/-- Changing the path of a registered loopback URI to a different path never
matches. -/
theorem inv_loopback_path_mismatch (reg : Uri)
    (fl : isLoopbackLiteral reg = true) (newPath : String)
    (h : reg.path ≠ newPath) :
    redirectMatches reg { reg with path := newPath } = false := by
  cases reg with
  | mk scheme host port path query fragment raw =>
    cases fragment with
    | none =>
      cases scheme with
      | http =>
        cases host with
        | ipv4Loopback =>
          have hdec : decide (path = newPath) = false := by simp [h]
          simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral, hdec]
        | ipv6Loopback =>
          have hdec : decide (path = newPath) = false := by simp [h]
          simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral, hdec]
        | localhost => simp [isLoopbackLiteral] at fl
        | domain n => simp [isLoopbackLiteral] at fl
      | https => simp [isLoopbackLiteral] at fl
      | privateUse n => simp [isLoopbackLiteral] at fl
    | some _ => simp [redirectMatches, isAllowedRedirectUri]

/-- Changing the scheme of a registered loopback URI to a different scheme never
matches. -/
theorem inv_loopback_scheme_mismatch_false (reg : Uri)
    (fl : isLoopbackLiteral reg = true) (newScheme : Scheme)
    (h : reg.scheme ≠ newScheme) :
    redirectMatches reg { reg with scheme := newScheme } = false := by
  cases reg with
  | mk scheme host port path query fragment raw =>
    cases fragment with
    | none =>
      cases scheme with
      | http =>
        cases host with
        | ipv4Loopback =>
          cases newScheme with
          | http => simp at h
          | https => simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral]
          | privateUse n => simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral]
        | ipv6Loopback =>
          cases newScheme with
          | http => simp at h
          | https => simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral]
          | privateUse n => simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral]
        | localhost => simp [isLoopbackLiteral] at fl
        | domain n => simp [isLoopbackLiteral] at fl
      | https => simp [isLoopbackLiteral] at fl
      | privateUse n => simp [isLoopbackLiteral] at fl
    | some _ => simp [redirectMatches, isAllowedRedirectUri]

/-- Changing the query of a registered loopback URI to a different query
never matches (query is not wildcarded). -/
theorem inv_loopback_query_mismatch (reg : Uri)
    (fl : isLoopbackLiteral reg = true) (newQuery : Option String)
    (h : reg.query ≠ newQuery) :
    redirectMatches reg { reg with query := newQuery } = false := by
  cases reg with
  | mk scheme host port path query fragment raw =>
    cases fragment with
    | none =>
      cases scheme with
      | http =>
        cases host with
        | ipv4Loopback =>
          have hdec : decide (query = newQuery) = false := by simp [h]
          simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral, hdec]
        | ipv6Loopback =>
          have hdec : decide (query = newQuery) = false := by simp [h]
          simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral, hdec]
        | localhost => simp [isLoopbackLiteral] at fl
        | domain n => simp [isLoopbackLiteral] at fl
      | https => simp [isLoopbackLiteral] at fl
      | privateUse n => simp [isLoopbackLiteral] at fl
    | some _ => simp [redirectMatches, isAllowedRedirectUri]

/-- Admissible non-loopback exact matches succeed: a URI matches itself. -/
theorem inv_exact_match_self (u : Uri)
    (hadm : isAllowedRedirectUri u = true) :
    redirectMatches u u = true := by
  cases u with
  | mk scheme host port path query fragment raw =>
    cases fragment with
    | none =>
      cases scheme with
      | http =>
        cases host with
        | ipv4Loopback => simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral]
        | ipv6Loopback => simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral]
        | localhost => simp [isAllowedRedirectUri, isLoopbackLiteral] at hadm
        | domain n => simp [isAllowedRedirectUri, isLoopbackLiteral] at hadm
      | https => simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral]
      | privateUse n =>
        have hn : "" ≠ n := by simpa [isAllowedRedirectUri] using hadm
        simp [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral, hn]
    | some _ => simp [isAllowedRedirectUri] at hadm

/-! ## INV-LOOPBACK-FAMILIES-DISTINCT -/

/-- RFC 8252 section 7.3: IPv4 and IPv6 loopback registrations never
cross-match — in either direction. -/
theorem inv_loopback_families_distinct (reg pres : Uri)
    (hreg : isLoopbackLiteral reg = true)
    (hpres : isLoopbackLiteral pres = true)
    (hdiff : reg.host ≠ pres.host)
    (hmatch : redirectMatches reg pres = true) : False := by
  cases reg with
  | mk scheme host port path query fragment raw =>
    cases pres with
    | mk scheme2 host2 port2 path2 query2 fragment2 raw2 =>
      cases scheme <;> cases host <;> cases fragment <;>
      cases scheme2 <;> cases host2 <;> cases fragment2 <;>
      simp_all [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral]

/-- A `localhost` URI is never a loopback literal, even under `http`. -/
theorem inv_localhost_not_loopback (u : Uri)
    (hhost : u.host = Host.localhost) :
    isLoopbackLiteral u = false := by
  cases u with
  | mk scheme host port path query fragment raw =>
    cases host with
    | localhost =>
      cases scheme with
      | http => simp [isLoopbackLiteral]
      | https => simp [isLoopbackLiteral]
      | privateUse n => simp [isLoopbackLiteral]
    | ipv4Loopback => simp at hhost
    | ipv6Loopback => simp at hhost
    | domain n => simp at hhost

/-- A `localhost` URI under `.http` is rejected outright. -/
theorem inv_localhost_http_rejected (u : Uri)
    (hscheme : u.scheme = Scheme.http)
    (hhost : u.host = Host.localhost) :
    isAllowedRedirectUri u = false := by
  cases u with
  | mk scheme host port path query fragment raw =>
    cases host with
    | localhost =>
      cases scheme with
      | http =>
        cases fragment with
        | none => simp [isAllowedRedirectUri, isLoopbackLiteral]
        | some _ => simp [isAllowedRedirectUri]
      | https => simp at hscheme
      | privateUse n => simp at hscheme
    | ipv4Loopback => simp at hhost
    | ipv6Loopback => simp at hhost
    | domain n => simp at hhost

/-- `localhost` registrations stay exact-match: a `localhost` registration
never matches a presented URI with a different port. -/
theorem inv_localhost_port_exact (reg pres : Uri)
    (hreg : reg.host = Host.localhost)
    (hpres : pres.host = Host.localhost)
    (hpneq : reg.port ≠ pres.port)
    (hmatch : redirectMatches reg pres = true) : False := by
  cases reg with
  | mk scheme host port path query fragment raw =>
    cases pres with
    | mk scheme2 host2 port2 path2 query2 fragment2 raw2 =>
      cases scheme <;> cases host <;> cases fragment <;>
      cases scheme2 <;> cases host2 <;> cases fragment2 <;>
      simp_all [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral]

/-! ## INV-REDIRECT-EXACT-MATCH -/

/-- RFC 8252 section 7.1: when not both sides are loopback literals, a match
is byte-for-byte equality. -/
theorem inv_redirect_exact_match (reg pres : Uri)
    (hmatch : redirectMatches reg pres = true)
    (nonloop : ¬ (isLoopbackLiteral reg = true ∧
                  isLoopbackLiteral pres = true)) :
    reg = pres := by
  cases reg with
  | mk scheme host port path query fragment raw =>
    cases pres with
    | mk scheme2 host2 port2 path2 query2 fragment2 raw2 =>
      cases scheme <;> cases host <;> cases fragment <;>
      cases scheme2 <;> cases host2 <;> cases fragment2 <;>
      simp_all [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral]

/-! ## INV-NO-HTTP-REDIRECT-URI -/

/-- RFC 9700 section 2.6: a matching pair never carries a fragment, and an
`http` presented URI must be an RFC 8252 loopback literal. -/
theorem inv_no_http_redirect_uri (reg pres : Uri)
    (hmatch : redirectMatches reg pres = true) :
    pres.fragment = none ∧ reg.fragment = none ∧
    (pres.scheme = Scheme.http → isLoopbackLiteral pres = true) ∧
    (reg.scheme = Scheme.http → isLoopbackLiteral reg = true) := by
  have adm : isAllowedRedirectUri reg = true ∧
             isAllowedRedirectUri pres = true := by
    cases reg with
    | mk scheme host port path query fragment raw =>
      cases pres with
      | mk scheme2 host2 port2 path2 query2 fragment2 raw2 =>
        cases scheme <;> cases host <;> cases fragment <;>
        cases scheme2 <;> cases host2 <;> cases fragment2 <;>
        simp_all [redirectMatches, isAllowedRedirectUri, isLoopbackLiteral]
  have fr : pres.fragment = none ∧ reg.fragment = none :=
    ⟨admissible_no_fragment pres adm.2, admissible_no_fragment reg adm.1⟩
  refine ⟨fr.1, fr.2, ?_, ?_⟩
  · intro hs
    exact admissible_http_is_loopback pres adm.2 hs
  · intro hs
    exact admissible_http_is_loopback reg adm.1 hs

end OAuth2Formal.RedirectProofs
