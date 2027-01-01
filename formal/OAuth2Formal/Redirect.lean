set_option autoImplicit false

-- Structured redirect-URI model and RFC 8252 / RFC 9700 matcher.
--
-- The model is deliberately structural: a redirect URI is never inspected
-- with `String.contains`-style substring hacks, because those let
-- `http://127.0.0.1.evil.com/cb` masquerade as a loopback redirect. Instead
-- the host is a closed inductive type with an explicit loopback case.

/-- URI schemes. `http` and `https` are the two hierarchical schemes;
`privateUse` is a claimed RFC 8252 section 7.1 private-use scheme. -/
inductive Scheme : Type where
  | https
  | http
  | privateUse (name : String)
  deriving DecidableEq, Repr

instance : BEq Scheme := ⟨fun x y => decide (x = y)⟩

/-- Host component. Only the two loopback literals are recognized as loopback;
`localhost` is a distinct domain case holding the literal name, never a literal
loopback address. -/
inductive Host : Type where
  | ipv4Loopback
  | ipv6Loopback
  | localhost
  | domain (name : String)
  deriving DecidableEq, Repr

instance : BEq Host := ⟨fun x y => decide (x = y)⟩

/-- A structured redirect URI. `raw` carries the byte-for-byte string as
presented, so exact-match comparisons can be discussed without normalization. -/
structure Uri : Type where
  scheme : Scheme
  host : Host
  port : Option Nat
  path : String
  query : Option String
  fragment : Option String
  raw : String
  deriving DecidableEq, Repr

instance : BEq Uri := ⟨fun x y => decide (x = y)⟩

/-- `true` exactly when the URI is an RFC 8252 loopback redirect literal:
an `http` URI whose host is the IPv4 (`127.0.0.1`) or IPv6 (`[::1]`) loopback
literal. `localhost`, `https`, private-use schemes and arbitrary domains are
explicitly excluded. -/
def isLoopbackLiteral (u : Uri) : Bool :=
  match u.scheme, u.host with
  | Scheme.http, Host.ipv4Loopback => true
  | Scheme.http, Host.ipv6Loopback => true
  | _, _ => false

/-- RFC 8252 / RFC 9700 admissibility of a redirect URI: fragments are always
rejected; `http` is allowed only for loopback literals; `https` is allowed;
private-use schemes are allowed when the scheme name is non-empty. -/
def isAllowedRedirectUri (u : Uri) : Bool :=
  match u.fragment with
  | none =>
    match u.scheme with
    | Scheme.http => isLoopbackLiteral u
    | Scheme.https => true
    | Scheme.privateUse name => decide ("" ≠ name)
  | some _ => false

/-- RFC 8252 redirect matching.
* Both sides must be admissible (`isAllowedRedirectUri`).
* Two loopback literals match when host family, path and query agree; `port`
  may differ freely (RFC 8252 section 7.3 port wildcarding).
* Any other pair requires byte-for-byte exact equality — no port wildcarding,
  no normalization. -/
def redirectMatches (registered presented : Uri) : Bool :=
  if isAllowedRedirectUri registered && isAllowedRedirectUri presented then
    if isLoopbackLiteral registered && isLoopbackLiteral presented then
      registered.host == presented.host
        && registered.path == presented.path
        && registered.query == presented.query
    else
      registered == presented
  else
    false

-- The `String`/`Option` `==` comparisons inside `redirectMatches` are
-- decidable-equality checks. These lemmas make that explicit for the proofs.
@[simp] theorem beq_string (a b : String) : (a == b) = decide (a = b) := by
  cases h : (a == b) <;> simp_all

@[simp] theorem beq_option_string (a b : Option String) :
    (a == b) = decide (a = b) := by
  cases a <;> cases b <;> simp_all [beq_string]
