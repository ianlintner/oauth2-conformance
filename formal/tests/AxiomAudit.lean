import OAuth2Formal.Redirect
import OAuth2Formal.RedirectProofs

set_option autoImplicit false

-- Axiom audit for the four redirect-URI invariant theorems.
-- Every `#print axioms` below must report only Lean's standard axioms
-- (`propext`, `Classical.choice`, `Quot.sound`) or no axioms at all.
-- `formal/scripts/ci.sh` enforces this by scanning stdout for anything else.

namespace OAuth2Formal.RedirectProofs.AxiomAudit

#print axioms inv_loopback_port_wildcard
#print axioms inv_loopback_path_mismatch
#print axioms inv_loopback_scheme_mismatch_false
#print axioms inv_loopback_families_distinct
#print axioms inv_localhost_not_loopback
#print axioms inv_localhost_http_rejected
#print axioms inv_localhost_port_exact
#print axioms inv_redirect_exact_match
#print axioms inv_no_http_redirect_uri

end OAuth2Formal.RedirectProofs.AxiomAudit
