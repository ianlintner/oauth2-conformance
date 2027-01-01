import OAuth2Formal.Redirect
import OAuth2Formal.RedirectProofs

set_option autoImplicit false

-- Axiom audit for every public theorem in the library.
-- `formal/scripts/ci.sh` requires exactly 16 reports, each depending only
-- on standard axioms or on no axioms.

namespace OAuth2Formal.RedirectProofs.AxiomAudit

#print axioms beq_string
#print axioms beq_option_string
#print axioms admissible_no_fragment
#print axioms admissible_http_is_loopback
#print axioms loopback_scheme_http
#print axioms inv_loopback_port_wildcard
#print axioms inv_loopback_path_mismatch
#print axioms inv_loopback_scheme_mismatch_false
#print axioms inv_loopback_query_mismatch
#print axioms inv_exact_match_self
#print axioms inv_loopback_families_distinct
#print axioms inv_localhost_not_loopback
#print axioms inv_localhost_http_rejected
#print axioms inv_localhost_port_exact
#print axioms inv_redirect_exact_match
#print axioms inv_no_http_redirect_uri

end OAuth2Formal.RedirectProofs.AxiomAudit
