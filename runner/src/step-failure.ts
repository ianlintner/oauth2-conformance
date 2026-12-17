/** Only runner-defined error categories may become report text. In particular,
 * a helper throwing an Error with a lookalike message gets no special trust. */
const messages = {
  throttled: 'login-and-authorize: too_many_attempts',
  clock: 'advance-clock: SUT answered',
  mockIdp: 'mock-idp-authorize: no mock IdP configured (pass --sut-config with mockIdp.origin)',
  restart: 'sut-restart: no restart command configured (pass --sut-config with a restart.command)',
  stepUp: 'step-up-protected-resource: no endpoint configured (set sutConfig.stepUpProtectedResource.path)',
  pqDefaultUnconfigured: 'check-alg-jwks: pq-default is not configured (set sutConfig.pqDefault)',
  pqDefaultIssuerMismatch: 'check-alg-jwks: pq-default metadata issuer does not exactly match the SUT base URL (captured document is from a different SUT)',
  pqDefaultNotAdvertised: 'check-alg-jwks: pq-default requires ML-DSA-65 to be advertised in id_token_signing_alg_values_supported (and introspection_signing_alg_values_supported when present)',
  verifyJwsNotCanonical: 'verify-jws: token is not canonical compact serialization (whitespace, padding or non-base64url characters are not accepted)',
  verifyJwsBadMlDsaLength: 'verify-jws: signature verification failed (bad ML-DSA signature length)',
  teardown: 'teardown: toggle reset failed',
} as const;

export class StepFailure extends Error {
  readonly #diagnostic: string;

  constructor(category: keyof typeof messages, status?: number) {
    const code = Number.isInteger(status) && status !== undefined && status >= 100 && status <= 599 ? ` ${status}` : '';
    const diagnostic = messages[category] + code;
    super(diagnostic);
    this.#diagnostic = diagnostic;
  }

  static diagnostic(cause: unknown): string {
    return cause instanceof StepFailure && #diagnostic in cause ? cause.#diagnostic : '<redacted: step error>';
  }
}
