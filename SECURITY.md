# Security policy

## Supported versions

Security fixes target the [latest release on PyPI](https://pypi.org/project/libffx/).
Please check that you're using that release before reporting an issue.
The version on `master` may be ahead of PyPI.

## Reporting a vulnerability

Please [report vulnerabilities privately](https://github.com/kpdyer/libffx/security/advisories/new)
on GitHub. Do not open a public issue.

You can also open the form from the repository's Security tab by clicking
*Report a vulnerability*. Describe the issue, list the affected versions, and
include steps to reproduce it.

You can expect an initial response within a few days. For confirmed issues,
the next steps are to arrange a fix and coordinate the disclosure timeline.

## Scope

`libffx` implements format-preserving encryption (NIST SP 800-38G FF1).
The following issues are especially relevant.

- Cryptographic correctness or weaknesses in the FF1 implementation
- Timing side channels in encryption / decryption
- Memory-safety or input-validation issues reachable from the public API

Reports that only restate documented limitations of FFX/FPE are out of scope.
For example, small domains leak information.
