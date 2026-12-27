# Security Policy

## Supported Versions

Security fixes target the [latest release on PyPI](https://pypi.org/project/libffx/).
Please check that you're using that release before reporting an issue.
The version on `master` may be ahead of PyPI.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, report them privately through GitHub's
[private vulnerability reporting](https://github.com/kpdyer/libffx/security/advisories/new):

1. Go to the **Security** tab of this repository.
2. Click **Report a vulnerability**.
3. Include a description, the affected version(s), and reproduction steps.

You can expect an initial response within a few days. Once an issue is
confirmed, a fix and a coordinated disclosure timeline will be arranged.

## Scope

`libffx` implements format-preserving encryption (NIST SP 800-38G FF1).
Reports that are especially relevant include:

- Cryptographic correctness or weaknesses in the FF1 implementation
- Timing side channels in encryption / decryption
- Memory-safety or input-validation issues reachable from the public API

Note that FFX/FPE has inherent, documented limitations (for example, small
domains leak information). Reports that restate these known properties of the
algorithm are considered out of scope.
